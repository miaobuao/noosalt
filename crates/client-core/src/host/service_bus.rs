use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use protocol_types::{AccessDomainId, ResourceId, ResourceRef, SpaceId};
use serde::Serialize;
use serde_json::{Map, Value};
use space_apps::{
    CAP_CONVERSATIONS, CAP_EVENT_BUS, CAP_MEMBER_CHANNEL, CAP_REALTIME, ProcessManager,
    RealtimeResourceBinding, topic_pattern_matches,
};
use space_vfs::VfsPath;
use tokio::sync::broadcast;

use super::helpers::{map_vfs_error, now_epoch_ms, rand_32};
use super::state::{
    HostObjects, HostRepo, get_node_service_bus, get_node_streaming_registry, get_node_vfs,
    run_on_runtime,
};
use super::{conversations, event_bus, member_channel, realtime};
use crate::error::{ClientError, ClientErrorCode};
use crate::model::{ConversationKindDto, ServiceCallResponse, ServiceConnectionInfo, ServiceEvent};

const MAX_CONNECTIONS_PER_PID: usize = 64;
const MAX_REALTIME_SUBS_PER_CONN: usize = 64;
const MAX_EVENT_BUS_TOPICS_PER_CONN: usize = 64;
const LOCAL_EVENT_CHANNEL_CAPACITY: usize = 512;

#[derive(Clone, Debug)]
pub(super) struct ServiceConnectionRecord {
    pub(super) connection_id: String,
    pub(super) pid: u64,
    pub(super) space: SpaceId,
    pub(super) app_id: String,
    pub(super) service_id: String,
}

#[derive(Clone, Debug)]
struct RealtimeSubscription {
    path: String,
    expected_space_path: Option<VfsPath>,
    mount_revocation_epoch: u64,
}

type RealtimeResourceKey = (AccessDomainId, ResourceId);
type RealtimeSubMap = BTreeMap<String, BTreeMap<RealtimeResourceKey, RealtimeSubscription>>;

pub(super) struct ServiceBusState {
    next_seq: AtomicU64,
    connections: Mutex<BTreeMap<String, ServiceConnectionRecord>>,
    realtime_subs: Mutex<RealtimeSubMap>,
    event_bus_subs: Mutex<BTreeMap<String, BTreeSet<String>>>,
    local_events_tx: broadcast::Sender<ServiceEvent>,
}

impl ServiceBusState {
    pub(super) fn new() -> Self {
        let (local_events_tx, _) = broadcast::channel(LOCAL_EVENT_CHANNEL_CAPACITY);
        Self {
            next_seq: AtomicU64::new(1),
            connections: Mutex::new(BTreeMap::new()),
            realtime_subs: Mutex::new(BTreeMap::new()),
            event_bus_subs: Mutex::new(BTreeMap::new()),
            local_events_tx,
        }
    }

    pub(super) fn subscribe_local_events(&self) -> broadcast::Receiver<ServiceEvent> {
        self.local_events_tx.subscribe()
    }

    pub(super) fn emit_local_event(&self, event: ServiceEvent) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "local event delivery is best-effort when no active subscriber is listening"
        )]
        let _ = self.local_events_tx.send(event);
    }

    pub(super) fn insert(
        &self,
        pid: u64,
        space: SpaceId,
        app_id: String,
        service_id: String,
    ) -> Result<ServiceConnectionRecord, ClientError> {
        let suffix = hex::encode(&rand_32()?[..8]);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let connection_id = format!("srv-{seq}-{suffix}");
        let record = ServiceConnectionRecord {
            connection_id: connection_id.clone(),
            pid,
            space,
            app_id,
            service_id,
        };
        let mut guard = self
            .connections
            .lock()
            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
        let active_for_pid = guard.values().filter(|rec| rec.pid == pid).count();
        if active_for_pid >= MAX_CONNECTIONS_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "too many open service connections for process",
            ));
        }
        guard.insert(connection_id, record.clone());
        Ok(record)
    }

    pub(super) fn get_for_pid(
        &self,
        pid: u64,
        connection_id: &str,
    ) -> Result<ServiceConnectionRecord, ClientError> {
        let guard = self
            .connections
            .lock()
            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
        let rec = guard.get(connection_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown service connection '{connection_id}'"))
        })?;
        if rec.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "service connection belongs to another process",
            ));
        }
        Ok(rec.clone())
    }

    pub(super) fn remove_for_pid(
        &self,
        pid: u64,
        connection_id: &str,
    ) -> Result<bool, ClientError> {
        let mut guard = self
            .connections
            .lock()
            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
        if let Some(rec) = guard.get(connection_id)
            && rec.pid != pid
        {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "service connection belongs to another process",
            ));
        }
        let removed = guard.remove(connection_id).is_some();
        drop(guard);
        if removed {
            if let Ok(mut rt) = self.realtime_subs.lock() {
                rt.remove(connection_id);
            }
            if let Ok(mut eb) = self.event_bus_subs.lock() {
                eb.remove(connection_id);
            }
        }
        Ok(removed)
    }

    pub(super) fn remove_pids(&self, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        let mut removed_conns = Vec::new();
        if let Ok(mut guard) = self.connections.lock() {
            guard.retain(|conn_id, rec| {
                let keep = !pids.contains(&rec.pid);
                if !keep {
                    removed_conns.push(conn_id.clone());
                }
                keep
            });
        }
        if !removed_conns.is_empty() {
            if let Ok(mut rt) = self.realtime_subs.lock() {
                for id in &removed_conns {
                    rt.remove(id);
                }
            }
            if let Ok(mut eb) = self.event_bus_subs.lock() {
                for id in &removed_conns {
                    eb.remove(id);
                }
            }
        }
    }

    pub(super) fn clear(&self) {
        if let Ok(mut guard) = self.connections.lock() {
            guard.clear();
        }
        if let Ok(mut rt) = self.realtime_subs.lock() {
            rt.clear();
        }
        if let Ok(mut eb) = self.event_bus_subs.lock() {
            eb.clear();
        }
    }

    fn prune_dead_connection_maps(&self, dead_keys: &[String]) {
        if dead_keys.is_empty() {
            return;
        }
        if let Ok(mut rt) = self.realtime_subs.lock() {
            for key in dead_keys {
                rt.remove(key);
            }
        }
        if let Ok(mut eb) = self.event_bus_subs.lock() {
            for key in dead_keys {
                eb.remove(key);
            }
        }
    }

    pub(super) fn subscribe_realtime(
        &self,
        connection_id: &str,
        pid: u64,
        path: String,
        binding: RealtimeResourceBinding,
        pm: &ProcessManager<HostRepo, HostObjects>,
    ) -> Result<(), ClientError> {
        let vfs_path = VfsPath::parse(&path)
            .map_err(|_| ClientError::invalid_input("invalid realtime path"))?;
        let key = (binding.target.domain, binding.target.resource);
        let mut guard = self
            .realtime_subs
            .lock()
            .map_err(|_| ClientError::internal("realtime subscription lock poisoned"))?;
        // Re-validate the binding synchronously under `realtime_subs` (the exact lock
        // held by `prune_realtime_for_pid`) so a concurrent mount revoke or rebind can
        // never race ahead of insertion and leave a stale subscription at the new epoch.
        let proc_ref = pm.process(pid).map_err(|_| {
            ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process no longer active",
            )
        })?;
        let verified_epoch = proc_ref
            .verify_realtime_binding_with_epoch(
                &vfs_path,
                binding.expected_space_path.as_ref(),
                binding.target,
            )
            .ok_or_else(|| {
                ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "mount binding changed during realtime subscribe",
                )
            })?;
        let map = guard.entry(connection_id.to_owned()).or_default();
        if !map.contains_key(&key) && map.len() >= MAX_REALTIME_SUBS_PER_CONN {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "too many realtime resource subscriptions for connection",
            ));
        }
        map.insert(
            key,
            RealtimeSubscription {
                path,
                expected_space_path: binding.expected_space_path,
                mount_revocation_epoch: verified_epoch,
            },
        );
        Ok(())
    }

    pub(super) fn unsubscribe_realtime(
        &self,
        connection_id: &str,
        path: Option<&str>,
    ) -> Result<usize, ClientError> {
        let mut guard = self
            .realtime_subs
            .lock()
            .map_err(|_| ClientError::internal("realtime subscription lock poisoned"))?;
        let Some(map) = guard.get_mut(connection_id) else {
            return Ok(0);
        };
        let removed = match path {
            Some(target_path) => {
                let before = map.len();
                map.retain(|_, sub| sub.path != target_path);
                before.saturating_sub(map.len())
            }
            None => {
                let count = map.len();
                map.clear();
                count
            }
        };
        if map.is_empty() {
            guard.remove(connection_id);
        }
        Ok(removed)
    }

    pub(super) fn prune_realtime_for_pid(
        &self,
        pid: u64,
        pm: &ProcessManager<HostRepo, HostObjects>,
    ) {
        let Ok(proc_ref) = pm.process(pid) else {
            return;
        };
        let conn_ids: Vec<String> = {
            let Ok(guard) = self.connections.lock() else {
                return;
            };
            guard
                .iter()
                .filter(|(_, rec)| rec.pid == pid && rec.service_id == CAP_REALTIME)
                .map(|(id, _)| id.clone())
                .collect()
        };
        if conn_ids.is_empty() {
            return;
        }
        let Ok(mut subs) = self.realtime_subs.lock() else {
            return;
        };
        for conn_id in conn_ids {
            let remove_entry = if let Some(map) = subs.get_mut(&conn_id) {
                map.retain(|&(domain, resource), sub| {
                    let target = ResourceRef { domain, resource };
                    let Ok(vfs_path) = VfsPath::parse(&sub.path) else {
                        return false;
                    };
                    if let Some(verified_epoch) = proc_ref.verify_realtime_binding_with_epoch(
                        &vfs_path,
                        sub.expected_space_path.as_ref(),
                        target,
                    ) {
                        sub.mount_revocation_epoch = verified_epoch;
                        true
                    } else {
                        false
                    }
                });
                map.is_empty()
            } else {
                false
            };
            if remove_entry {
                subs.remove(&conn_id);
            }
        }
    }

    pub(super) async fn matching_realtime_targets(
        &self,
        target: ResourceRef,
        pm: &ProcessManager<HostRepo, HostObjects>,
    ) -> Vec<(ServiceConnectionRecord, String)> {
        let recs: Vec<(String, ServiceConnectionRecord)> = {
            let Ok(mut guard) = self.connections.lock() else {
                return Vec::new();
            };
            let mut dead_keys = Vec::new();
            let mut out = Vec::new();
            for (key, rec) in guard.iter() {
                if pm.process(rec.pid).is_err() {
                    dead_keys.push(key.clone());
                    continue;
                }
                if rec.service_id == CAP_REALTIME && pm.ensure_realtime(rec.pid).is_ok() {
                    out.push((key.clone(), rec.clone()));
                }
            }
            for key in &dead_keys {
                guard.remove(key);
            }
            drop(guard);
            self.prune_dead_connection_maps(&dead_keys);
            out
        };
        let key = (target.domain, target.resource);
        let candidates: Vec<(String, ServiceConnectionRecord, String, Option<VfsPath>)> = {
            let Ok(subs) = self.realtime_subs.lock() else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for (conn_id, rec) in recs {
                if let Some(sub) = subs.get(&conn_id).and_then(|map| map.get(&key)) {
                    out.push((
                        conn_id,
                        rec,
                        sub.path.clone(),
                        sub.expected_space_path.clone(),
                    ));
                }
            }
            out
        };
        if candidates.is_empty() {
            return Vec::new();
        }

        // Verify BOTH mount binding/epoch AND live ResourceRef identity outside the
        // subscription lock so moving a file out of a granted subtree and replacing
        // its pathname can never retain a stale subscription to the moved resource.
        let mut verified = Vec::with_capacity(candidates.len());
        for (conn_id, rec, path, expected_space_path) in candidates {
            let valid_epoch = if let Ok(proc_ref) = pm.process(rec.pid)
                && let Ok(vfs_path) = VfsPath::parse(&path)
            {
                proc_ref
                    .verify_realtime_target(&vfs_path, expected_space_path.as_ref(), target)
                    .await
            } else {
                None
            };
            verified.push((conn_id, rec, path, expected_space_path, valid_epoch));
        }

        let Ok(mut subs) = self.realtime_subs.lock() else {
            return Vec::new();
        };
        let mut matches = Vec::new();
        let mut empty_conns = Vec::new();
        for (conn_id, rec, path, expected_space_path, valid_epoch) in verified {
            let Some(map) = subs.get_mut(&conn_id) else {
                continue;
            };
            let Some(sub) = map.get_mut(&key) else {
                continue;
            };
            // Guard against a concurrent unsubscribe + resubscribe to a different mount
            // path while `verify_realtime_target` was awaiting outside `realtime_subs`.
            if sub.path != path || sub.expected_space_path != expected_space_path {
                continue;
            }
            let final_epoch = valid_epoch.and_then(|_| {
                let proc_ref = pm.process(rec.pid).ok()?;
                let vfs_path = VfsPath::parse(&sub.path).ok()?;
                proc_ref.verify_realtime_binding_with_epoch(
                    &vfs_path,
                    expected_space_path.as_ref(),
                    target,
                )
            });
            let Some(next_epoch) = final_epoch else {
                map.remove(&key);
                if map.is_empty() {
                    empty_conns.push(conn_id);
                }
                continue;
            };
            sub.mount_revocation_epoch = next_epoch;
            matches.push((rec, path));
        }
        for conn_id in empty_conns {
            subs.remove(&conn_id);
        }
        matches
    }

    pub(super) fn subscribe_event_bus(
        &self,
        connection_id: &str,
        topics: &[String],
    ) -> Result<Vec<String>, ClientError> {
        let mut guard = self
            .event_bus_subs
            .lock()
            .map_err(|_| ClientError::internal("event-bus subscription lock poisoned"))?;
        let set = guard.entry(connection_id.to_owned()).or_default();
        for topic in topics {
            if !set.contains(topic) && set.len() >= MAX_EVENT_BUS_TOPICS_PER_CONN {
                return Err(ClientError::new(
                    ClientErrorCode::Conflict,
                    "too many event-bus topic subscriptions for connection",
                ));
            }
            set.insert(topic.clone());
        }
        Ok(set.iter().cloned().collect())
    }

    pub(super) fn unsubscribe_event_bus(
        &self,
        connection_id: &str,
        topics: Option<&[String]>,
    ) -> Result<Vec<String>, ClientError> {
        let mut guard = self
            .event_bus_subs
            .lock()
            .map_err(|_| ClientError::internal("event-bus subscription lock poisoned"))?;
        let Some(set) = guard.get_mut(connection_id) else {
            return Ok(Vec::new());
        };
        match topics {
            Some(list) => {
                for topic in list {
                    set.remove(topic.trim());
                }
            }
            None => set.clear(),
        }
        let remaining: Vec<String> = set.iter().cloned().collect();
        if remaining.is_empty() {
            guard.remove(connection_id);
        }
        Ok(remaining)
    }

    pub(super) fn matching_event_bus_targets(
        &self,
        space: SpaceId,
        topic: &str,
        exclude_conn_id: Option<&str>,
        pm: &ProcessManager<HostRepo, HostObjects>,
    ) -> Vec<ServiceConnectionRecord> {
        let recs: Vec<(String, ServiceConnectionRecord)> = {
            let Ok(mut guard) = self.connections.lock() else {
                return Vec::new();
            };
            let mut dead_keys = Vec::new();
            let mut out = Vec::new();
            for (key, rec) in guard.iter() {
                if pm.process(rec.pid).is_err() {
                    dead_keys.push(key.clone());
                    continue;
                }
                if exclude_conn_id.is_some_and(|ex| ex == rec.connection_id) {
                    continue;
                }
                if rec.service_id == CAP_EVENT_BUS
                    && rec.space == space
                    && pm.ensure_event_bus(rec.pid).is_ok()
                {
                    out.push((key.clone(), rec.clone()));
                }
            }
            for key in &dead_keys {
                guard.remove(key);
            }
            drop(guard);
            self.prune_dead_connection_maps(&dead_keys);
            out
        };
        let Ok(subs) = self.event_bus_subs.lock() else {
            return Vec::new();
        };
        let mut matches = Vec::new();
        for (conn_id, rec) in recs {
            if let Some(patterns) = subs.get(&conn_id)
                && patterns.iter().any(|p| topic_pattern_matches(p, topic))
            {
                matches.push(rec);
            }
        }
        matches
    }

    pub(super) fn matching_event_bus_targets_by_domain(
        &self,
        domain: AccessDomainId,
        topic: &str,
        pm: &ProcessManager<HostRepo, HostObjects>,
    ) -> Vec<ServiceConnectionRecord> {
        let recs: Vec<(String, ServiceConnectionRecord)> = {
            let Ok(mut guard) = self.connections.lock() else {
                return Vec::new();
            };
            let mut dead_keys = Vec::new();
            let mut out = Vec::new();
            for (key, rec) in guard.iter() {
                if pm.process(rec.pid).is_err() {
                    dead_keys.push(key.clone());
                    continue;
                }
                if rec.service_id == CAP_EVENT_BUS
                    && rec.space.default_domain() == domain
                    && pm.ensure_event_bus(rec.pid).is_ok()
                {
                    out.push((key.clone(), rec.clone()));
                }
            }
            for key in &dead_keys {
                guard.remove(key);
            }
            drop(guard);
            self.prune_dead_connection_maps(&dead_keys);
            out
        };
        let Ok(subs) = self.event_bus_subs.lock() else {
            return Vec::new();
        };
        let mut matches = Vec::new();
        for (conn_id, rec) in recs {
            if let Some(patterns) = subs.get(&conn_id)
                && patterns.iter().any(|p| topic_pattern_matches(p, topic))
            {
                matches.push(rec);
            }
        }
        matches
    }

    pub(super) fn matching_member_channel_targets(
        &self,
        parent_domain: AccessDomainId,
        app_id: &str,
        pm: &ProcessManager<HostRepo, HostObjects>,
    ) -> Vec<ServiceConnectionRecord> {
        let Ok(mut guard) = self.connections.lock() else {
            return Vec::new();
        };
        let mut dead_keys = Vec::new();
        let mut matches = Vec::new();
        for (key, rec) in guard.iter() {
            if pm.process(rec.pid).is_err() {
                dead_keys.push(key.clone());
                continue;
            }
            if rec.service_id == CAP_MEMBER_CHANNEL
                && rec.space.default_domain() == parent_domain
                && rec.app_id == app_id
                && pm.ensure_member_channel(rec.pid).is_ok()
            {
                matches.push(rec.clone());
            }
        }
        for key in dead_keys {
            guard.remove(&key);
        }
        matches
    }
}

fn is_supported_v1_range(raw: Option<&str>) -> bool {
    let Some(raw) = raw else {
        return true;
    };
    let s = raw.trim();
    if s.is_empty()
        || s == "*"
        || s == "1"
        || s == "^1"
        || s == "~1"
        || s == "@1"
        || s == "1.x"
        || s == "1.*"
    {
        return true;
    }
    if s.starts_with("1.") || s.starts_with("^1.") || s.starts_with("~1.") {
        return true;
    }
    if let Some(rest) = s.strip_prefix(">=") {
        let trimmed = rest.trim();
        return trimmed == "1"
            || trimmed.starts_with("1.")
            || trimmed == "0"
            || trimmed.starts_with("0.");
    }
    false
}

fn parse_params_object(params_json: &str) -> Result<Map<String, Value>, ClientError> {
    let trimmed = params_json.trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| ClientError::invalid_input(format!("invalid service params JSON: {e}")))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(ClientError::invalid_input(
            "service params JSON must be an object",
        )),
    }
}

fn req_str(params: &Map<String, Value>, key: &str) -> Result<String, ClientError> {
    let Some(val) = params.get(key) else {
        return Err(ClientError::invalid_input(format!("{key} is required")));
    };
    let Some(s) = val.as_str() else {
        return Err(ClientError::invalid_input(format!(
            "{key} must be a string"
        )));
    };
    Ok(s.to_owned())
}

fn opt_str(params: &Map<String, Value>, key: &str) -> Result<Option<String>, ClientError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ClientError::invalid_input(format!(
            "{key} must be a string"
        ))),
    }
}

fn opt_u64(params: &Map<String, Value>, key: &str) -> Result<Option<u64>, ClientError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val.as_u64().map(Some).ok_or_else(|| {
            ClientError::invalid_input(format!("{key} must be an unsigned integer"))
        }),
    }
}

fn req_u64(params: &Map<String, Value>, key: &str) -> Result<u64, ClientError> {
    let Some(val) = params.get(key) else {
        return Err(ClientError::invalid_input(format!("{key} is required")));
    };
    val.as_u64()
        .ok_or_else(|| ClientError::invalid_input(format!("{key} must be an unsigned integer")))
}

fn opt_uploaded_attachments(
    params: &Map<String, Value>,
) -> Result<Vec<conversations::UploadedAttachmentInput>, ClientError> {
    if params.contains_key("attachmentBase64") || params.contains_key("base64") {
        return Err(ClientError::invalid_input(
            "base64 attachments are not supported; use streaming uploadAttachmentBegin/Chunk/Commit",
        ));
    }
    let Some(val) = params.get("attachments") else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err(ClientError::invalid_input("attachments must be an array"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            return Err(ClientError::invalid_input(
                "attachments entries must be objects",
            ));
        };
        if obj.contains_key("base64") || obj.contains_key("data") {
            return Err(ClientError::invalid_input(
                "inline base64/data attachments are not supported; pass resourceHex from uploadAttachmentCommit",
            ));
        }
        let resource_hex = req_str(obj, "resourceHex")?;
        let name = opt_str(obj, "name")?;
        out.push(conversations::UploadedAttachmentInput { resource_hex, name });
    }
    Ok(out)
}

fn opt_bool(params: &Map<String, Value>, key: &str) -> Result<Option<bool>, ClientError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val
            .as_bool()
            .map(Some)
            .ok_or_else(|| ClientError::invalid_input(format!("{key} must be a boolean"))),
    }
}

fn opt_topics_vec(params: &Map<String, Value>) -> Result<Option<Vec<String>>, ClientError> {
    if let Some(val) = params.get("topics")
        && !val.is_null()
    {
        let Some(arr) = val.as_array() else {
            return Err(ClientError::invalid_input("topics must be an array"));
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(ClientError::invalid_input("topics entries must be strings"));
            };
            out.push(s.to_owned());
        }
        return Ok(Some(out));
    }
    if let Some(val) = params.get("topic")
        && !val.is_null()
    {
        let Some(s) = val.as_str() else {
            return Err(ClientError::invalid_input("topic must be a string"));
        };
        return Ok(Some(vec![s.to_owned()]));
    }
    Ok(None)
}

fn req_str_vec(params: &Map<String, Value>, key: &str) -> Result<Vec<String>, ClientError> {
    let Some(val) = params.get(key) else {
        return Err(ClientError::invalid_input(format!("{key} is required")));
    };
    let Some(arr) = val.as_array() else {
        return Err(ClientError::invalid_input(format!(
            "{key} must be an array"
        )));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(ClientError::invalid_input(format!(
                "{key} entries must be strings"
            )));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn json_response<T: Serialize>(value: &T) -> Result<ServiceCallResponse, ClientError> {
    let result_json = serde_json::to_string(value)
        .map_err(|e| ClientError::internal(format!("serialize service response: {e}")))?;
    Ok(ServiceCallResponse {
        result_json,
        binary_payload: None,
        binary_key: None,
    })
}

pub async fn srv_connect(
    node_id: u64,
    pid: u64,
    service_id: String,
    version_range: Option<String>,
) -> Result<ServiceConnectionInfo, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        if !is_supported_v1_range(version_range.as_deref()) {
            return Err(ClientError::new(
                ClientErrorCode::Unsupported,
                format!(
                    "unsupported service version range '{}'",
                    version_range.as_deref().unwrap_or_default()
                ),
            ));
        }
        let proc_ref = match service_id.as_str() {
            CAP_CONVERSATIONS => pm
                .ensure_conversations(pid)
                .map_err(|e| map_vfs_error("connect conversations service", e))?,
            CAP_MEMBER_CHANNEL => pm
                .ensure_member_channel(pid)
                .map_err(|e| map_vfs_error("connect member-channel service", e))?,
            CAP_REALTIME => pm
                .ensure_realtime(pid)
                .map_err(|e| map_vfs_error("connect realtime service", e))?,
            CAP_EVENT_BUS => pm
                .ensure_event_bus(pid)
                .map_err(|e| map_vfs_error("connect event-bus service", e))?,
            _ => {
                return Err(ClientError::new(
                    ClientErrorCode::Unsupported,
                    format!("unsupported service '{service_id}'"),
                ));
            }
        };
        let space = proc_ref
            .require_space()
            .map_err(|e| map_vfs_error("service connect space", e))?;
        let rec = service_bus.insert(pid, space, proc_ref.app_id.clone(), service_id)?;
        Ok(ServiceConnectionInfo {
            connection_id: rec.connection_id,
            service_id: rec.service_id,
        })
    })
    .await
}

pub async fn srv_disconnect(
    node_id: u64,
    pid: u64,
    connection_id: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let service_bus = get_node_service_bus(node_id)?;
        let _removed = service_bus.remove_for_pid(pid, &connection_id)?;
        if let Ok((handle, streaming)) = get_node_streaming_registry(node_id) {
            streaming
                .abort_attachment_uploads_for_connection(&handle, pid, &connection_id)
                .await;
        }
        Ok(())
    })
    .await
}

pub async fn srv_call(
    node_id: u64,
    pid: u64,
    connection_id: String,
    method: String,
    params_json: String,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    run_on_runtime(async move {
        let service_bus = get_node_service_bus(node_id)?;
        let record = service_bus.get_for_pid(pid, &connection_id)?;
        let params = parse_params_object(&params_json)?;

        match (record.service_id.as_str(), method.as_str()) {
            (CAP_CONVERSATIONS, "list") => {
                let items = conversations::list(node_id, pid).await?;
                json_response(&items)
            }
            (CAP_CONVERSATIONS, "createChannel") => {
                let title = req_str(&params, "title")?;
                let created = conversations::create_channel(node_id, pid, title).await?;
                json_response(&created)
            }
            (CAP_CONVERSATIONS, "createPrivate") => {
                let raw_kind = req_str(&params, "kind")?;
                let kind = match raw_kind.as_str() {
                    "Dm" => ConversationKindDto::Dm,
                    "PrivateGroup" => ConversationKindDto::PrivateGroup,
                    _ => {
                        return Err(ClientError::invalid_input(format!(
                            "invalid private conversation kind '{raw_kind}'"
                        )));
                    }
                };
                let title = opt_str(&params, "title")?;
                let participant_user_hexes = req_str_vec(&params, "participantUserHexes")?;
                let created = conversations::create_private(
                    node_id,
                    pid,
                    kind,
                    title,
                    participant_user_hexes,
                )
                .await?;
                json_response(&created)
            }
            (CAP_CONVERSATIONS, "sendMessage") => {
                let conversation_id = req_str(&params, "conversationId")?;
                let client_message_id = req_str(&params, "clientMessageId")?;
                let body = opt_str(&params, "body")?.unwrap_or_default();
                let uploaded_attachments = opt_uploaded_attachments(&params)?;
                let attachment_name = opt_str(&params, "attachmentName")?;
                let attachment_bytes = binary_payload.filter(|b| !b.is_empty());
                let sent = conversations::send_message(
                    node_id,
                    pid,
                    conversation_id,
                    client_message_id,
                    body,
                    uploaded_attachments,
                    attachment_name,
                    attachment_bytes,
                )
                .await?;
                json_response(&sent)
            }
            (CAP_CONVERSATIONS, "listMessages") => {
                let conversation_id = req_str(&params, "conversationId")?;
                let limit = opt_u64(&params, "limit")?
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| {
                        ClientError::invalid_input("limit exceeds maximum integer range")
                    })?;
                let messages =
                    conversations::list_messages(node_id, pid, conversation_id, limit).await?;
                json_response(&messages)
            }
            (CAP_CONVERSATIONS, "uploadAttachmentBegin") => {
                let conversation_id = req_str(&params, "conversationId")?;
                let name = opt_str(&params, "name")?;
                let total_size = opt_u64(&params, "totalSize")?;
                let session = conversations::upload_attachment_begin(
                    node_id,
                    pid,
                    connection_id,
                    conversation_id,
                    name,
                    total_size,
                )
                .await?;
                json_response(&session)
            }
            (CAP_CONVERSATIONS, "uploadAttachmentChunk") => {
                let upload_id = req_str(&params, "uploadId")?;
                let offset = req_u64(&params, "offset")?;
                let data = binary_payload.unwrap_or_default();
                let ack = conversations::upload_attachment_chunk(
                    node_id,
                    pid,
                    connection_id,
                    upload_id,
                    offset,
                    data,
                )
                .await?;
                json_response(&ack)
            }
            (CAP_CONVERSATIONS, "uploadAttachmentCommit") => {
                let upload_id = req_str(&params, "uploadId")?;
                let committed =
                    conversations::upload_attachment_commit(node_id, pid, connection_id, upload_id)
                        .await?;
                json_response(&committed)
            }
            (CAP_CONVERSATIONS, "uploadAttachmentAbort") => {
                let upload_id = req_str(&params, "uploadId")?;
                conversations::upload_attachment_abort(node_id, pid, connection_id, upload_id)
                    .await?;
                Ok(ServiceCallResponse {
                    result_json: "{}".to_owned(),
                    binary_payload: None,
                    binary_key: None,
                })
            }
            (CAP_CONVERSATIONS, "readAttachment") => {
                let conversation_id = req_str(&params, "conversationId")?;
                let resource_hex = req_str(&params, "resourceHex")?;
                let bytes =
                    conversations::read_attachment(node_id, pid, conversation_id, resource_hex)
                        .await?;
                Ok(ServiceCallResponse {
                    result_json: "{}".to_owned(),
                    binary_payload: Some(bytes),
                    binary_key: Some("bytes".to_owned()),
                })
            }
            (CAP_CONVERSATIONS, "readAttachmentRange") => {
                let conversation_id = req_str(&params, "conversationId")?;
                let resource_hex = req_str(&params, "resourceHex")?;
                let offset = opt_u64(&params, "offset")?.unwrap_or(0);
                let len = opt_u64(&params, "len")?
                    .ok_or_else(|| ClientError::invalid_input("len is required"))?;
                let range = conversations::read_attachment_range(
                    node_id,
                    pid,
                    conversation_id,
                    resource_hex,
                    offset,
                    len,
                )
                .await?;
                let result_json = serde_json::to_string(&range.meta).map_err(|e| {
                    ClientError::internal(format!("serialize attachment range meta: {e}"))
                })?;
                Ok(ServiceCallResponse {
                    result_json,
                    binary_payload: Some(range.data),
                    binary_key: Some("data".to_owned()),
                })
            }
            (CAP_CONVERSATIONS, "markRead") => {
                let conversation_id = req_str(&params, "conversationId")?;
                let up_to_message_id = req_str(&params, "upToMessageId")?;
                let up_to_sent_at_ms =
                    opt_u64(&params, "upToSentAtMs")?.unwrap_or_else(now_epoch_ms);
                let result = conversations::mark_read(
                    node_id,
                    pid,
                    conversation_id,
                    up_to_message_id,
                    up_to_sent_at_ms,
                )
                .await?;
                json_response(&result)
            }
            (CAP_CONVERSATIONS, "receipts") => {
                let conversation_id = req_str(&params, "conversationId")?;
                let result = conversations::receipts(node_id, pid, conversation_id).await?;
                json_response(&result)
            }
            (CAP_MEMBER_CHANNEL, "send") => {
                let recipient_user_hexes = req_str_vec(&params, "recipientUserHexes")?;
                let channel = req_str(&params, "channel")?;
                let payload = if let Some(bytes) = binary_payload {
                    bytes
                } else if let Some(text) = opt_str(&params, "text")? {
                    text.into_bytes()
                } else {
                    Vec::new()
                };
                let sent_devices =
                    member_channel::send(node_id, pid, recipient_user_hexes, channel, payload)
                        .await?;
                json_response(&serde_json::json!({ "sentDevices": sent_devices }))
            }
            (CAP_MEMBER_CHANNEL, "publish") => {
                let recipient_user_hexes = req_str_vec(&params, "recipientUserHexes")?;
                let topic = req_str(&params, "topic")?;
                let mode = opt_str(&params, "mode")?;
                let payload = if let Some(bytes) = binary_payload {
                    bytes
                } else if let Some(text) = opt_str(&params, "text")? {
                    text.into_bytes()
                } else {
                    Vec::new()
                };
                let result = member_channel::publish(
                    node_id,
                    pid,
                    recipient_user_hexes,
                    topic,
                    mode,
                    payload,
                )
                .await?;
                json_response(&serde_json::json!({
                    "messageIdHex": hex::encode(result.message_id),
                    "deliveredDirect": result.delivered_direct,
                    "storedCustodians": result.stored_custodians,
                }))
            }
            (CAP_REALTIME, "subscribe") => {
                let path = req_str(&params, "path")?;
                let res =
                    realtime::subscribe(node_id, pid, &service_bus, &record.connection_id, path)
                        .await?;
                json_response(&res)
            }
            (CAP_REALTIME, "unsubscribe") => {
                let path = opt_str(&params, "path")?;
                let res =
                    realtime::unsubscribe(node_id, pid, &service_bus, &record.connection_id, path)
                        .await?;
                json_response(&res)
            }
            (CAP_REALTIME, "sendDelta") => {
                let path = req_str(&params, "path")?;
                let update = binary_payload.unwrap_or_default();
                let res = realtime::send_delta(node_id, pid, path, update).await?;
                json_response(&res)
            }
            (CAP_REALTIME, "sendPresence") => {
                let path = req_str(&params, "path")?;
                let cursor = opt_u64(&params, "cursor")?.unwrap_or(0);
                let selection_end = opt_u64(&params, "selectionEnd")?.unwrap_or(cursor);
                let status = if let Some(status) = opt_str(&params, "status")? {
                    status
                } else if let Some(data_json) = opt_str(&params, "dataJson")? {
                    data_json
                } else if let Some(bytes) = binary_payload {
                    String::from_utf8(bytes).map_err(|_| {
                        ClientError::invalid_input("realtime presence payload must be valid UTF-8")
                    })?
                } else {
                    String::new()
                };
                let res =
                    realtime::send_presence(node_id, pid, path, cursor, selection_end, status)
                        .await?;
                json_response(&res)
            }
            (CAP_EVENT_BUS, "subscribe") => {
                let topics = opt_topics_vec(&params)?
                    .ok_or_else(|| ClientError::invalid_input("topics or topic is required"))?;
                let res =
                    event_bus::subscribe(node_id, pid, &service_bus, &record.connection_id, topics)
                        .await?;
                json_response(&res)
            }
            (CAP_EVENT_BUS, "unsubscribe") => {
                let topics = opt_topics_vec(&params)?;
                let res = event_bus::unsubscribe(
                    node_id,
                    pid,
                    &service_bus,
                    &record.connection_id,
                    topics,
                )
                .await?;
                json_response(&res)
            }
            (CAP_EVENT_BUS, "publish") => {
                let topic = req_str(&params, "topic")?;
                let payload_json = match opt_str(&params, "payloadJson")? {
                    Some(raw) => Some(raw),
                    None => params.get("payload").map(Value::to_string),
                };
                let deliver_to_self = opt_bool(&params, "deliverToSelf")?.unwrap_or(false);
                let res = Box::pin(event_bus::publish(
                    node_id,
                    &service_bus,
                    &record,
                    event_bus::EventBusPublishInput {
                        topic,
                        payload_json,
                        binary_payload: binary_payload.filter(|b| !b.is_empty()),
                        deliver_to_self,
                    },
                ))
                .await?;
                json_response(&res)
            }
            (CAP_EVENT_BUS, "listTriggers") => {
                let topic = opt_str(&params, "topic")?;
                let res = event_bus::list_triggers(node_id, pid, topic).await?;
                json_response(&res)
            }
            _ => Err(ClientError::invalid_input(format!(
                "unsupported method '{method}' on service '{}'",
                record.service_id
            ))),
        }
    })
    .await
}
