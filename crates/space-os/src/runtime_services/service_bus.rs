use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DomainControlOp,
    DomainGenesisSpec, DomainInfoSnapshot, EphemeralChannel, EphemeralClass, EphemeralMessage,
    EphemeralPayload, EphemeralPublishRequest, EphemeralTarget, FabricEvent, FabricFacade,
    GrantableRole, InlinePayload, MAX_MERGEABLE_PARENTS, ObjectFlags, ObjectGenesisV1,
    RecordPayloadV1, Role, SpaceId, TypeId, UserId, WireValue, WritePolicy,
};
use serde_json::{Map, Value};
use space_vfs::VfsPath;
use tokio::sync::broadcast;

use super::accounts::now_epoch_ms;
use super::error::{ClientError, ClientErrorCode};
use super::host::{get_node_service_bus, get_node_streaming, get_node_vfs, run_on_runtime};
use super::kernel_services;
use super::manifest::{
    GrantedCapability, KernelContract, SRV_DOMAINS, SRV_PUBSUB, topic_pattern_matches,
    validate_event_topic,
};
use super::model::{ServiceCallResponse, ServiceConnectionInfo, ServiceEvent};
use super::process::{AppProcess, EphemeralObjectBinding, ProcessManager};
use super::streaming::StreamingSessionRegistry;
use crate::projectors::{DirOpV1, SpaceName, TYPE_CORE_DIR, extract_object_genesis};

const MAX_CONNECTIONS_PER_PID: usize = 64;
const MAX_SUBS_PER_CONN: usize = 64;
const LOCAL_EVENT_CHANNEL_CAPACITY: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceKind {
    Domains,
    DomainsGovernance,
    Pubsub,
    Pkg,
    Spaces,
    HostAssets,
    Media,
    Wm,
    PortalSecuritySpace,
    PortalSecurityAccount,
}

impl ServiceKind {
    fn from_id(service_id: &str) -> Option<Self> {
        match service_id {
            SRV_DOMAINS
            | "kernel.domains.children.read@1"
            | "kernel.domains.children.manage@1"
            | "kernel.domains.read@1"
            | "kernel.domains.all.read@1" => Some(Self::Domains),
            "kernel.domains.governance@1" => Some(Self::DomainsGovernance),
            SRV_PUBSUB | "kernel.pubsub.watch@1" | "kernel.pubsub.ephemeral@1" => {
                Some(Self::Pubsub)
            }
            "kernel.pkg.read@1" | "kernel.pkg.manage@1" => Some(Self::Pkg),
            "kernel.spaces.read@1" => Some(Self::Spaces),
            "kernel.host.assets.read@1" | "kernel.host.assets.write@1" => Some(Self::HostAssets),
            "kernel.media@1" => Some(Self::Media),
            "kernel.wm@1" => Some(Self::Wm),
            "kernel.portal.security.space@1" => Some(Self::PortalSecuritySpace),
            "kernel.portal.security.account@1" => Some(Self::PortalSecurityAccount),
            _ => None,
        }
    }

    pub(crate) const fn requires_process_space(self) -> bool {
        matches!(self, Self::Domains | Self::Pubsub)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ServiceConnectionRecord {
    pub connection_id: String,
    pub pid: u64,
    pub space: SpaceId,
    pub app_id: String,
    pub kind: ServiceKind,
}

#[derive(Clone, Debug, Default)]
struct WatchSubscription {
    include_parent: bool,
    domains: BTreeSet<AccessDomainId>,
    topics: BTreeSet<String>,
}

/// Scope of an ephemeral subscription: makes paired `(path, binding)` mismatches unrepresentable.
#[derive(Clone, Debug)]
enum EphemeralSubScope {
    DomainWide,
    ObjectBound {
        path: VfsPath,
        binding: EphemeralObjectBinding,
    },
}

#[derive(Clone, Debug)]
struct EphemeralSubscription {
    domain: AccessDomainId,
    channel: EphemeralChannel,
    scope: EphemeralSubScope,
}

#[derive(Clone, Debug)]
enum ServiceConnectionState {
    Stateless(ServiceKind),
    Pubsub {
        watch: Option<WatchSubscription>,
        ephemeral: Vec<EphemeralSubscription>,
    },
}

impl ServiceConnectionState {
    const fn kind(&self) -> ServiceKind {
        match self {
            Self::Stateless(k) => *k,
            Self::Pubsub { .. } => ServiceKind::Pubsub,
        }
    }
}

#[derive(Clone, Debug)]
struct ServiceConnectionEntry {
    connection_id: String,
    pid: u64,
    space: SpaceId,
    app_id: String,
    state: ServiceConnectionState,
}

impl ServiceConnectionEntry {
    fn record(&self) -> ServiceConnectionRecord {
        ServiceConnectionRecord {
            connection_id: self.connection_id.clone(),
            pid: self.pid,
            space: self.space,
            app_id: self.app_id.clone(),
            kind: self.state.kind(),
        }
    }
}

pub(crate) struct ServiceBusState {
    next_seq: AtomicU64,
    connections: Mutex<BTreeMap<String, ServiceConnectionEntry>>,
    local_events_tx: broadcast::Sender<ServiceEvent>,
}

impl ServiceBusState {
    pub(crate) fn new() -> Self {
        let (local_events_tx, _) = broadcast::channel(LOCAL_EVENT_CHANNEL_CAPACITY);
        Self {
            next_seq: AtomicU64::new(1),
            connections: Mutex::new(BTreeMap::new()),
            local_events_tx,
        }
    }

    pub(crate) fn subscribe_local_events(&self) -> broadcast::Receiver<ServiceEvent> {
        self.local_events_tx.subscribe()
    }

    /// Immediately tears down any active `/srv` connections on `pids` whose process no longer
    /// holds the required service capability (hot-revocation enforcement).
    pub(crate) fn disconnect_revoked_for_pids(&self, pids: &[u64], pm: &ProcessManager) {
        if pids.is_empty() {
            return;
        }
        let Ok(mut guard) = self.connections.lock() else {
            return;
        };
        guard.retain(|_, entry| {
            if !pids.contains(&entry.pid) {
                return true;
            }
            let Ok(proc_ref) = pm.process(entry.pid) else {
                return false;
            };
            match entry.state.kind() {
                ServiceKind::Domains => {
                    proc_ref.has_any_domain_read()
                        || proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage)
                }
                ServiceKind::DomainsGovernance => {
                    proc_ref.has_kernel_contract(KernelContract::DomainsGovernance)
                }
                ServiceKind::Pubsub => {
                    proc_ref.has_kernel_contract(KernelContract::PubsubWatch)
                        || proc_ref.has_kernel_contract(KernelContract::PubsubEphemeral)
                }
                ServiceKind::Pkg => {
                    proc_ref.has_kernel_contract(KernelContract::PkgRead)
                        || proc_ref.has_kernel_contract(KernelContract::PkgManage)
                        || proc_ref.has_kernel_contract(KernelContract::Wm)
                }
                ServiceKind::Spaces => proc_ref.has_kernel_contract(KernelContract::SpacesRead),
                ServiceKind::HostAssets => {
                    proc_ref.has_kernel_contract(KernelContract::HostAssetsRead)
                        || proc_ref.has_kernel_contract(KernelContract::HostAssetsWrite)
                }
                ServiceKind::Media => true,
                ServiceKind::Wm => proc_ref.has_kernel_contract(KernelContract::Wm),
                ServiceKind::PortalSecuritySpace => {
                    proc_ref.has_kernel_contract(KernelContract::PortalSecuritySpace)
                }
                ServiceKind::PortalSecurityAccount => {
                    proc_ref.has_kernel_contract(KernelContract::PortalSecurityAccount)
                }
            }
        });
    }

    pub(crate) fn emit_local_event(&self, event: ServiceEvent) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "local event delivery is best-effort when no subscriber is listening"
        )]
        let _ = self.local_events_tx.send(event);
    }

    pub(crate) fn insert(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pid: u64,
        space: SpaceId,
        app_id: String,
        kind: ServiceKind,
    ) -> Result<ServiceConnectionRecord, ClientError> {
        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let connection_id = format!("srv-{seq}-{}", hex::encode(raw));
        let state = match kind {
            ServiceKind::Pubsub => ServiceConnectionState::Pubsub {
                watch: None,
                ephemeral: Vec::new(),
            },
            other => ServiceConnectionState::Stateless(other),
        };
        let entry = ServiceConnectionEntry {
            connection_id: connection_id.clone(),
            pid,
            space,
            app_id,
            state,
        };
        let record = entry.record();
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
        guard.insert(connection_id, entry);
        Ok(record)
    }

    pub(crate) fn get_for_pid(
        &self,
        pid: u64,
        connection_id: &str,
    ) -> Result<ServiceConnectionRecord, ClientError> {
        let guard = self
            .connections
            .lock()
            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
        let entry = guard.get(connection_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown service connection '{connection_id}'"))
        })?;
        if entry.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "service connection belongs to another process",
            ));
        }
        Ok(entry.record())
    }

    pub(crate) fn remove_for_pid(
        &self,
        pid: u64,
        connection_id: &str,
    ) -> Result<bool, ClientError> {
        let mut guard = self
            .connections
            .lock()
            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
        if let Some(entry) = guard.get(connection_id)
            && entry.pid != pid
        {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "service connection belongs to another process",
            ));
        }
        Ok(guard.remove(connection_id).is_some())
    }

    pub(crate) fn remove_pids(&self, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.connections.lock() {
            guard.retain(|_, entry| !pids.contains(&entry.pid));
        }
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut guard) = self.connections.lock() {
            guard.clear();
        }
    }

    pub(crate) fn prune_for_pid(&self, pid: u64, pm: &ProcessManager) {
        let Ok(proc_ref) = pm.process(pid) else {
            self.remove_pids(&[pid]);
            return;
        };
        let Ok(mut guard) = self.connections.lock() else {
            return;
        };
        for entry in guard.values_mut() {
            if entry.pid != pid {
                continue;
            }
            if let ServiceConnectionState::Pubsub { watch, ephemeral } = &mut entry.state {
                if let Some(sub) = watch.as_mut() {
                    sub.domains.retain(|d| proc_ref.has_domain_mount(*d, false));
                }
                ephemeral.retain_mut(|sub| match &mut sub.scope {
                    EphemeralSubScope::ObjectBound { path, binding } => {
                        if let Some(new_epoch) = proc_ref.verify_ephemeral_binding_with_epoch(
                            path,
                            binding.expected_space_path.as_ref(),
                            binding.domain,
                            binding.object,
                        ) {
                            binding.mount_revocation_epoch = new_epoch;
                            true
                        } else {
                            false
                        }
                    }
                    EphemeralSubScope::DomainWide => {
                        let is_parent = proc_ref
                            .space
                            .is_some_and(|s| s.default_domain() == sub.domain);
                        is_parent || proc_ref.has_domain_mount(sub.domain, false)
                    }
                });
            }
        }
    }

    pub(crate) fn prune_unmounted_domain_for_pid(
        &self,
        pid: u64,
        domain: AccessDomainId,
        pm: &ProcessManager,
    ) {
        self.prune_for_pid(pid, pm);
        let Ok(proc_ref) = pm.process(pid) else {
            return;
        };
        if proc_ref.has_domain_mount(domain, false) {
            return;
        }
        let Ok(mut guard) = self.connections.lock() else {
            return;
        };
        for entry in guard.values_mut() {
            if entry.pid != pid {
                continue;
            }
            if let ServiceConnectionState::Pubsub { watch, ephemeral } = &mut entry.state {
                if let Some(sub) = watch.as_mut() {
                    sub.domains.remove(&domain);
                }
                ephemeral.retain(|sub| sub.domain != domain);
            }
        }
    }

    pub(crate) fn dispatch_fabric_event(
        &self,
        event: &FabricEvent,
        pm: &ProcessManager,
    ) -> Vec<ServiceEvent> {
        let mut out = Vec::new();
        let Ok(mut guard) = self.connections.lock() else {
            return out;
        };
        guard.retain(|_, entry| pm.process(entry.pid).is_ok());

        match event {
            FabricEvent::EphemeralReceived(msg) => {
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub { ephemeral, .. } = &entry.state else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.process(entry.pid) else {
                        continue;
                    };
                    // A5: Ephemeral delivery strictly requires CAP_PUBSUB_EPHEMERAL (watch-only PIDs excluded!).
                    if pm.ensure_pubsub_ephemeral(entry.pid).is_err() {
                        continue;
                    }
                    let current_epoch = proc_ref.namespace.mount_revocation_epoch();
                    for sub in ephemeral {
                        if sub.domain != msg.domain || sub.channel != msg.channel {
                            continue;
                        }
                        let matched_path = match &sub.scope {
                            EphemeralSubScope::ObjectBound { path, binding } => {
                                if msg.target.object() != Some(binding.object)
                                    || binding.mount_revocation_epoch != current_epoch
                                {
                                    continue;
                                }
                                Some(path.as_str())
                            }
                            EphemeralSubScope::DomainWide => {
                                // A5: Object-scoped payloads & EditDelta MUST NEVER be delivered to
                                // domain-wide unbound subscriptions; require active object read binding!
                                if !matches!(msg.target, EphemeralTarget::Presence { object: None })
                                {
                                    continue;
                                }
                                if sub.domain != entry.space.default_domain()
                                    && !proc_ref.has_domain_mount(sub.domain, false)
                                {
                                    continue;
                                }
                                None
                            }
                        };
                        let event_json = format_ephemeral_event_json(msg, matched_path);
                        out.push(ServiceEvent {
                            pid: entry.pid,
                            connection_id: entry.connection_id.clone(),
                            service_id: SRV_PUBSUB.to_owned(),
                            event_json,
                            binary_payload: Some(msg.payload.as_slice().to_vec()),
                        });
                    }
                }
            }
            FabricEvent::RecordAccepted {
                domain,
                object,
                record_id,
            } => {
                let ts = now_epoch_ms();
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub {
                        watch: Some(sub), ..
                    } = &entry.state
                    else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.ensure_pubsub_watch(entry.pid) else {
                        continue;
                    };
                    let matches_domain = ((sub.include_parent
                        && entry.space.default_domain() == *domain)
                        || sub.domains.contains(domain))
                        && proc_ref.has_domain_mount(*domain, false);
                    if !matches_domain {
                        continue;
                    }
                    let event_json = serde_json::json!({
                        "kind": "recordAccepted",
                        "domainHex": hex::encode(domain.as_bytes()),
                        "objectHex": hex::encode(object.as_bytes()),
                        "recordHex": hex::encode(record_id.as_bytes()),
                        "publishedAtMs": ts,
                    })
                    .to_string();
                    out.push(ServiceEvent {
                        pid: entry.pid,
                        connection_id: entry.connection_id.clone(),
                        service_id: SRV_PUBSUB.to_owned(),
                        event_json,
                        binary_payload: None,
                    });
                }
            }
            FabricEvent::DomainControlUpdated { domain, head } => {
                let ts = now_epoch_ms();
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub {
                        watch: Some(sub), ..
                    } = &entry.state
                    else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.ensure_pubsub_watch(entry.pid) else {
                        continue;
                    };
                    let matches_domain = ((sub.include_parent
                        && entry.space.default_domain() == *domain)
                        || sub.domains.contains(domain))
                        && proc_ref.has_domain_mount(*domain, false);
                    if !matches_domain {
                        continue;
                    }
                    let event_json = serde_json::json!({
                        "kind": "domainUpdated",
                        "domainHex": hex::encode(domain.as_bytes()),
                        "controlHex": hex::encode(head.as_bytes()),
                        "publishedAtMs": ts,
                    })
                    .to_string();
                    out.push(ServiceEvent {
                        pid: entry.pid,
                        connection_id: entry.connection_id.clone(),
                        service_id: SRV_PUBSUB.to_owned(),
                        event_json,
                        binary_payload: None,
                    });
                }
            }
            FabricEvent::DropUserPayloadReceived { parent_domain, .. } => {
                let ts = now_epoch_ms();
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub {
                        watch: Some(sub), ..
                    } = &entry.state
                    else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.ensure_pubsub_watch(entry.pid) else {
                        continue;
                    };
                    if sub.include_parent
                        && entry.space.default_domain() == *parent_domain
                        && proc_ref.has_domain_mount(entry.space.default_domain(), false)
                    {
                        let event_json = serde_json::json!({
                            "kind": "domainsChanged",
                            "parentDomainHex": hex::encode(parent_domain.as_bytes()),
                            "publishedAtMs": ts,
                        })
                        .to_string();
                        out.push(ServiceEvent {
                            pid: entry.pid,
                            connection_id: entry.connection_id.clone(),
                            service_id: SRV_PUBSUB.to_owned(),
                            event_json,
                            binary_payload: None,
                        });
                    }
                }
            }
            _ => {}
        }
        out
    }

    fn matching_topic_targets(
        &self,
        space: SpaceId,
        topic: &str,
        exclude_conn_id: Option<&str>,
        pm: &ProcessManager,
    ) -> Vec<ServiceConnectionRecord> {
        let Ok(guard) = self.connections.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (conn_id, entry) in guard.iter() {
            if exclude_conn_id.is_some_and(|ex| ex == conn_id) {
                continue;
            }
            if entry.space != space {
                continue;
            }
            let ServiceConnectionState::Pubsub {
                watch: Some(sub), ..
            } = &entry.state
            else {
                continue;
            };
            if pm.ensure_pubsub_watch(entry.pid).is_err() {
                continue;
            }
            if sub.topics.iter().any(|p| topic_pattern_matches(p, topic)) {
                out.push(entry.record());
            }
        }
        out
    }
}

fn format_ephemeral_event_json(msg: &EphemeralMessage, path: Option<&str>) -> String {
    let class_str = match msg.target.class() {
        EphemeralClass::Presence => "Presence",
        EphemeralClass::EditDelta => "EditDelta",
    };
    serde_json::json!({
        "kind": "ephemeral",
        "domainHex": hex::encode(msg.domain.as_bytes()),
        "channel": msg.channel.as_str(),
        "class": class_str,
        "path": path,
        "objectHex": msg.target.object().map(|o| hex::encode(o.as_bytes())),
        "authorUserHex": hex::encode(msg.author.user.as_bytes()),
        "authorDeviceHex": hex::encode(msg.author.device.as_bytes()),
        "publishedAtMs": now_epoch_ms(),
    })
    .to_string()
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
        || s.starts_with("1.")
        || s.starts_with("^1.")
        || s.starts_with("~1.")
    {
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
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ClientError::invalid_input(format!("{key} must be a string")))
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

fn opt_bool(params: &Map<String, Value>, key: &str) -> Result<Option<bool>, ClientError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val
            .as_bool()
            .map(Some)
            .ok_or_else(|| ClientError::invalid_input(format!("{key} must be a boolean"))),
    }
}

fn opt_str_vec(params: &Map<String, Value>, key: &str) -> Result<Vec<String>, ClientError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    ClientError::invalid_input(format!("{key} entries must be strings"))
                })?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(ClientError::invalid_input(format!(
            "{key} must be an array"
        ))),
    }
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], ClientError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| ClientError::invalid_input(format!("invalid {label} hex")))?;
    bytes
        .try_into()
        .map_err(|_| ClientError::invalid_input(format!("{label} must be 32 bytes (64 hex chars)")))
}

fn domain_snapshot_to_json(info: &DomainInfoSnapshot, mount_point: Option<&str>) -> Value {
    let members: Vec<Value> = info
        .members
        .iter()
        .map(|(u, r)| {
            serde_json::json!({
                "userHex": hex::encode(u.as_bytes()),
                "role": match r {
                    Role::Owner => "owner",
                    Role::Manager => "manager",
                    Role::Editor => "editor",
                    Role::Viewer => "viewer",
                },
            })
        })
        .collect();
    let removed_members: Vec<String> = info
        .removed_members
        .iter()
        .map(|u| hex::encode(u.as_bytes()))
        .collect();
    serde_json::json!({
        "domainHex": hex::encode(info.domain.as_bytes()),
        "parentDomainHex": info.parent_domain.map(|d| hex::encode(d.as_bytes())),
        "ownerHex": hex::encode(info.owner.as_bytes()),
        "label": info.label,
        "appTag": info.app_tag,
        "mountPoint": mount_point,
        "memberCount": info.member_count(),
        "members": members,
        "parentAccessBlocked": info.parent_access_blocked,
        "removedMembers": removed_members,
        "cryptoReady": info.crypto_ready,
    })
}

fn ok_json(val: Value) -> ServiceCallResponse {
    ServiceCallResponse {
        result_json: val.to_string(),
        binary: None,
        pending_approval: None,
    }
}

pub async fn srv_connect(
    node_id: u64,
    pid: u64,
    service_id: String,
    version_range: Option<String>,
) -> Result<ServiceConnectionInfo, ClientError> {
    run_on_runtime(async move {
        if !is_supported_v1_range(version_range.as_deref()) {
            return Err(ClientError::invalid_input(format!(
                "unsupported service version range {:?}",
                version_range
            )));
        }
        let (fabric, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        let kind = ServiceKind::from_id(&service_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown host service '{service_id}'"))
        })?;
        let proc_ref = match kind {
            ServiceKind::Domains => pm
                .ensure_domains_any(pid)
                .map_err(|e| ClientError::from_vfs("srv.connect domains", &e))?,
            ServiceKind::DomainsGovernance => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect governance", &e))?;
                if !p.has_kernel_contract(KernelContract::DomainsGovernance) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks kernel.domains.governance@1 capability",
                    ));
                }
                p
            }
            ServiceKind::Pubsub => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect pubsub", &e))?;
                if !(p.has_capability(&GrantedCapability::kernel_srv(KernelContract::PubsubWatch))
                    || p.has_capability(&GrantedCapability::kernel_srv(
                        KernelContract::PubsubEphemeral,
                    )))
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks pubsub capability",
                    ));
                }
                p
            }
            ServiceKind::Pkg => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect pkg", &e))?;
                let needs_manage = service_id == KernelContract::PkgManage.as_str();
                let allowed = if needs_manage {
                    p.has_kernel_contract(KernelContract::PkgManage)
                } else {
                    p.has_kernel_contract(KernelContract::PkgRead)
                        || p.has_kernel_contract(KernelContract::PkgManage)
                        || p.has_kernel_contract(KernelContract::Wm)
                };
                if !allowed {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        format!("process lacks {service_id} capability"),
                    ));
                }
                p
            }
            ServiceKind::Spaces => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect spaces", &e))?;
                if !p.has_kernel_contract(KernelContract::SpacesRead) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks kernel.spaces.read@1 capability",
                    ));
                }
                p
            }
            ServiceKind::HostAssets => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect host.assets", &e))?;
                let needs_write = service_id == KernelContract::HostAssetsWrite.as_str();
                let allowed = if needs_write {
                    p.has_kernel_contract(KernelContract::HostAssetsWrite)
                } else {
                    p.has_kernel_contract(KernelContract::HostAssetsRead)
                        || p.has_kernel_contract(KernelContract::HostAssetsWrite)
                };
                if !allowed {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        format!("process lacks {service_id} capability"),
                    ));
                }
                p
            }
            ServiceKind::Media => pm
                .process(pid)
                .map_err(|e| ClientError::from_vfs("srv.connect media", &e))?,
            ServiceKind::Wm => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect wm", &e))?;
                if !p.has_kernel_contract(KernelContract::Wm) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks kernel.wm@1 capability",
                    ));
                }
                p
            }
            ServiceKind::PortalSecuritySpace => pm
                .ensure_security_action(pid, KernelContract::PortalSecuritySpace)
                .map_err(|e| ClientError::from_vfs("srv.connect portal.security.space", &e))?,
            ServiceKind::PortalSecurityAccount => pm
                .ensure_security_action(pid, KernelContract::PortalSecurityAccount)
                .map_err(|e| ClientError::from_vfs("srv.connect portal.security.account", &e))?,
        };
        let space = if kind.requires_process_space() {
            proc_ref
                .require_space()
                .map_err(|e| ClientError::from_vfs("srv.connect space", &e))?
        } else {
            proc_ref
                .space
                .unwrap_or_else(|| SpaceId::from_bytes([0u8; 32]))
        };
        let rec = service_bus.insert(&fabric, pid, space, proc_ref.app_id.clone(), kind)?;
        Ok(ServiceConnectionInfo {
            connection_id: rec.connection_id,
            service_id,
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
        let _ = service_bus.remove_for_pid(pid, &connection_id)?;
        Ok(())
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "service bus call carries caller identity, method payload, optional binary frame, and host-verified approval token"
)]
pub async fn srv_call(
    node_id: u64,
    pid: u64,
    connection_id: String,
    method: String,
    params_json: String,
    binary_payload: Option<Vec<u8>>,
    host_approval_id: Option<String>,
) -> Result<ServiceCallResponse, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        let conn = service_bus.get_for_pid(pid, &connection_id)?;
        let params = parse_params_object(&params_json)?;
        let approval_ref = host_approval_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match conn.kind {
            ServiceKind::Domains => {
                handle_domains_call(
                    &fabric,
                    &pm,
                    &service_bus,
                    &streaming,
                    &conn,
                    &method,
                    &params,
                )
                .await
            }
            ServiceKind::DomainsGovernance => {
                kernel_services::handle_domains_governance_call(
                    &fabric,
                    &pm,
                    &conn,
                    &method,
                    &params,
                    approval_ref,
                )
                .await
            }
            ServiceKind::Pubsub => {
                handle_pubsub_call(
                    &fabric,
                    &pm,
                    &service_bus,
                    &conn,
                    &method,
                    &params,
                    binary_payload,
                )
                .await
            }
            ServiceKind::Pkg => {
                kernel_services::handle_pkg_call(
                    node_id,
                    &fabric,
                    &pm,
                    &streaming,
                    &conn,
                    &method,
                    &params,
                    approval_ref,
                )
                .await
            }
            ServiceKind::Spaces => {
                kernel_services::handle_spaces_read_call(&fabric, &pm, &conn, &method).await
            }
            ServiceKind::HostAssets => {
                kernel_services::handle_host_assets_call(
                    &fabric,
                    &pm,
                    &conn,
                    &method,
                    &params,
                    binary_payload,
                )
                .await
            }
            ServiceKind::Media => {
                kernel_services::handle_media_call(&pm, &conn, &method, &params, binary_payload)
                    .await
            }
            ServiceKind::Wm => {
                kernel_services::handle_wm_call(
                    node_id, &fabric, &pm, &streaming, &conn, &method, &params,
                )
                .await
            }
            ServiceKind::PortalSecuritySpace => {
                kernel_services::handle_portal_security_call(
                    &pm,
                    &conn,
                    KernelContract::PortalSecuritySpace,
                    &method,
                    &params,
                )
                .await
            }
            ServiceKind::PortalSecurityAccount => {
                kernel_services::handle_portal_security_call(
                    &pm,
                    &conn,
                    KernelContract::PortalSecurityAccount,
                    &method,
                    &params,
                )
                .await
            }
        }
    })
    .await
}

fn resolve_domains_parent(
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    params: &Map<String, Value>,
) -> Result<AccessDomainId, ClientError> {
    let own_domain = conn.space.default_domain();
    let Some(raw) = opt_str(params, "spaceHex")? else {
        return Ok(own_domain);
    };
    let target_space = SpaceId::from_bytes(parse_hex_32(&raw, "spaceHex")?);
    let target_domain = target_space.default_domain();
    if target_domain == own_domain {
        return Ok(own_domain);
    }
    let proc_ref = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_vfs("domains target space", &e))?;
    if !proc_ref.has_capability(&GrantedCapability::kernel_srv(
        KernelContract::DomainsAllRead,
    )) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "spaceHex is outside process domain scope",
        ));
    }
    Ok(target_domain)
}

async fn handle_domains_call(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    service_bus: &Arc<ServiceBusState>,
    streaming: &Arc<StreamingSessionRegistry>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params: &Map<String, Value>,
) -> Result<ServiceCallResponse, ClientError> {
    let parent_domain = resolve_domains_parent(pm, conn, params)?;
    match method {
        "listChildren" => {
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.listChildren", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let children = fabric
                .list_children(parent_domain, Some(owner_tag))
                .await
                .map_err(|e| ClientError::from_fabric("domains.listChildren", &e))?;
            let items: Vec<Value> = children
                .iter()
                .map(|c| domain_snapshot_to_json(c, None))
                .collect();
            Ok(ok_json(serde_json::json!({ "domains": items })))
        }
        "createChild" => {
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.createChild", &e))?;
            let label = opt_str(params, "label")?;
            let member_hexes = opt_str_vec(params, "memberUserHexes")?;
            let do_mount = opt_bool(params, "mount")?.unwrap_or(true);
            let mount_point = opt_str(params, "mountPoint")?;
            // Fail-fast BEFORE creating the domain or sending invitations when mounting is requested!
            if do_mount {
                let _ = pm
                    .ensure_domains_read(conn.pid)
                    .map_err(|e| ClientError::from_vfs("domains.createChild mount precheck", &e))?;
            }
            let owner_tag = proc_ref.package_ref.domain_local_key();

            let local_user = fabric
                .local_user()
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild local_user", &e))?;
            let parsed_space_name = match label.as_deref() {
                Some(raw) if !raw.trim().is_empty() => Some(
                    SpaceName::parse(raw)
                        .map_err(|_| ClientError::invalid_input("invalid child domain label"))?,
                ),
                _ => None,
            };
            let mut initial_members = BTreeMap::new();
            let mut invitees = Vec::new();
            let mut seen = BTreeSet::new();
            seen.insert(local_user);
            for raw_hex in member_hexes {
                let u = UserId::from_bytes(parse_hex_32(&raw_hex, "memberUserHex")?);
                if seen.insert(u) {
                    initial_members.insert(u, GrantableRole::Editor);
                    invitees.push(u);
                }
            }
            let mut child_bytes = [0u8; 32];
            fabric.fill_random(&mut child_bytes);
            let child_domain = AccessDomainId::from_bytes(child_bytes);
            fabric
                .create_domain(DomainGenesisSpec {
                    domain: child_domain,
                    parent_domain: Some(parent_domain),
                    initial_members,
                })
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild create_domain", &e))?;

            let mut nonce = [0u8; 32];
            fabric.fill_random(&mut nonce);
            let dir_type = TypeId::new(TYPE_CORE_DIR)
                .map_err(|e| ClientError::internal(format!("core.dir type: {e}")))?;
            let init_op = DirOpV1::InitializeSpace {
                space_name: parsed_space_name,
            };
            let payload = RecordPayloadV1::Inline(
                InlinePayload::new(init_op.to_canonical_bytes())
                    .map_err(|e| ClientError::internal(format!("core.dir payload: {e:?}")))?,
            );
            let spec = ObjectGenesisV1 {
                type_id: dir_type,
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
                    .map_err(|e| ClientError::internal(format!("core.dir dag policy: {e:?}")))?,
                flags: ObjectFlags::NONE,
                creator_user: local_user,
                creation_nonce: nonce,
                initial_content_root: Some(payload.content_root()),
            };
            let (root_dir, _) = fabric
                .create_object(
                    child_domain,
                    spec,
                    Some(payload),
                    BoundedCanonicalSet::empty(),
                )
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild root_dir", &e))?;
            fabric
                .apply_domain_control(
                    child_domain,
                    DomainControlOp::SetDomainRoot {
                        root_object: root_dir,
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild set_root", &e))?;
            fabric
                .apply_domain_control(
                    child_domain,
                    DomainControlOp::SetDomainMeta {
                        label,
                        app_tag: Some(owner_tag),
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild set_meta", &e))?;
            if !invitees.is_empty() {
                fabric
                    .invite_child_members(parent_domain, child_domain, invitees)
                    .await
                    .map_err(|e| {
                        ClientError::from_fabric("domains.createChild invite_child_members", &e)
                    })?;
            }
            let mounted_path = if do_mount {
                let (mp, _) = pm
                    .mount_child_domain(conn.pid, child_domain, mount_point.as_deref(), true)
                    .await
                    .map_err(|e| ClientError::from_vfs("domains.createChild mount", &e))?;
                Some(mp)
            } else {
                None
            };
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild info", &e))?
                .ok_or_else(|| ClientError::internal("created child domain missing"))?;
            Ok(ok_json(domain_snapshot_to_json(
                &info,
                mounted_path.as_deref(),
            )))
        }
        "mountChild" => {
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.mountChild", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let domain_hex = req_str(params, "domainHex")?;
            let child_domain = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domainHex")?);
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.mountChild info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            let mount_point = opt_str(params, "mountPoint")?;
            let writable = opt_bool(params, "writable")?.unwrap_or(true);
            let (mp, eff_writable) = pm
                .mount_child_domain(conn.pid, child_domain, mount_point.as_deref(), writable)
                .await
                .map_err(|e| ClientError::from_vfs("domains.mountChild", &e))?;
            Ok(ok_json(serde_json::json!({
                "domainHex": hex::encode(child_domain.as_bytes()),
                "mountPoint": mp,
                "writable": eff_writable,
            })))
        }
        "unmountChild" => {
            pm.ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.unmountChild", &e))?;
            let mp = match opt_str(params, "mountPoint")? {
                Some(p) => p,
                None => {
                    let domain_hex = req_str(params, "domainHex")?;
                    let d = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domainHex")?);
                    format!("/domains/{}", hex::encode(d.as_bytes()))
                }
            };
            let unmounted_domain = pm
                .unmount_child_domain(conn.pid, &mp)
                .map_err(|e| ClientError::from_vfs("domains.unmountChild", &e))?;
            if let Some(domain) = unmounted_domain {
                service_bus.prune_unmounted_domain_for_pid(conn.pid, domain, pm);
                if let Ok(proc_ref) = pm.process(conn.pid) {
                    let epoch = proc_ref.namespace.mount_revocation_epoch();
                    streaming
                        .abort_stale_vfs_writes_for_pid(fabric, conn.pid, epoch)
                        .await;
                }
            }
            Ok(ok_json(
                serde_json::json!({ "unmounted": unmounted_domain.is_some() }),
            ))
        }
        "inviteMembers" => {
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.inviteMembers", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let domain_hex = req_str(params, "domainHex")?;
            let child_domain = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domainHex")?);
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.inviteMembers info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            let role = match opt_str(params, "role")?.as_deref() {
                None | Some("editor") => GrantableRole::Editor,
                Some("manager") => GrantableRole::Manager,
                Some("viewer") => GrantableRole::Viewer,
                Some(other) => {
                    return Err(ClientError::invalid_input(format!(
                        "invalid member role '{other}'"
                    )));
                }
            };
            let member_hexes = opt_str_vec(params, "memberUserHexes")?;
            let mut users = Vec::with_capacity(member_hexes.len());
            for raw_hex in member_hexes {
                let u = UserId::from_bytes(parse_hex_32(&raw_hex, "memberUserHex")?);
                fabric
                    .apply_domain_control(
                        child_domain,
                        DomainControlOp::SetMemberRole { user: u, role },
                    )
                    .await
                    .map_err(|e| ClientError::from_fabric("domains.inviteMembers add", &e))?;
                users.push(u);
            }
            if !users.is_empty() {
                fabric
                    .invite_child_members(parent_domain, child_domain, users)
                    .await
                    .map_err(|e| ClientError::from_fabric("domains.inviteMembers deliver", &e))?;
            }
            let updated = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.inviteMembers reload", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            Ok(ok_json(domain_snapshot_to_json(&updated, None)))
        }
        "removeMember" => {
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.removeMember", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let domain_hex = req_str(params, "domainHex")?;
            let user_hex = req_str(params, "userHex")?;
            let child_domain = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domainHex")?);
            let user = UserId::from_bytes(parse_hex_32(&user_hex, "userHex")?);
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.removeMember info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            fabric
                .apply_domain_control(child_domain, DomainControlOp::RemoveMember { user })
                .await
                .map_err(|e| ClientError::from_fabric("domains.removeMember", &e))?;
            Ok(ok_json(serde_json::json!({ "removed": true })))
        }
        "advanceParentAnchor" => {
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.advanceParentAnchor", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let domain_hex = req_str(params, "domainHex")?;
            let child_domain = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domainHex")?);
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.advanceParentAnchor info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            let cid = fabric
                .apply_domain_control(child_domain, DomainControlOp::AdvanceParentAnchor)
                .await
                .map_err(|e| ClientError::from_fabric("domains.advanceParentAnchor", &e))?;
            Ok(ok_json(serde_json::json!({
                "controlHex": hex::encode(cid.as_bytes()),
            })))
        }
        "syncDomains" => {
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.syncDomains", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            fabric
                .trigger_sync()
                .await
                .map_err(|e| ClientError::from_fabric("domains.syncDomains", &e))?;
            let children = fabric
                .list_children(parent_domain, Some(owner_tag))
                .await
                .map_err(|e| ClientError::from_fabric("domains.syncDomains list", &e))?;
            let items: Vec<Value> = children
                .iter()
                .map(|c| domain_snapshot_to_json(c, None))
                .collect();
            Ok(ok_json(serde_json::json!({ "domains": items })))
        }
        other => Err(ClientError::not_found(format!(
            "unknown sys.domains@1 method '{other}'"
        ))),
    }
}

async fn validate_authorized_domain(
    fabric: &Arc<dyn FabricFacade>,
    proc_ref: &AppProcess,
    own_space: SpaceId,
    raw_hex: Option<&str>,
    require_writable: bool,
) -> Result<AccessDomainId, ClientError> {
    let own_domain = own_space.default_domain();
    let domain = match raw_hex.map(str::trim).filter(|s| !s.is_empty()) {
        None => own_domain,
        Some(hex_str) => AccessDomainId::from_bytes(parse_hex_32(hex_str, "domainHex")?),
    };
    let info = fabric
        .domain_info(domain)
        .await
        .map_err(|e| ClientError::from_fabric("pubsub domain_info", &e))?
        .ok_or_else(|| ClientError::not_found("unknown domain"))?;
    if info.local_role.is_none() {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "local user is not an active member of this domain",
        ));
    }
    if domain != own_domain {
        let mounted_root =
            info.parent_domain.is_none() && proc_ref.has_domain_mount(domain, require_writable);
        if !mounted_root {
            let allowed_parent = info.parent_domain == Some(own_domain)
                || info
                    .parent_domain
                    .is_some_and(|parent| proc_ref.has_domain_mount(parent, false));
            if !allowed_parent {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "domain is outside process space scope",
                ));
            }
            if !proc_ref.has_domain_mount(domain, require_writable) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain is not mounted with required access in this process",
                ));
            }
        }
    } else if require_writable && !proc_ref.has_domain_mount(own_domain, true) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "process lacks a writable mount in this space for EditDelta publish",
        ));
    }
    if require_writable
        && (info.parent_access_blocked || !info.local_role.is_some_and(|r| r.can_edit()))
    {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "domain is read-only",
        ));
    }
    Ok(domain)
}

async fn handle_pubsub_call(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    service_bus: &Arc<ServiceBusState>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params: &Map<String, Value>,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "watch" => {
            let proc_ref = pm
                .ensure_pubsub_watch(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.watch", &e))?;
            let has_parent_mount = proc_ref.has_domain_mount(conn.space.default_domain(), false);
            let include_parent = match opt_bool(params, "includeParent")? {
                Some(true) if !has_parent_mount => {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "parent space watch requires an active mount in the parent space",
                    ));
                }
                Some(v) => v,
                None => has_parent_mount,
            };
            let raw_domains = opt_str_vec(params, "domains")?;
            let mut domains = BTreeSet::new();
            for dh in raw_domains {
                let authorized =
                    validate_authorized_domain(fabric, &proc_ref, conn.space, Some(&dh), false)
                        .await?;
                if !proc_ref.has_domain_mount(authorized, false) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pubsub.watch requires an active VFS mount in the watched domain",
                    ));
                }
                domains.insert(authorized);
            }
            let raw_topics = opt_str_vec(params, "topics")?;
            let mut topics = BTreeSet::new();
            for t in raw_topics {
                validate_event_topic(&t, true)
                    .map_err(|e| ClientError::from_vfs("pubsub.watch topic", &e))?;
                topics.insert(t);
            }
            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let entry = guard.get_mut(&conn.connection_id).ok_or_else(|| {
                ClientError::not_found(format!(
                    "unknown service connection '{}'",
                    conn.connection_id
                ))
            })?;
            let ServiceConnectionState::Pubsub { watch, .. } = &mut entry.state else {
                return Err(ClientError::internal(
                    "non-pubsub connection dispatched to pubsub",
                ));
            };
            let sub = watch.get_or_insert_with(WatchSubscription::default);
            sub.include_parent = include_parent;
            for d in domains {
                if sub.domains.len() < MAX_SUBS_PER_CONN {
                    sub.domains.insert(d);
                }
            }
            for t in topics {
                if sub.topics.len() < MAX_SUBS_PER_CONN {
                    sub.topics.insert(t);
                }
            }
            let domain_hexes: Vec<String> = sub
                .domains
                .iter()
                .map(|d| hex::encode(d.as_bytes()))
                .collect();
            let topic_list: Vec<String> = sub.topics.iter().cloned().collect();
            Ok(ok_json(serde_json::json!({
                "includeParent": sub.include_parent,
                "domains": domain_hexes,
                "topics": topic_list,
            })))
        }
        "unwatch" => {
            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            if let Some(entry) = guard.get_mut(&conn.connection_id)
                && let ServiceConnectionState::Pubsub { watch, .. } = &mut entry.state
            {
                *watch = None;
            }
            Ok(ok_json(serde_json::json!({ "unwatched": true })))
        }
        "subscribe" => {
            // A5: Subscribing to ephemeral channels (Presence/EditDelta) requires CAP_PUBSUB_EPHEMERAL!
            let proc_ref = pm
                .ensure_pubsub_ephemeral(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.subscribe", &e))?;
            let raw_channel = req_str(params, "channel")?;
            let channel = EphemeralChannel::new(raw_channel)
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let raw_path = opt_str(params, "path")?;
            let (domain, scope, response_path) = match raw_path {
                Some(raw) => {
                    let vfs_path = VfsPath::parse(&raw)
                        .map_err(|e| ClientError::from_vfs("pubsub.subscribe path", &e))?;
                    let binding = proc_ref
                        .resolve_ephemeral_binding(&vfs_path, false)
                        .await
                        .map_err(|e| ClientError::from_vfs("pubsub.subscribe bind", &e))?;
                    let domain = binding.domain;
                    let canonical = vfs_path.as_str().to_owned();
                    (
                        domain,
                        EphemeralSubScope::ObjectBound {
                            path: vfs_path,
                            binding,
                        },
                        Some(canonical),
                    )
                }
                None => {
                    let dh = opt_str(params, "domainHex")?;
                    let d = validate_authorized_domain(
                        fabric,
                        &proc_ref,
                        conn.space,
                        dh.as_deref(),
                        false,
                    )
                    .await?;
                    (d, EphemeralSubScope::DomainWide, None)
                }
            };
            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let entry = guard.get_mut(&conn.connection_id).ok_or_else(|| {
                ClientError::not_found(format!(
                    "unknown service connection '{}'",
                    conn.connection_id
                ))
            })?;
            let ServiceConnectionState::Pubsub {
                ephemeral: list, ..
            } = &mut entry.state
            else {
                return Err(ClientError::internal(
                    "non-pubsub connection dispatched to pubsub",
                ));
            };
            list.retain(|s| {
                let same_scope = match (&s.scope, &scope) {
                    (EphemeralSubScope::DomainWide, EphemeralSubScope::DomainWide) => true,
                    (
                        EphemeralSubScope::ObjectBound { path: a, .. },
                        EphemeralSubScope::ObjectBound { path: b, .. },
                    ) => a == b,
                    _ => false,
                };
                !(s.domain == domain && s.channel == channel && same_scope)
            });
            if list.len() >= MAX_SUBS_PER_CONN {
                return Err(ClientError::new(
                    ClientErrorCode::Conflict,
                    "too many ephemeral subscriptions on connection",
                ));
            }
            let channel_name = channel.as_str().to_owned();
            list.push(EphemeralSubscription {
                domain,
                channel,
                scope,
            });
            Ok(ok_json(serde_json::json!({
                "domainHex": hex::encode(domain.as_bytes()),
                "channel": channel_name,
                "path": response_path,
            })))
        }
        "unsubscribe" => {
            let channel = opt_str(params, "channel")?;
            let domain_hex = opt_str(params, "domainHex")?;
            let domain = domain_hex
                .as_deref()
                .map(|h| parse_hex_32(h, "domainHex").map(AccessDomainId::from_bytes))
                .transpose()?;
            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let removed = if let Some(entry) = guard.get_mut(&conn.connection_id)
                && let ServiceConnectionState::Pubsub {
                    ephemeral: list, ..
                } = &mut entry.state
            {
                let before = list.len();
                list.retain(|s| {
                    let chan_match = channel.as_deref().is_none_or(|c| s.channel.as_str() == c);
                    let dom_match = domain.is_none_or(|d| s.domain == d);
                    !(chan_match && dom_match)
                });
                before.saturating_sub(list.len())
            } else {
                0
            };
            Ok(ok_json(serde_json::json!({ "removed": removed })))
        }
        "publish" => {
            let proc_ref = pm
                .ensure_pubsub_ephemeral(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.publish", &e))?;
            if let Some(topic) = opt_str(params, "topic")? {
                validate_event_topic(&topic, false)
                    .map_err(|e| ClientError::from_vfs("pubsub.publish topic", &e))?;
                let payload_val = params.get("payload").cloned().unwrap_or(Value::Null);
                let ts = now_epoch_ms();
                let targets = service_bus.matching_topic_targets(
                    conn.space,
                    &topic,
                    Some(&conn.connection_id),
                    pm,
                );
                let event_json = serde_json::json!({
                    "kind": "topic",
                    "topic": topic,
                    "senderAppId": conn.app_id,
                    "senderPid": conn.pid,
                    "spaceHex": hex::encode(conn.space.as_bytes()),
                    "publishedAtMs": ts,
                    "payload": payload_val,
                })
                .to_string();
                let delivered = targets.len();
                for target in targets {
                    service_bus.emit_local_event(ServiceEvent {
                        pid: target.pid,
                        connection_id: target.connection_id,
                        service_id: SRV_PUBSUB.to_owned(),
                        event_json: event_json.clone(),
                        binary_payload: binary_payload.clone(),
                    });
                }
                return Ok(ok_json(serde_json::json!({ "delivered": delivered })));
            }

            let raw_channel = req_str(params, "channel")?;
            let channel = EphemeralChannel::new(raw_channel)
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let class = match opt_str(params, "class")?.as_deref() {
                None | Some("Presence") | Some("presence") => EphemeralClass::Presence,
                Some("EditDelta") | Some("edit_delta") => EphemeralClass::EditDelta,
                Some(other) => {
                    return Err(ClientError::invalid_input(format!(
                        "invalid ephemeral class '{other}'"
                    )));
                }
            };
            let path = opt_str(params, "path")?;
            let (domain, target) = match &path {
                Some(raw_path) => {
                    let vfs_path = VfsPath::parse(raw_path)
                        .map_err(|e| ClientError::from_vfs("pubsub.publish path", &e))?;
                    let req_write = matches!(class, EphemeralClass::EditDelta);
                    let b = proc_ref
                        .resolve_ephemeral_binding(&vfs_path, req_write)
                        .await
                        .map_err(|e| ClientError::from_vfs("pubsub.publish bind", &e))?;
                    if req_write {
                        let info = fabric
                            .domain_info(b.domain)
                            .await
                            .map_err(|e| ClientError::from_fabric("pubsub domain_info", &e))?
                            .ok_or_else(|| ClientError::not_found("unknown domain"))?;
                        let Some(role) = info.local_role else {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "local user is not an active member of this domain",
                            ));
                        };
                        if info.parent_access_blocked || !role.can_edit() {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "domain is read-only",
                            ));
                        }
                        let recs = fabric
                            .list_object_records(b.domain, b.object)
                            .await
                            .map_err(|e| ClientError::from_fabric("pubsub object records", &e))?;
                        if let Some(genesis) = extract_object_genesis(&recs) {
                            let base_policy = match genesis.write_policy {
                                WritePolicy::Direct(base)
                                | WritePolicy::SubkeyAuthorOnly { base } => base,
                            };
                            let allowed = match base_policy {
                                BaseWritePolicy::ManagersOnly | BaseWritePolicy::Group(_) => {
                                    role.is_manager_or_owner()
                                }
                                BaseWritePolicy::AuthorOnly => {
                                    let local_user = fabric
                                        .local_user()
                                        .await
                                        .map_err(|e| ClientError::from_fabric("local_user", &e))?;
                                    local_user == genesis.creator_user
                                }
                                BaseWritePolicy::DomainEditors => role.can_edit(),
                            };
                            if !allowed {
                                return Err(ClientError::new(
                                    ClientErrorCode::PermissionDenied,
                                    "object write policy forbids EditDelta publish",
                                ));
                            }
                        }
                    }
                    let target = match class {
                        EphemeralClass::Presence => EphemeralTarget::Presence {
                            object: Some(b.object),
                        },
                        EphemeralClass::EditDelta => {
                            EphemeralTarget::EditDelta { object: b.object }
                        }
                    };
                    (b.domain, target)
                }
                None => {
                    if matches!(class, EphemeralClass::EditDelta) {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "EditDelta publish requires an explicit mounted object path",
                        ));
                    }
                    let dh = opt_str(params, "domainHex")?;
                    let d = validate_authorized_domain(
                        fabric,
                        &proc_ref,
                        conn.space,
                        dh.as_deref(),
                        false,
                    )
                    .await?;
                    (d, EphemeralTarget::Presence { object: None })
                }
            };
            let raw_payload = match binary_payload {
                Some(bytes) => bytes,
                None => match opt_str(params, "payloadJson")? {
                    Some(s) => s.into_bytes(),
                    None => params
                        .get("payload")
                        .map(ToString::to_string)
                        .unwrap_or_default()
                        .into_bytes(),
                },
            };
            let payload = EphemeralPayload::new(raw_payload)
                .map_err(|_| ClientError::invalid_input("ephemeral payload exceeds size limit"))?;
            fabric
                .publish_ephemeral(EphemeralPublishRequest {
                    domain,
                    channel,
                    target,
                    payload,
                })
                .await
                .map_err(|e| ClientError::from_fabric("pubsub.publish", &e))?;
            Ok(ok_json(serde_json::json!({ "published": true })))
        }
        other => Err(ClientError::not_found(format!(
            "unknown sys.pubsub@1 method '{other}'"
        ))),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::runtime_services::instances::LaunchOrigin;
    use crate::runtime_services::manifest::{
        ApprovedMount, CAP_SRV_CONNECT, CAP_VFS_MOUNT, CONTRACT_SURFACE_WM,
    };
    const PKG_WORKBENCH: &str = "sys.workbench";
    use crate::runtime_services::package::PackageAvailabilityScope;
    use crate::runtime_services::process::TargetKind;
    use crate::runtime_services::sys_tree::SysTree;
    use crate::vfs::SpaceVfsBackend;
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
    };
    use peer_fabric::{DeviceRef, FabricNode, PeerCaps, ProtocolFlags, StorageClass};
    use space_vfs::{MemoryBackend, VfsBackend, VfsWritePolicy};
    use std::num::NonZeroU32;

    /// A5: Watch-only PIDs (`CAP_PUBSUB_WATCH` without `CAP_PUBSUB_EPHEMERAL`) MUST be rejected on
    /// `pubsub.subscribe` and NEVER receive `EphemeralReceived`. Domain-wide unbound subscriptions
    /// with `CAP_PUBSUB_EPHEMERAL` MUST receive domain-wide `Presence` (`object: None`) ONLY and
    /// NEVER `EditDelta` or object-bound payloads; object-bound subscriptions MUST stop receiving
    /// immediately once the mount is revoked (epoch bumps).
const TEST_ICON_WEBP: &[u8] = &[
        82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0,
        7, 208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
    ];

    #[tokio::test]
    async fn a5_ephemeral_subscribe_and_dispatch_enforce_capability_and_object_binding() {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(9, 1_760_000_000_000));
        let user = UserIdentity::from_seed([9; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [99; 32]);
        let endpoint = EndpointId::from_bytes([9; 32]);
        let local = LocalNode::boot_from_store(
            device.clone(),
            hub.register_endpoint(endpoint),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([109; 32])),
            env as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        local
            .apply_user_control(UserControlRecordV1::sign(
                &user,
                0,
                UserControlOp::AuthorizeDevice {
                    device: device.device_id(),
                    hpke_pubkey: device.hpke_public_key(),
                },
            ))
            .await
            .expect("auth own device");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nonzero"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let _tasks = fabric.spawn_handlers();
        let facade: Arc<dyn FabricFacade> = Arc::clone(&fabric) as Arc<dyn FabricFacade>;

        let space = SpaceId::from_bytes([0x55; 32]);
        let os = crate::SpaceOs::new(Arc::clone(&facade));
        let _space_handle = os
            .create_space(
                space.default_domain(),
                "PubSub Space",
                "/space",
                BTreeMap::new(),
                [9; 32],
            )
            .await
            .expect("create space");

        let sys_mem = Arc::new(MemoryBackend::new());
        sys_mem
            .mkdir(&VfsPath::parse("/apps").expect("p"))
            .await
            .expect("mkdir");
        sys_mem
            .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
            .await
            .expect("mkdir");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
                serde_json::json!({
                    "name": PKG_WORKBENCH,
                    "version": "1.0.0",
                    "spaceApp": {
                        "schemaVersion": 1,
                        "scope": "home",
                        "displayName": { "en": "Workbench" },
                        "icon": "assets/icon.webp",
                        "entry": "index.html",
                        "provides": [CONTRACT_SURFACE_WM],
                        "capabilities": [
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage workbench surfaces" } }
                        ]
                    }
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .expect("workbench manifest");
        sys_mem
            .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
            .await
            .expect("mkdir assets");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("workbench icon");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
                b"<html>workbench</html>",
            )
            .await
            .expect("workbench html");
        let pm = Arc::new(ProcessManager::with_sys_tree(
            Arc::clone(&facade),
            Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
        ));

        let space_backend = SpaceVfsBackend::for_space(Arc::clone(&facade), space);
        space_backend
            .mkdir(&VfsPath::parse("/files/docs").expect("p"))
            .await
            .expect("mkdir docs");
        space_backend
            .write(&VfsPath::parse("/files/docs/note.md").expect("p"), b"hello")
            .await
            .expect("write note");
        let note_ref = space_backend
            .resolve_object_ref(&VfsPath::parse("/files/docs/note.md").expect("p"))
            .await
            .expect("resolve note");

        for (app_id, contracts) in [
            ("org.example.watchonly", vec![KernelContract::PubsubWatch]),
            ("org.example.ephemeral", vec![KernelContract::PubsubEphemeral]),
        ] {
            let root = VfsPath::parse(&format!("/apps/{app_id}")).expect("p");
            space_backend
                .mkdir_with_policy(&root, VfsWritePolicy::ManagersOnly)
                .await
                .expect("mkdir app");
            space_backend
                .mkdir_with_policy(
                    &root.join_segment("assets").expect("p"),
                    VfsWritePolicy::ManagersOnly,
                )
                .await
                .expect("mkdir assets");
            space_backend
                .write(
                    &VfsPath::parse(&format!("/apps/{app_id}/assets/icon.webp")).expect("p"),
                    TEST_ICON_WEBP,
                )
                .await
                .expect("write icon");
            let mut cap_specs: Vec<serde_json::Value> = contracts
                .iter()
                .map(|c| serde_json::json!({ "id": CAP_SRV_CONNECT, "arguments": { "contracts": [c.as_str()] } }))
                .collect();
            cap_specs.push(serde_json::json!({
                "id": CAP_VFS_MOUNT,
                "arguments": {
                    "scope": "current_space",
                    "node": "files",
                    "mode": "ro",
                    "mountPoint": "/docs",
                    "subpath": "/docs"
                },
                "reason": { "en": "Read docs" }
            }));
            space_backend
                .write(
                    &root.join_segment("package.json").expect("p"),
                    serde_json::json!({
                        "name": app_id,
                        "version": "1.0.0",
                        "spaceApp": {
                            "schemaVersion": 1,
                            "displayName": { "en": app_id },
                            "icon": "assets/icon.webp",
                            "entry": "index.html",
                            "capabilities": cap_specs
                        }
                    })
                    .to_string()
                    .as_bytes(),
                )
                .await
                .expect("write manifest");
            space_backend
                .write(
                    &root.join_segment("index.html").expect("p"),
                    b"<html>app</html>",
                )
                .await
                .expect("write html");
            let mut approved_caps: Vec<String> = contracts
                .into_iter()
                .map(|c| GrantedCapability::kernel_srv(c).to_key())
                .collect();
            approved_caps.push("vfs:mount:current_space:files:ro:/docs".to_owned());
            pm.install_from_source(
                space,
                Some(space),
                app_id,
                vec![ApprovedMount {
                    mount_point: "/docs".to_owned(),
                    space_subpath: "/docs".to_owned(),
                    writable: false,
                }],
                approved_caps,
                PackageAvailabilityScope::SpaceScoped,
                1_000,
            )
            .await
            .expect("install app");
        }

        let workbench = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("workbench");
        let (watch_proc, _) = pm
            .spawn_instance_in_domain(
                workbench.pid,
                Some(space),
                None,
                "org.example.watchonly",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("watch proc");
        let watch_proc = watch_proc.expect("watch proc launched");
        let (eph_proc, _) = pm
            .spawn_instance_in_domain(
                workbench.pid,
                Some(space),
                None,
                "org.example.ephemeral",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("ephemeral proc");
        let eph_proc = eph_proc.expect("ephemeral proc launched");

        let bus = Arc::new(ServiceBusState::new());
        let watch_conn = bus
            .insert(
                &facade,
                watch_proc.pid,
                space,
                "org.example.watchonly".to_owned(),
                ServiceKind::Pubsub,
            )
            .expect("watch conn");
        let eph_conn = bus
            .insert(
                &facade,
                eph_proc.pid,
                space,
                "org.example.ephemeral".to_owned(),
                ServiceKind::Pubsub,
            )
            .expect("eph conn");

        // 1. Watch-only PID calling `subscribe` MUST be rejected with PermissionDenied!
        let mut sub_params = Map::new();
        sub_params.insert("channel".to_owned(), Value::String("collab".to_owned()));
        let err = handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &watch_conn,
            "subscribe",
            &sub_params,
            None,
        )
        .await
        .expect_err("watch-only PID must not subscribe to ephemeral channel");
        assert_eq!(err.code, ClientErrorCode::PermissionDenied);

        // 2. Ephemeral PID subscribes domain-wide (no `path`).
        handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &eph_conn,
            "subscribe",
            &sub_params,
            None,
        )
        .await
        .expect("domain-wide subscribe");

        let author = DeviceRef {
            user: user.user_id(),
            device: device.device_id(),
        };
        let presence_domain_wide = FabricEvent::EphemeralReceived(EphemeralMessage {
            domain: space.default_domain(),
            channel: EphemeralChannel::new("collab").expect("channel"),
            target: EphemeralTarget::Presence { object: None },
            author,
            payload: EphemeralPayload::new(b"online".to_vec()).expect("payload"),
        });
        let edit_delta_object = FabricEvent::EphemeralReceived(EphemeralMessage {
            domain: space.default_domain(),
            channel: EphemeralChannel::new("collab").expect("channel"),
            target: EphemeralTarget::EditDelta {
                object: note_ref.object,
            },
            author,
            payload: EphemeralPayload::new(b"secret-delta".to_vec()).expect("payload"),
        });
        let presence_object_scoped = FabricEvent::EphemeralReceived(EphemeralMessage {
            domain: space.default_domain(),
            channel: EphemeralChannel::new("collab").expect("channel"),
            target: EphemeralTarget::Presence {
                object: Some(note_ref.object),
            },
            author,
            payload: EphemeralPayload::new(b"cursor-in-secret-doc".to_vec()).expect("payload"),
        });

        // Domain-wide unbound sub receives domain-wide Presence ONLY!
        let ev_presence = bus.dispatch_fabric_event(&presence_domain_wide, &pm);
        assert_eq!(ev_presence.len(), 1);
        assert_eq!(ev_presence[0].pid, eph_proc.pid);

        // Domain-wide unbound sub receives ZERO EditDelta or object-scoped Presence!
        assert!(
            bus.dispatch_fabric_event(&edit_delta_object, &pm)
                .is_empty(),
            "unbound subscription must NEVER receive EditDelta"
        );
        assert!(
            bus.dispatch_fabric_event(&presence_object_scoped, &pm)
                .is_empty(),
            "unbound subscription must NEVER receive object-scoped payload"
        );

        // 3. Now subscribe with an explicit readable path `/docs/note.md` -> receives EditDelta!
        let mut bound_params = Map::new();
        bound_params.insert("channel".to_owned(), Value::String("collab".to_owned()));
        bound_params.insert("path".to_owned(), Value::String("/docs/note.md".to_owned()));
        handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &eph_conn,
            "subscribe",
            &bound_params,
            None,
        )
        .await
        .expect("object-bound subscribe");

        let ev_bound = bus.dispatch_fabric_event(&edit_delta_object, &pm);
        assert_eq!(ev_bound.len(), 1);
        assert_eq!(
            ev_bound[0].binary_payload.as_deref(),
            Some(b"secret-delta".as_slice())
        );

        // 4. Revoke `/docs` mount capability -> mount revocation epoch bumps -> EditDelta immediately stops!
        pm.permissions_revoke_self(
            eph_proc.pid,
            &crate::runtime_services::model::PermissionTargetInput::Capability {
                key: "vfs:mount:current_space:files:ro:/docs".to_owned(),
            },
        )
        .await
        .expect("revoke mount capability");
        assert!(
            bus.dispatch_fabric_event(&edit_delta_object, &pm)
                .is_empty(),
            "revoking mount must immediately halt object-bound ephemeral delivery"
        );
    }

    #[tokio::test]
    async fn edit_delta_enforces_object_path_write_policy_and_prune_refreshes_epoch() {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(19, 1_760_000_000_000));
        let user = UserIdentity::from_seed([19; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [119; 32]);
        let endpoint = EndpointId::from_bytes([19; 32]);
        let local = LocalNode::boot_from_store(
            device.clone(),
            hub.register_endpoint(endpoint),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([129; 32])),
            env as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        local
            .apply_user_control(UserControlRecordV1::sign(
                &user,
                0,
                UserControlOp::AuthorizeDevice {
                    device: device.device_id(),
                    hpke_pubkey: device.hpke_public_key(),
                },
            ))
            .await
            .expect("auth own device");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nonzero"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let _tasks = fabric.spawn_handlers();
        let facade: Arc<dyn FabricFacade> = Arc::clone(&fabric) as Arc<dyn FabricFacade>;

        let space = SpaceId::from_bytes([0x66; 32]);
        let os = crate::SpaceOs::new(Arc::clone(&facade));
        let _space_handle = os
            .create_space(
                space.default_domain(),
                "EditDeltaPolicy",
                "/space",
                BTreeMap::new(),
                [19; 32],
            )
            .await
            .expect("create space");

        let sys_mem = Arc::new(MemoryBackend::new());
        sys_mem
            .mkdir(&VfsPath::parse("/apps").expect("p"))
            .await
            .expect("mkdir");
        sys_mem
            .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
            .await
            .expect("mkdir");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
                serde_json::json!({
                    "name": PKG_WORKBENCH,
                    "version": "1.0.0",
                    "spaceApp": {
                        "schemaVersion": 1,
                        "scope": "home",
                        "displayName": { "en": "Workbench" },
                        "icon": "assets/icon.webp",
                        "entry": "index.html",
                        "provides": [CONTRACT_SURFACE_WM],
                        "capabilities": [
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage workbench surfaces" } }
                        ]
                    }
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .expect("workbench manifest");
        sys_mem
            .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
            .await
            .expect("mkdir assets");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("workbench icon");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
                b"<html>workbench</html>",
            )
            .await
            .expect("workbench html");
        let pm = Arc::new(ProcessManager::with_sys_tree(
            Arc::clone(&facade),
            Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
        ));

        let space_backend = SpaceVfsBackend::for_space(Arc::clone(&facade), space);
        space_backend
            .mkdir(&VfsPath::parse("/files/docs").expect("p"))
            .await
            .expect("mkdir docs");
        space_backend
            .mkdir(&VfsPath::parse("/files/extra").expect("p"))
            .await
            .expect("mkdir extra");
        space_backend
            .write(&VfsPath::parse("/files/docs/note.md").expect("p"), b"hello")
            .await
            .expect("write note");
        let note_ref = space_backend
            .resolve_object_ref(&VfsPath::parse("/files/docs/note.md").expect("p"))
            .await
            .expect("resolve note");

        let app_id = "org.example.ephem";
        let manifest = serde_json::json!({
            "name": app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "EphemPolicy" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PubsubEphemeral.as_str()] } },
                    { "id": CAP_VFS_MOUNT, "arguments": { "scope": "current_space", "node": "files", "mode": "rw", "mountPoint": "/docs", "subpath": "/docs" }, "reason": { "en": "Edit docs" } },
                    { "id": CAP_VFS_MOUNT, "arguments": { "scope": "current_space", "node": "files", "mode": "rw", "mountPoint": "/extra", "subpath": "/extra" }, "reason": { "en": "Edit extra" } }
                ]
            }
        });
        let app_dir = VfsPath::parse(&format!("/apps/{app_id}")).expect("p");
        space_backend
            .mkdir_with_policy(&app_dir, VfsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir app");
        space_backend
            .mkdir_with_policy(
                &app_dir.join_segment("assets").expect("p"),
                VfsWritePolicy::ManagersOnly,
            )
            .await
            .expect("mkdir assets");
        space_backend
            .write(
                &VfsPath::parse(&format!("/apps/{app_id}/assets/icon.webp")).expect("p"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("write icon");
        space_backend
            .write(
                &app_dir.join_segment("package.json").expect("p"),
                manifest.to_string().as_bytes(),
            )
            .await
            .expect("write manifest");
        space_backend
            .write(
                &app_dir.join_segment("index.html").expect("p"),
                b"<html></html>",
            )
            .await
            .expect("write html");

        let workbench = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("workbench");
        pm.install_from_source(
            space,
            Some(space),
            app_id,
            vec![
                ApprovedMount {
                    mount_point: "/docs".into(),
                    space_subpath: "/docs".into(),
                    writable: true,
                },
                ApprovedMount {
                    mount_point: "/extra".into(),
                    space_subpath: "/extra".into(),
                    writable: true,
                },
            ],
            vec![
                GrantedCapability::kernel_srv(KernelContract::PubsubEphemeral).to_key(),
                "vfs:mount:current_space:files:rw:/docs".to_owned(),
                "vfs:mount:current_space:files:rw:/extra".to_owned(),
            ],
            PackageAvailabilityScope::SpaceScoped,
            1_000,
        )
        .await
        .expect("install app");
        let (proc_launched, _) = pm
            .spawn_instance_in_domain(
                workbench.pid,
                Some(space),
                None,
                app_id,
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn app");
        let proc_launched = proc_launched.expect("app launched");

        let bus = Arc::new(ServiceBusState::new());
        let conn = bus
            .insert(
                &facade,
                proc_launched.pid,
                space,
                app_id.to_owned(),
                ServiceKind::Pubsub,
            )
            .expect("conn");

        // 1. Unbound EditDelta publish (no `path`) MUST be rejected!
        let mut unbound_edit = Map::new();
        unbound_edit.insert("channel".to_owned(), Value::String("collab".to_owned()));
        unbound_edit.insert("class".to_owned(), Value::String("EditDelta".to_owned()));
        let err = handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &conn,
            "publish",
            &unbound_edit,
            Some(b"delta".to_vec()),
        )
        .await
        .expect_err("unbound EditDelta publish must be rejected");
        assert_eq!(err.code, ClientErrorCode::PermissionDenied);

        // 2. Object-bound EditDelta publish on writable /docs/note.md succeeds.
        let mut bound_edit = Map::new();
        bound_edit.insert("channel".to_owned(), Value::String("collab".to_owned()));
        bound_edit.insert("class".to_owned(), Value::String("EditDelta".to_owned()));
        bound_edit.insert("path".to_owned(), Value::String("/docs/note.md".to_owned()));
        handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &conn,
            "publish",
            &bound_edit,
            Some(b"delta".to_vec()),
        )
        .await
        .expect("bound EditDelta publish on writable object succeeds");

        // 3. Subscribe to `/docs/note.md`, revoke UNRELATED mount `/extra` (bumps revocation epoch),
        //    call `prune_for_pid`, and verify `/docs/note.md` subscription survives with refreshed epoch!
        let mut sub_params = Map::new();
        sub_params.insert("channel".to_owned(), Value::String("collab".to_owned()));
        sub_params.insert("path".to_owned(), Value::String("/docs/note.md".to_owned()));
        handle_pubsub_call(&facade, &pm, &bus, &conn, "subscribe", &sub_params, None)
            .await
            .expect("subscribe /docs/note.md");

        pm.permissions_revoke_self(
            proc_launched.pid,
            &crate::runtime_services::model::PermissionTargetInput::Capability {
                key: "vfs:mount:current_space:files:rw:/extra".to_owned(),
            },
        )
        .await
        .expect("revoke unrelated /extra mount");
        bus.prune_for_pid(proc_launched.pid, &pm);

        let edit_ev = FabricEvent::EphemeralReceived(EphemeralMessage {
            domain: space.default_domain(),
            channel: EphemeralChannel::new("collab").expect("channel"),
            target: EphemeralTarget::EditDelta {
                object: note_ref.object,
            },
            author: DeviceRef {
                user: user.user_id(),
                device: device.device_id(),
            },
            payload: EphemeralPayload::new(b"still-alive".to_vec()).expect("payload"),
        });
        let delivered = bus.dispatch_fabric_event(&edit_ev, &pm);
        assert_eq!(
            delivered.len(),
            1,
            "prune_for_pid must refresh mount_revocation_epoch for still-valid bindings"
        );
        assert_eq!(
            delivered[0].binary_payload.as_deref(),
            Some(b"still-alive".as_slice())
        );

        // 4. Revoke `/docs` too (now ZERO parent mounts remain) ->
        //    explicit `pubsub.watch({ includeParent: true })` MUST be rejected with PermissionDenied,
        //    default `watch({})` sets `includeParent: false`, and parent RecordAccepted is NOT delivered!
        pm.permissions_revoke_self(
            proc_launched.pid,
            &crate::runtime_services::model::PermissionTargetInput::Capability {
                key: "vfs:mount:current_space:files:rw:/docs".to_owned(),
            },
        )
        .await
        .expect("revoke /docs mount");

        let app_watch_id = "org.example.watchnomount";
        let watch_root = VfsPath::parse(&format!("/apps/{app_watch_id}")).expect("p");
        space_backend
            .mkdir_with_policy(&watch_root, VfsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir watch app");
        space_backend
            .mkdir_with_policy(
                &watch_root.join_segment("assets").expect("p"),
                VfsWritePolicy::ManagersOnly,
            )
            .await
            .expect("mkdir watch assets");
        space_backend
            .write(
                &VfsPath::parse(&format!("/apps/{app_watch_id}/assets/icon.webp")).expect("p"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("write icon");
        space_backend
            .write(
                &watch_root.join_segment("package.json").expect("p"),
                serde_json::json!({
                    "name": app_watch_id,
                    "version": "1.0.0",
                    "spaceApp": {
                        "schemaVersion": 1,
                        "displayName": { "en": "WatchNoMount" },
                        "icon": "assets/icon.webp",
                        "entry": "index.html",
                        "capabilities": [{ "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PubsubWatch.as_str()] } }]
                    }
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .expect("write manifest");
        space_backend
            .write(
                &watch_root.join_segment("index.html").expect("p"),
                b"<html></html>",
            )
            .await
            .expect("write html");
        pm.install_from_source(
            space,
            Some(space),
            app_watch_id,
            vec![],
            vec![GrantedCapability::kernel_srv(KernelContract::PubsubWatch).to_key()],
            PackageAvailabilityScope::SpaceScoped,
            2_000,
        )
        .await
        .expect("install watchnomount");
        let (watch_launched, _) = pm
            .spawn_instance_in_domain(
                workbench.pid,
                Some(space),
                None,
                app_watch_id,
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn watchnomount");
        let watch_launched = watch_launched.expect("watchnomount launched");
        let watch_conn = bus
            .insert(
                &facade,
                watch_launched.pid,
                space,
                app_watch_id.to_owned(),
                ServiceKind::Pubsub,
            )
            .expect("watch_conn");

        let mut explicit_parent = Map::new();
        explicit_parent.insert("includeParent".to_owned(), Value::Bool(true));
        let watch_err = handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &watch_conn,
            "watch",
            &explicit_parent,
            None,
        )
        .await
        .expect_err("watch(includeParent: true) without parent space mount must fail");
        assert_eq!(watch_err.code, ClientErrorCode::PermissionDenied);

        let default_watch =
            handle_pubsub_call(&facade, &pm, &bus, &watch_conn, "watch", &Map::new(), None)
                .await
                .expect("default watch without includeParent succeeds with includeParent=false");
        let parsed_resp: Value = serde_json::from_str(&default_watch.result_json).expect("json");
        assert_eq!(parsed_resp["includeParent"], Value::Bool(false));

        let parent_rec_ev = FabricEvent::RecordAccepted {
            domain: space.default_domain(),
            object: note_ref.object,
            record_id: peer_fabric::RecordId::from_bytes([0xEE; 32]),
        };
        assert!(
            bus.dispatch_fabric_event(&parent_rec_ev, &pm).is_empty(),
            "PID without parent mounts must NOT receive parent Space RecordAccepted events"
        );

        let _ = (endpoint, &local, &fabric);
    }

    #[tokio::test]
    async fn domains_service_strict_tag_isolation_and_fail_fast_create_child() {
        use node_substrate::mem_hal::{
            DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
        };
        use node_substrate::{
            DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
        };
        use peer_fabric::{FabricNode, PeerCaps, ProtocolFlags, StorageClass};
        use std::num::NonZeroU32;

        use crate::SpaceOs;
        use crate::runtime_services::manifest::{
            CAP_SRV_CONNECT, CONTRACT_SURFACE_WM, GrantedCapability, KernelContract,
        };
        const PKG_WORKBENCH: &str = "sys.workbench";
        use crate::runtime_services::package::PackageAvailabilityScope;
        use crate::runtime_services::process::TargetKind;
        use crate::runtime_services::sys_tree::SysTree;
        use crate::vfs::SpaceVfsBackend;
        use space_vfs::{MemoryBackend, VfsBackend, VfsWritePolicy};

        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(92, 1_760_000_000_000));
        let user = UserIdentity::from_seed([92; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [192; 32]);
        let endpoint = EndpointId::from_bytes([92; 32]);
        let local = LocalNode::boot_from_store(
            device.clone(),
            hub.register_endpoint(endpoint),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([202; 32])),
            env as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        let uc = UserControlRecordV1::sign(
            &user,
            0,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("auth own device");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let _tasks = fabric.spawn_handlers();
        let facade: Arc<dyn FabricFacade> = Arc::clone(&fabric) as Arc<dyn FabricFacade>;
        let os = SpaceOs::new(Arc::clone(&facade));
        let space = SpaceId::from_bytes([0xD5; 32]);
        let bob = UserId::from_bytes([0xBB; 32]);
        os.create_space(
            space.default_domain(),
            "DomainsTest",
            "/space",
            BTreeMap::from([(bob, GrantableRole::Editor)]),
            [92; 32],
        )
        .await
        .expect("create space");

        let mem = Arc::new(MemoryBackend::new());
        mem.mkdir(&VfsPath::parse("/apps").expect("p"))
            .await
            .expect("mkdir");
        mem.mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
            .await
            .expect("mkdir");
        mem.mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
            .await
            .expect("mkdir");
        mem.write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("icon");
        mem.write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
            serde_json::json!({
                "name": PKG_WORKBENCH,
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "scope": "home",
                    "displayName": { "en": "Workbench" },
                    "icon": "assets/icon.webp",
                    "units": [{
                        "id": "main",
                        "kind": "surface",
                        "entry": "index.html",
                        "provides": [CONTRACT_SURFACE_WM],
                        "capabilities": [
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage workspace windows" } }
                        ]
                    }]
                }
            })
            .to_string()
            .as_bytes(),
        )
        .await
        .expect("workbench pkg");
        mem.write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
            b"<html>workbench</html>",
        )
        .await
        .expect("workbench html");

        let pm = Arc::new(ProcessManager::with_sys_tree(
            Arc::clone(&facade),
            Arc::new(SysTree::new(mem, BTreeMap::new())),
        ));
        let space_backend = SpaceVfsBackend::for_space(Arc::clone(&facade), space);

        async fn install_domain_app(
            backend: &SpaceVfsBackend,
            pm: &ProcessManager,
            space: SpaceId,
            app_id: &str,
            contracts: &[KernelContract],
        ) {
            let root = VfsPath::parse(&format!("/apps/{app_id}")).expect("p");
            backend
                .mkdir_with_policy(&root, VfsWritePolicy::ManagersOnly)
                .await
                .expect("mkdir app");
            backend
                .mkdir_with_policy(
                    &root.join_segment("assets").expect("p"),
                    VfsWritePolicy::ManagersOnly,
                )
                .await
                .expect("mkdir assets");
            backend
                .write(
                    &VfsPath::parse(&format!("/apps/{app_id}/assets/icon.webp")).expect("p"),
                    TEST_ICON_WEBP,
                )
                .await
                .expect("icon");
            let cap_objs: Vec<Value> = contracts
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "id": CAP_SRV_CONNECT,
                        "arguments": { "contracts": [c.as_str()] },
                        "reason": { "en": "Child domain access" }
                    })
                })
                .collect();
            backend
                .write(
                    &root.join_segment("package.json").expect("p"),
                    serde_json::json!({
                        "name": app_id,
                        "version": "1.0.0",
                        "spaceApp": {
                            "schemaVersion": 1,
                            "displayName": { "en": app_id },
                            "icon": "assets/icon.webp",
                            "entry": "index.html",
                            "capabilities": cap_objs
                        }
                    })
                    .to_string()
                    .as_bytes(),
                )
                .await
                .expect("pkg");
            backend
                .write(
                    &root.join_segment("index.html").expect("p"),
                    b"<html></html>",
                )
                .await
                .expect("html");
            pm.install_from_source(
                space,
                Some(space),
                app_id,
                vec![],
                contracts
                    .iter()
                    .map(|c| GrantedCapability::kernel_srv(*c).to_key())
                    .collect(),
                PackageAvailabilityScope::SpaceScoped,
                1_000,
            )
            .await
            .expect("install");
        }

        install_domain_app(
            &space_backend,
            &pm,
            space,
            "org.example.manageonly",
            &[KernelContract::DomainsChildrenManage],
        )
        .await;
        install_domain_app(
            &space_backend,
            &pm,
            space,
            "org.example.appalpha",
            &[
                KernelContract::DomainsChildrenRead,
                KernelContract::DomainsChildrenManage,
            ],
        )
        .await;
        install_domain_app(
            &space_backend,
            &pm,
            space,
            "org.example.appbeta",
            &[
                KernelContract::DomainsChildrenRead,
                KernelContract::DomainsChildrenManage,
            ],
        )
        .await;

        let workbench = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("workbench");
        let (manage_only, _) = pm
            .spawn_instance_in_domain(
                workbench.pid,
                Some(space),
                None,
                "org.example.manageonly",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn manageonly");
        let manage_only = manage_only.expect("manageonly launched");
        let (alpha, _) = pm
            .spawn_instance_in_domain(
                workbench.pid,
                Some(space),
                None,
                "org.example.appalpha",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn alpha");
        let alpha = alpha.expect("alpha launched");
        let (beta, _) = pm
            .spawn_instance_in_domain(
                workbench.pid,
                Some(space),
                None,
                "org.example.appbeta",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn beta");
        let beta = beta.expect("beta launched");

        let bus = Arc::new(ServiceBusState::new());
        let streaming = Arc::new(StreamingSessionRegistry::new());

        // 1. manage-only process passes ensure_domains_any (:read || :manage),
        //    but :manage MUST NOT imply :read!
        assert!(pm.ensure_domains_any(manage_only.pid).is_ok());
        let conn_mo = bus
            .insert(
                &facade,
                manage_only.pid,
                space,
                "org.example.manageonly".to_owned(),
                ServiceKind::Domains,
            )
            .expect("conn_mo");

        assert_eq!(
            handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_mo,
                "listChildren",
                &Map::new()
            )
            .await
            .expect_err("manage-only must not call listChildren")
            .code,
            ClientErrorCode::PermissionDenied
        );
        assert_eq!(
            handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_mo,
                "syncDomains",
                &Map::new()
            )
            .await
            .expect_err("manage-only must not call syncDomains")
            .code,
            ClientErrorCode::PermissionDenied
        );

        // createChild(mount: true) MUST fail-fast BEFORE creating any domain or sending invites!
        let mut create_mount_params = Map::new();
        create_mount_params.insert("label".to_owned(), Value::String("OrphanRisk".to_owned()));
        create_mount_params.insert("mount".to_owned(), Value::Bool(true));
        create_mount_params.insert(
            "memberUserHexes".to_owned(),
            serde_json::json!([hex::encode(bob.as_bytes())]),
        );
        assert_eq!(
            handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_mo,
                "createChild",
                &create_mount_params,
            )
            .await
            .expect_err("manage-only createChild(mount: true) must fail fast")
            .code,
            ClientErrorCode::PermissionDenied
        );
        let children_after_fail = facade
            .list_children(space.default_domain(), None)
            .await
            .expect("list all children");
        assert!(
            children_after_fail.is_empty(),
            "failed createChild(mount: true) must leave zero orphan child domains"
        );

        // createChild(mount: false) succeeds for manage-only process!
        let mut create_nomount = Map::new();
        create_nomount.insert("label".to_owned(), Value::String("NoMountRoom".to_owned()));
        create_nomount.insert("mount".to_owned(), Value::Bool(false));
        let nomount_resp = handle_domains_call(
            &facade,
            &pm,
            &bus,
            &streaming,
            &conn_mo,
            "createChild",
            &create_nomount,
        )
        .await
        .expect("manage-only createChild(mount: false) succeeds");
        let nomount_val: Value = serde_json::from_str(&nomount_resp.result_json).expect("json");
        assert!(nomount_val["mountPoint"].is_null());

        // 2. Alpha creates a child domain; Beta MUST NOT see or mutate it on ANY domains@1 method!
        let conn_alpha = bus
            .insert(
                &facade,
                alpha.pid,
                space,
                "org.example.appalpha".to_owned(),
                ServiceKind::Domains,
            )
            .expect("conn_alpha");
        let conn_beta = bus
            .insert(
                &facade,
                beta.pid,
                space,
                "org.example.appbeta".to_owned(),
                ServiceKind::Domains,
            )
            .expect("conn_beta");

        let mut alpha_create = Map::new();
        alpha_create.insert("label".to_owned(), Value::String("AlphaSecret".to_owned()));
        alpha_create.insert("mount".to_owned(), Value::Bool(true));
        let alpha_resp = handle_domains_call(
            &facade,
            &pm,
            &bus,
            &streaming,
            &conn_alpha,
            "createChild",
            &alpha_create,
        )
        .await
        .expect("alpha createChild");
        let alpha_json: Value = serde_json::from_str(&alpha_resp.result_json).expect("json");
        let alpha_domain_hex = alpha_json["domainHex"]
            .as_str()
            .expect("domainHex")
            .to_owned();

        // Alpha sees exactly its 1 child; Beta sees 0 on both listChildren and syncDomains!
        let alpha_list: Value = serde_json::from_str(
            &handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_alpha,
                "listChildren",
                &Map::new(),
            )
            .await
            .expect("alpha list")
            .result_json,
        )
        .expect("json");
        assert_eq!(alpha_list["domains"].as_array().expect("arr").len(), 1);

        for read_method in ["listChildren", "syncDomains"] {
            let beta_res: Value = serde_json::from_str(
                &handle_domains_call(
                    &facade,
                    &pm,
                    &bus,
                    &streaming,
                    &conn_beta,
                    read_method,
                    &Map::new(),
                )
                .await
                .expect("beta read")
                .result_json,
            )
            .expect("json");
            assert!(
                beta_res["domains"].as_array().expect("arr").is_empty(),
                "Beta {read_method} must not see Alpha's tagged child domain"
            );
        }

        // Beta attempting mountChild, inviteMembers, removeMember, advanceParentAnchor on Alpha's domain MUST fail!
        let mut target_params = Map::new();
        target_params.insert(
            "domainHex".to_owned(),
            Value::String(alpha_domain_hex.clone()),
        );
        target_params.insert(
            "userHex".to_owned(),
            Value::String(hex::encode(bob.as_bytes())),
        );
        target_params.insert(
            "memberUserHexes".to_owned(),
            serde_json::json!([hex::encode(bob.as_bytes())]),
        );
        for method in [
            "mountChild",
            "inviteMembers",
            "removeMember",
            "advanceParentAnchor",
        ] {
            let err = handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_beta,
                method,
                &target_params,
            )
            .await
            .expect_err("beta must be denied access to alpha child domain");
            assert_eq!(
                err.code,
                ClientErrorCode::PermissionDenied,
                "Beta {method} on Alpha's child domain must return PermissionDenied"
            );
        }

        let _ = (endpoint, &local, &fabric);
    }
}
