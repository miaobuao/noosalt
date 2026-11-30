use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DomainControlOp,
    DomainGenesisSpec, DomainInfoSnapshot, EphemeralChannel, EphemeralClass, EphemeralMessage,
    EphemeralPayload, EphemeralPublishRequest, EphemeralTarget, FabricEvent, FabricFacade,
    GrantableRole, InlinePayload, MAX_MERGEABLE_PARENTS, ObjectFlags, ObjectGenesisV1,
    RecordPayloadV1, Role, SpaceId, TypeId, WireValue, WritePolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use space_vfs::VfsPath;
use tokio::sync::{broadcast, oneshot};

use super::accounts::now_epoch_ms;
use super::error::{ClientError, ClientErrorCode};
use super::grants::HandleResourceKind;
use super::host::{get_node_service_bus, get_node_streaming, get_node_vfs, run_on_runtime};
use super::kernel_services::{
    self, DomainHex, EmptyParams, Hex32, NonEmptyStr, SpaceHex, SpaceOptParams, UserHex,
    WireGrantableRole, de_bool_default_true, de_null_default, de_opt_hex, de_opt_non_empty,
    decode_params, ok_typed,
};
use super::manifest::{
    ContractId, ContractPattern, DomainKind, GrantedCapability, KernelContract, SRV_DOMAINS,
    SRV_PUBSUB, SrvGrant, UnitKind, topic_pattern_matches, validate_event_topic,
};
use super::model::{
    InboundHandleScopeKind, PermissionStateKind, PermissionTargetInput, ServiceBusDirective,
    ServiceCallResponse, ServiceCallerIdentity, ServiceConnectionInfo, ServiceEndpointKind,
    ServiceEvent, ServiceFrameInput, ServiceHandleAttachmentInput, ServiceInstanceInfo,
    ServiceProviderCandidateInfo, ServiceTargetInput, UnitKindInfo,
};
use super::package::ready_personal_space;
use super::process::{AppProcess, EphemeralObjectBinding, ProcessKind, ProcessManager};
use super::streaming::StreamingSessionRegistry;
use crate::projectors::{DirOpV1, SpaceName, TYPE_CORE_DIR, extract_object_genesis};

const MAX_CONNECTIONS_PER_PID: usize = 64;
const MAX_SUBS_PER_CONN: usize = 64;
const MAX_INFLIGHT_CALLS_PER_CONN: usize = 32;
const MAX_CALL_DEPTH: u8 = 8;
const MAX_SRV_JSON_BYTES: usize = 256 * 1024;
const MAX_SRV_BINARY_BYTES: usize = 4 * 1024 * 1024;
const MAX_PENDING_FRAMES_PER_CONN: usize = 128;
const MAX_PENDING_BYTES_PER_CONN: usize = 8 * 1024 * 1024;
const SRV_READY_TIMEOUT_MS: u64 = 5_000;
const MAX_PENDING_LAUNCH_WAITERS: usize = 64;
const LOCAL_EVENT_CHANNEL_CAPACITY: usize = 512;
const DIRECTIVE_CHANNEL_CAPACITY: usize = 128;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceEndpoint {
    Kernel(ServiceKind),
    Userland,
}

#[derive(Clone, Debug)]
pub(crate) struct ServiceConnectionRecord {
    pub connection_id: String,
    pub pid: u64,
    pub space: SpaceId,
    pub app_id: String,
    pub endpoint: ServiceEndpoint,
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
struct InflightUserlandCall {
    call_id: String,
    depth: u8,
    call_handles: Vec<String>,
}

#[derive(Clone, Debug)]
struct UserlandConnectionState {
    contract: String,
    caller_pid: u64,
    caller_identity: ServiceCallerIdentity,
    provider_pid: u64,
    provider_unit_kind: UnitKind,
    connection_handles: Vec<String>,
    inflight_calls: BTreeMap<String, InflightUserlandCall>,
    pending_frames_to_caller: usize,
    pending_bytes_to_caller: usize,
    pending_frames_to_provider: usize,
    pending_bytes_to_provider: usize,
}

#[derive(Clone, Debug)]
enum ServiceConnectionState {
    Stateless(ServiceKind),
    Pubsub {
        watch: Option<WatchSubscription>,
        ephemeral: Vec<EphemeralSubscription>,
    },
    Userland(Box<UserlandConnectionState>),
}

impl ServiceConnectionState {
    const fn endpoint(&self) -> ServiceEndpoint {
        match self {
            Self::Stateless(k) => ServiceEndpoint::Kernel(*k),
            Self::Pubsub { .. } => ServiceEndpoint::Kernel(ServiceKind::Pubsub),
            Self::Userland(_) => ServiceEndpoint::Userland,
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
            endpoint: self.state.endpoint(),
        }
    }
}

#[derive(Clone, Debug)]
struct ReadyProviderRecord {
    pid: u64,
    context_domain: AccessDomainId,
    package_ref_key: String,
    app_id: String,
    source_space_hex: Option<String>,
    unit_id: String,
    unit_kind: UnitKind,
    contracts: BTreeSet<String>,
}

struct PendingLaunchWaiter {
    caller_pid: u64,
    context_domain: AccessDomainId,
    package_ref_key: String,
    unit_id: String,
    contract: String,
    tx: Option<oneshot::Sender<Result<u64, ClientError>>>,
}

struct TeardownActions {
    unmount_provider_handles: Vec<(u64, Vec<String>)>,
    events: Vec<ServiceEvent>,
    terminate_workers: Vec<(u64, String)>,
}

pub(crate) struct ServiceBusState {
    next_seq: AtomicU64,
    connections: Mutex<BTreeMap<String, ServiceConnectionEntry>>,
    ready_providers: Mutex<BTreeMap<u64, ReadyProviderRecord>>,
    pending_launches: Mutex<BTreeMap<String, PendingLaunchWaiter>>,
    local_events_tx: broadcast::Sender<ServiceEvent>,
    directives_tx: broadcast::Sender<ServiceBusDirective>,
}

fn stamp_caller_identity(pm: &ProcessManager, proc_ref: &AppProcess) -> ServiceCallerIdentity {
    ServiceCallerIdentity {
        pid: proc_ref.pid,
        app_id: proc_ref.app_id.clone(),
        source_space_hex: proc_ref.source_space.map(|s| hex::encode(s.as_bytes())),
        package_ref_key: proc_ref.package_ref.domain_local_key(),
        unit_id: proc_ref.unit_id.clone(),
        context_domain_hex: hex::encode(proc_ref.context_domain.as_bytes()),
        instance_id: pm.instance_id_for_pid(proc_ref.pid),
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum InboundHandleScopeWire {
    Call,
    Connection,
}

impl From<InboundHandleScopeKind> for InboundHandleScopeWire {
    fn from(scope: InboundHandleScopeKind) -> Self {
        match scope {
            InboundHandleScopeKind::Call => Self::Call,
            InboundHandleScopeKind::Connection => Self::Connection,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MountedCallHandleWire {
    handle_id: String,
    path: String,
    display_name: String,
    kind: HandleResourceKind,
    writable: bool,
    scope: InboundHandleScopeWire,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReplyHandleWire {
    handle_id: String,
    path: String,
    display_name: String,
    kind: HandleResourceKind,
    writable: bool,
}

#[derive(Clone, Copy, Serialize)]
enum EphemeralClassWire {
    Presence,
    EditDelta,
}

impl From<EphemeralClass> for EphemeralClassWire {
    fn from(class: EphemeralClass) -> Self {
        match class {
            EphemeralClass::Presence => Self::Presence,
            EphemeralClass::EditDelta => Self::EditDelta,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind")]
enum ServiceBusEventWire<'a> {
    #[serde(rename = "srv.connected", rename_all = "camelCase")]
    SrvConnected {
        contract: &'a str,
        caller: &'a ServiceCallerIdentity,
    },
    #[serde(rename = "srv.call", rename_all = "camelCase")]
    SrvCall {
        call_id: &'a str,
        method: &'a str,
        params: &'a Map<String, Value>,
        caller: &'a ServiceCallerIdentity,
        handles: &'a [MountedCallHandleWire],
        call_depth: u8,
    },
    #[serde(rename = "srv.chunk", rename_all = "camelCase")]
    SrvChunk { call_id: &'a str, data: &'a Value },
    #[serde(rename = "srv.reply", rename_all = "camelCase")]
    SrvReply {
        call_id: &'a str,
        data: &'a Value,
        handles: &'a [ReplyHandleWire],
    },
    #[serde(rename = "srv.error", rename_all = "camelCase")]
    SrvError {
        call_id: &'a str,
        error_code: ClientErrorCode,
        message: &'a str,
    },
    #[serde(rename = "srv.cancel", rename_all = "camelCase")]
    SrvCancel { call_id: &'a str, reason: &'a str },
    #[serde(rename = "srv.emit", rename_all = "camelCase")]
    SrvEmit { event: &'a str, data: &'a Value },
    #[serde(rename = "srv.disconnected", rename_all = "camelCase")]
    SrvDisconnected { reason: &'a str },
    #[serde(rename = "recordAccepted", rename_all = "camelCase")]
    RecordAccepted {
        domain_hex: String,
        object_hex: String,
        record_hex: String,
        published_at_ms: u64,
    },
    #[serde(rename = "domainUpdated", rename_all = "camelCase")]
    DomainUpdated {
        domain_hex: String,
        control_hex: String,
        published_at_ms: u64,
    },
    #[serde(rename = "domainsChanged", rename_all = "camelCase")]
    DomainsChanged {
        parent_domain_hex: String,
        published_at_ms: u64,
    },
    #[serde(rename = "ephemeral", rename_all = "camelCase")]
    Ephemeral {
        domain_hex: String,
        channel: &'a str,
        class: EphemeralClassWire,
        path: Option<&'a str>,
        object_hex: Option<String>,
        author_user_hex: String,
        author_device_hex: String,
        published_at_ms: u64,
    },
}

fn encode_event_wire(wire: &ServiceBusEventWire<'_>) -> String {
    serde_json::to_string(wire).unwrap_or_default()
}

fn unit_kind_to_info(kind: UnitKind) -> UnitKindInfo {
    match kind {
        UnitKind::Surface => UnitKindInfo::Surface,
        UnitKind::Service => UnitKindInfo::Service,
        UnitKind::Oneshot => UnitKindInfo::Oneshot,
    }
}

fn check_payload_limits(json_len: usize, binary: Option<&[u8]>) -> Result<usize, ClientError> {
    if json_len > MAX_SRV_JSON_BYTES {
        return Err(ClientError::invalid_input(format!(
            "service JSON payload exceeds {} bytes limit",
            MAX_SRV_JSON_BYTES
        )));
    }
    let bin_len = binary.map_or(0, <[u8]>::len);
    if bin_len > MAX_SRV_BINARY_BYTES {
        return Err(ClientError::invalid_input(format!(
            "service binary payload exceeds {} bytes limit",
            MAX_SRV_BINARY_BYTES
        )));
    }
    Ok(json_len.saturating_add(bin_len))
}

fn collect_userland_teardown(
    connection_id: &str,
    u: &UserlandConnectionState,
    provider_initiated: bool,
    reason: &str,
    out: &mut TeardownActions,
) {
    let mut handles = u.connection_handles.clone();
    for call in u.inflight_calls.values() {
        handles.extend(call.call_handles.iter().cloned());
    }
    if !handles.is_empty() {
        out.unmount_provider_handles.push((u.provider_pid, handles));
    }
    if !provider_initiated && u.provider_unit_kind == UnitKind::Oneshot {
        out.terminate_workers
            .push((u.provider_pid, format!("oneshot_disconnected:{reason}")));
    }
    if provider_initiated {
        for call in u.inflight_calls.values() {
            out.events.push(ServiceEvent {
                pid: u.caller_pid,
                connection_id: connection_id.to_owned(),
                service_id: u.contract.clone(),
                event_json: encode_event_wire(&ServiceBusEventWire::SrvError {
                    call_id: &call.call_id,
                    error_code: ClientErrorCode::Cancelled,
                    message: reason,
                }),
                binary_payload: None,
            });
        }
        out.events.push(ServiceEvent {
            pid: u.caller_pid,
            connection_id: connection_id.to_owned(),
            service_id: u.contract.clone(),
            event_json: encode_event_wire(&ServiceBusEventWire::SrvDisconnected { reason }),
            binary_payload: None,
        });
    } else {
        for call in u.inflight_calls.values() {
            out.events.push(ServiceEvent {
                pid: u.provider_pid,
                connection_id: connection_id.to_owned(),
                service_id: u.contract.clone(),
                event_json: encode_event_wire(&ServiceBusEventWire::SrvCancel {
                    call_id: &call.call_id,
                    reason,
                }),
                binary_payload: None,
            });
        }
        out.events.push(ServiceEvent {
            pid: u.provider_pid,
            connection_id: connection_id.to_owned(),
            service_id: u.contract.clone(),
            event_json: encode_event_wire(&ServiceBusEventWire::SrvDisconnected { reason }),
            binary_payload: None,
        });
    }
}

fn revoke_call_scoped_handles(pm: &ProcessManager, provider_pid: u64, call_handles: &[String]) {
    if !call_handles.is_empty() {
        let _ = pm.unmount_transferred_handles(provider_pid, call_handles);
    }
}

impl ServiceBusState {
    pub(crate) fn new() -> Self {
        let (local_events_tx, _) = broadcast::channel(LOCAL_EVENT_CHANNEL_CAPACITY);
        let (directives_tx, _) = broadcast::channel(DIRECTIVE_CHANNEL_CAPACITY);
        Self {
            next_seq: AtomicU64::new(1),
            connections: Mutex::new(BTreeMap::new()),
            ready_providers: Mutex::new(BTreeMap::new()),
            pending_launches: Mutex::new(BTreeMap::new()),
            local_events_tx,
            directives_tx,
        }
    }

    pub(crate) fn subscribe_local_events(&self) -> broadcast::Receiver<ServiceEvent> {
        self.local_events_tx.subscribe()
    }

    pub(crate) fn subscribe_directives(&self) -> broadcast::Receiver<ServiceBusDirective> {
        self.directives_tx.subscribe()
    }

    pub(crate) fn emit_directive(&self, directive: ServiceBusDirective) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "directive delivery is best-effort when no host watcher is attached"
        )]
        let _ = self.directives_tx.send(directive);
    }

    fn apply_teardown_actions(&self, actions: TeardownActions, pm: Option<&ProcessManager>) {
        if let Some(pm) = pm {
            for (provider_pid, handles) in actions.unmount_provider_handles {
                let _ = pm.unmount_transferred_handles(provider_pid, &handles);
            }
        }
        for ev in actions.events {
            self.emit_local_event(ev);
        }
        for (pid, reason) in actions.terminate_workers {
            self.emit_directive(ServiceBusDirective::TerminateIdleWorker { pid, reason });
        }
    }

    /// Immediately tears down any active `/srv` connections on `pids` whose process no longer
    /// holds the required service capability (hot-revocation enforcement).
    pub(crate) fn disconnect_revoked_for_pids(&self, pids: &[u64], pm: &ProcessManager) {
        if pids.is_empty() {
            return;
        }
        let mut teardown = TeardownActions {
            unmount_provider_handles: Vec::new(),
            events: Vec::new(),
            terminate_workers: Vec::new(),
        };
        if let Ok(mut guard) = self.connections.lock() {
            guard.retain(|conn_id, entry| {
                if !pids.contains(&entry.pid) {
                    return true;
                }
                let Ok(proc_ref) = pm.process(entry.pid) else {
                    if let ServiceConnectionState::Userland(u) = &entry.state {
                        collect_userland_teardown(
                            conn_id,
                            u,
                            false,
                            "caller_exited",
                            &mut teardown,
                        );
                    }
                    return false;
                };
                match &entry.state {
                    ServiceConnectionState::Stateless(kind) => match kind {
                        ServiceKind::Domains => {
                            proc_ref.has_any_domain_read()
                                || proc_ref
                                    .has_kernel_contract(KernelContract::DomainsChildrenManage)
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
                        ServiceKind::Spaces => {
                            proc_ref.has_kernel_contract(KernelContract::SpacesRead)
                        }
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
                    },
                    ServiceConnectionState::Pubsub { .. } => {
                        proc_ref.has_kernel_contract(KernelContract::PubsubWatch)
                            || proc_ref.has_kernel_contract(KernelContract::PubsubEphemeral)
                    }
                    ServiceConnectionState::Userland(u) => {
                        let still_allowed = ContractId::parse_userland(&u.contract)
                            .ok()
                            .is_some_and(|cid| {
                                proc_ref.has_capability(&GrantedCapability::Srv(
                                    SrvGrant::Userland(ContractPattern::Exact(cid)),
                                ))
                            });
                        if !still_allowed {
                            collect_userland_teardown(
                                conn_id,
                                u,
                                false,
                                "permission_revoked",
                                &mut teardown,
                            );
                            teardown.events.push(ServiceEvent {
                                pid: u.caller_pid,
                                connection_id: conn_id.clone(),
                                service_id: u.contract.clone(),
                                event_json: encode_event_wire(
                                    &ServiceBusEventWire::SrvDisconnected {
                                        reason: "permission_revoked",
                                    },
                                ),
                                binary_payload: None,
                            });
                        }
                        still_allowed
                    }
                }
            });
        }
        self.apply_teardown_actions(teardown, Some(pm));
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

    pub(crate) fn disconnect_with_pm(
        &self,
        pm: Option<&ProcessManager>,
        pid: u64,
        connection_id: &str,
    ) -> Result<bool, ClientError> {
        let mut teardown = TeardownActions {
            unmount_provider_handles: Vec::new(),
            events: Vec::new(),
            terminate_workers: Vec::new(),
        };
        let removed_entry = {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            if let Some(entry) = guard.get(connection_id) {
                let authorized = match &entry.state {
                    ServiceConnectionState::Userland(u) => {
                        u.caller_pid == pid || u.provider_pid == pid
                    }
                    _ => entry.pid == pid,
                };
                if !authorized {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "service connection belongs to another process",
                    ));
                }
            }
            guard.remove(connection_id)
        };
        let Some(entry) = removed_entry else {
            return Ok(false);
        };
        if let ServiceConnectionState::Userland(u) = &entry.state {
            let provider_initiated = u.provider_pid == pid;
            let reason = if provider_initiated {
                "provider_disconnected"
            } else {
                "caller_disconnected"
            };
            collect_userland_teardown(connection_id, u, provider_initiated, reason, &mut teardown);
        }
        self.apply_teardown_actions(teardown, pm);
        Ok(true)
    }

    pub(crate) fn remove_pids(&self, pids: &[u64]) {
        self.remove_pids_inner(pids, None);
    }

    pub(crate) fn remove_pids_with_pm(&self, pids: &[u64], pm: &ProcessManager) {
        self.remove_pids_inner(pids, Some(pm));
    }

    fn remove_pids_inner(&self, pids: &[u64], pm: Option<&ProcessManager>) {
        if pids.is_empty() {
            return;
        }
        if let Ok(mut ready) = self.ready_providers.lock() {
            for pid in pids {
                ready.remove(pid);
            }
        }
        if let Ok(mut pending) = self.pending_launches.lock() {
            let mut cancel_ids = Vec::new();
            for (req_id, waiter) in pending.iter() {
                if pids.contains(&waiter.caller_pid) {
                    cancel_ids.push(req_id.clone());
                }
            }
            for req_id in cancel_ids {
                if let Some(mut waiter) = pending.remove(&req_id)
                    && let Some(tx) = waiter.tx.take()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "caller future may already be dropped on process teardown"
                    )]
                    let _ = tx.send(Err(ClientError::new(
                        ClientErrorCode::Cancelled,
                        "caller process exited",
                    )));
                }
            }
        }
        let mut teardown = TeardownActions {
            unmount_provider_handles: Vec::new(),
            events: Vec::new(),
            terminate_workers: Vec::new(),
        };
        if let Ok(mut guard) = self.connections.lock() {
            guard.retain(|conn_id, entry| match &entry.state {
                ServiceConnectionState::Userland(u) => {
                    let caller_dead = pids.contains(&u.caller_pid);
                    let provider_dead = pids.contains(&u.provider_pid);
                    if !caller_dead && !provider_dead {
                        return true;
                    }
                    if provider_dead && !caller_dead {
                        collect_userland_teardown(
                            conn_id,
                            u,
                            true,
                            "provider_exited",
                            &mut teardown,
                        );
                    } else if caller_dead && !provider_dead {
                        collect_userland_teardown(
                            conn_id,
                            u,
                            false,
                            "caller_exited",
                            &mut teardown,
                        );
                    }
                    false
                }
                _ => !pids.contains(&entry.pid),
            });
        }
        self.apply_teardown_actions(teardown, pm);
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut guard) = self.connections.lock() {
            guard.clear();
        }
        if let Ok(mut ready) = self.ready_providers.lock() {
            ready.clear();
        }
        if let Ok(mut pending) = self.pending_launches.lock() {
            for (_, mut waiter) in std::mem::take(&mut *pending) {
                if let Some(tx) = waiter.tx.take() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort waiter notification on node shutdown"
                    )]
                    let _ = tx.send(Err(ClientError::new(
                        ClientErrorCode::SessionInvalidated,
                        "service bus cleared",
                    )));
                }
            }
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
                    let event_json = encode_event_wire(&ServiceBusEventWire::RecordAccepted {
                        domain_hex: hex::encode(domain.as_bytes()),
                        object_hex: hex::encode(object.as_bytes()),
                        record_hex: hex::encode(record_id.as_bytes()),
                        published_at_ms: ts,
                    });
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
                    let event_json = encode_event_wire(&ServiceBusEventWire::DomainUpdated {
                        domain_hex: hex::encode(domain.as_bytes()),
                        control_hex: hex::encode(head.as_bytes()),
                        published_at_ms: ts,
                    });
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
                        let event_json = encode_event_wire(&ServiceBusEventWire::DomainsChanged {
                            parent_domain_hex: hex::encode(parent_domain.as_bytes()),
                            published_at_ms: ts,
                        });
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
    encode_event_wire(&ServiceBusEventWire::Ephemeral {
        domain_hex: hex::encode(msg.domain.as_bytes()),
        channel: msg.channel.as_str(),
        class: msg.target.class().into(),
        path,
        object_hex: msg.target.object().map(|o| hex::encode(o.as_bytes())),
        author_user_hex: hex::encode(msg.author.user.as_bytes()),
        author_device_hex: hex::encode(msg.author.device.as_bytes()),
        published_at_ms: now_epoch_ms(),
    })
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

const fn role_lower(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Manager => "manager",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
    }
}

const fn role_pascal(role: Role) -> &'static str {
    match role {
        Role::Owner => "Owner",
        Role::Manager => "Manager",
        Role::Editor => "Editor",
        Role::Viewer => "Viewer",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DomainMemberWire {
    user_hex: UserHex,
    role: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DomainSnapshotWire<'a> {
    domain_hex: DomainHex,
    parent_domain_hex: Option<DomainHex>,
    owner_hex: UserHex,
    label: Option<&'a str>,
    app_tag: Option<&'a str>,
    mount_point: Option<&'a str>,
    member_count: u64,
    members: Vec<DomainMemberWire>,
    parent_access_blocked: bool,
    removed_members: Vec<UserHex>,
    crypto_ready: bool,
}

impl<'a> DomainSnapshotWire<'a> {
    fn from_snapshot(info: &'a DomainInfoSnapshot, mount_point: Option<&'a str>) -> Self {
        Self {
            domain_hex: DomainHex(info.domain),
            parent_domain_hex: info.parent_domain.map(DomainHex),
            owner_hex: UserHex(info.owner),
            label: info.label.as_deref(),
            app_tag: info.app_tag.as_deref(),
            mount_point,
            member_count: info.member_count(),
            members: info
                .members
                .iter()
                .map(|(u, r)| DomainMemberWire {
                    user_hex: UserHex(*u),
                    role: role_lower(*r),
                })
                .collect(),
            parent_access_blocked: info.parent_access_blocked,
            removed_members: info.removed_members.iter().copied().map(UserHex).collect(),
            crypto_ready: info.crypto_ready,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AsyncCallStartedWire {
    call_id: String,
    #[serde(rename = "async")]
    is_async: bool,
}

impl ServiceBusState {
    pub(crate) fn mark_ready(
        &self,
        pm: &ProcessManager,
        pid: u64,
        contracts: Vec<String>,
    ) -> Result<(), ClientError> {
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv.ready process", &e))?;
        let mut validated = BTreeSet::new();
        for raw in contracts {
            let cid = ContractId::parse_userland(&raw)
                .map_err(|e| ClientError::from_vfs("srv.ready contract", &e))?;
            if !proc_ref.unit_provides.iter().any(|p| p == cid.as_str()) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    format!(
                        "unit '{}' does not declare contract '{}' in provides",
                        proc_ref.unit_id,
                        cid.as_str()
                    ),
                ));
            }
            validated.insert(cid.as_str().to_owned());
        }
        if validated.is_empty() {
            return Err(ClientError::invalid_input(
                "srv.ready requires at least one declared contract",
            ));
        }

        let pkg_ref_key = proc_ref.package_ref.domain_local_key();
        let context_domain = proc_ref.context_domain;
        let unit_id = proc_ref.unit_id.clone();
        {
            let mut ready = self
                .ready_providers
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let entry = ready.entry(pid).or_insert_with(|| ReadyProviderRecord {
                pid,
                context_domain,
                package_ref_key: pkg_ref_key.clone(),
                app_id: proc_ref.app_id.clone(),
                source_space_hex: proc_ref.source_space.map(|s| hex::encode(s.as_bytes())),
                unit_id: unit_id.clone(),
                unit_kind: proc_ref.unit_kind,
                contracts: BTreeSet::new(),
            });
            entry.contracts.extend(validated.iter().cloned());
        }

        // Wake all pending cold-start launch waiters matching this ready provider.
        let mut wake_txs = Vec::new();
        if let Ok(mut pending) = self.pending_launches.lock() {
            let mut matched_ids = Vec::new();
            for (req_id, waiter) in pending.iter() {
                if waiter.context_domain == context_domain
                    && waiter.package_ref_key == pkg_ref_key
                    && waiter.unit_id == unit_id
                    && validated.contains(&waiter.contract)
                {
                    matched_ids.push(req_id.clone());
                }
            }
            for req_id in matched_ids {
                if let Some(mut waiter) = pending.remove(&req_id)
                    && let Some(tx) = waiter.tx.take()
                {
                    wake_txs.push(tx);
                }
            }
        }
        for tx in wake_txs {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller future may have timed out before provider signalled srv.ready"
            )]
            let _ = tx.send(Ok(pid));
        }
        Ok(())
    }

    pub(crate) fn mark_unready(
        &self,
        pm: &ProcessManager,
        pid: u64,
        contracts: Vec<String>,
    ) -> Result<(), ClientError> {
        let remove_all = contracts.is_empty();
        let remove_set: BTreeSet<String> = contracts
            .into_iter()
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .collect();
        if let Ok(mut ready) = self.ready_providers.lock() {
            if remove_all {
                ready.remove(&pid);
            } else if let Some(rec) = ready.get_mut(&pid) {
                rec.contracts.retain(|c| !remove_set.contains(c));
                if rec.contracts.is_empty() {
                    ready.remove(&pid);
                }
            }
        }
        let mut teardown = TeardownActions {
            unmount_provider_handles: Vec::new(),
            events: Vec::new(),
            terminate_workers: Vec::new(),
        };
        if let Ok(mut guard) = self.connections.lock() {
            guard.retain(|conn_id, entry| match &entry.state {
                ServiceConnectionState::Userland(u)
                    if u.provider_pid == pid
                        && (remove_all || remove_set.contains(&u.contract)) =>
                {
                    collect_userland_teardown(conn_id, u, true, "provider_unready", &mut teardown);
                    false
                }
                _ => true,
            });
        }
        self.apply_teardown_actions(teardown, Some(pm));
        Ok(())
    }

    pub(crate) fn report_provider_launch_error(
        &self,
        request_id: &str,
        error_code: ClientErrorCode,
        message: String,
    ) -> Result<bool, ClientError> {
        let waiter = {
            let mut pending = self
                .pending_launches
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            pending.remove(request_id.trim())
        };
        let Some(mut waiter) = waiter else {
            return Ok(false);
        };
        if let Some(tx) = waiter.tx.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller future may have already timed out"
            )]
            let _ = tx.send(Err(ClientError::new(error_code, message)));
        }
        Ok(true)
    }

    pub(crate) async fn list_instances(
        &self,
        pm: &Arc<ProcessManager>,
        pid: u64,
        contract: &str,
    ) -> Result<Vec<ServiceInstanceInfo>, ClientError> {
        let cid = ContractId::parse_userland(contract)
            .map_err(|e| ClientError::from_vfs("srv.listInstances contract", &e))?;
        let caller_proc = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv.listInstances process", &e))?;
        let cap_key =
            GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(cid.clone())))
                .to_key();
        let perm = pm
            .permissions_query(pid, &PermissionTargetInput::Capability { key: cap_key })
            .await
            .map_err(|e| ClientError::from_vfs("srv.listInstances permission", &e))?;
        // `Granted` and `Prompt` may discover active instances; `Denied` is strictly rejected.
        if perm.state == PermissionStateKind::Denied {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                format!(
                    "process lacks srv:connect permission to list '{}'",
                    cid.as_str()
                ),
            ));
        }

        let ready_snapshot: Vec<ReadyProviderRecord> = {
            let guard = self
                .ready_providers
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            guard
                .values()
                .filter(|r| r.contracts.contains(cid.as_str()))
                .cloned()
                .collect()
        };

        let mut out = Vec::new();
        for rec in ready_snapshot {
            let Ok(provider_proc) = pm.process(rec.pid) else {
                continue;
            };
            if !provider_proc.unit_exported {
                continue;
            }
            // Enforce Space isolation: a Space-scoped caller cannot see Space-scoped providers in
            // other Spaces.
            if caller_proc.manifest_scope == DomainKind::Space
                && provider_proc.manifest_scope == DomainKind::Space
                && caller_proc.context_domain != provider_proc.context_domain
            {
                continue;
            }
            let instance_id = pm
                .instance_id_for_pid(rec.pid)
                .unwrap_or_else(|| format!("svc:{}", rec.pid));
            out.push(ServiceInstanceInfo {
                instance_id,
                pid: rec.pid,
                app_id: rec.app_id,
                source_space_hex: rec.source_space_hex,
                unit_id: rec.unit_id,
                unit_kind: unit_kind_to_info(rec.unit_kind),
                context_domain_hex: hex::encode(rec.context_domain.as_bytes()),
                contracts: rec.contracts.into_iter().collect(),
            });
        }
        out.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        Ok(out)
    }

    fn find_ready_provider_pid(
        &self,
        pm: &ProcessManager,
        context_domain: AccessDomainId,
        package_ref_key: &str,
        unit_id: &str,
        contract: &str,
    ) -> Option<u64> {
        let guard = self.ready_providers.lock().ok()?;
        guard.values().find_map(|rec| {
            if rec.context_domain == context_domain
                && rec.package_ref_key == package_ref_key
                && rec.unit_id == unit_id
                && rec.contracts.contains(contract)
                && pm.process(rec.pid).is_ok()
            {
                Some(rec.pid)
            } else {
                None
            }
        })
    }

    fn is_pid_ready_for_contract(&self, pid: u64, contract: &str) -> bool {
        self.ready_providers
            .lock()
            .ok()
            .is_some_and(|g| g.get(&pid).is_some_and(|r| r.contracts.contains(contract)))
    }

    fn insert_userland_connection(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pm: &ProcessManager,
        caller_proc: &AppProcess,
        provider_proc: &AppProcess,
        contract: String,
    ) -> Result<ServiceConnectionInfo, ClientError> {
        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let connection_id = format!("srv-{seq}-{}", hex::encode(raw));
        let caller_identity = stamp_caller_identity(pm, caller_proc);
        let connected_event_json = encode_event_wire(&ServiceBusEventWire::SrvConnected {
            contract: &contract,
            caller: &caller_identity,
        });
        let space = caller_proc
            .space
            .unwrap_or_else(|| SpaceId::from_bytes([0u8; 32]));
        let entry = ServiceConnectionEntry {
            connection_id: connection_id.clone(),
            pid: caller_proc.pid,
            space,
            app_id: caller_proc.app_id.clone(),
            state: ServiceConnectionState::Userland(Box::new(UserlandConnectionState {
                contract: contract.clone(),
                caller_pid: caller_proc.pid,
                caller_identity,
                provider_pid: provider_proc.pid,
                provider_unit_kind: provider_proc.unit_kind,
                connection_handles: Vec::new(),
                inflight_calls: BTreeMap::new(),
                pending_frames_to_caller: 0,
                pending_bytes_to_caller: 0,
                pending_frames_to_provider: 0,
                pending_bytes_to_provider: 0,
            })),
        };
        {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let active_for_pid = guard
                .values()
                .filter(|rec| rec.pid == caller_proc.pid)
                .count();
            if active_for_pid >= MAX_CONNECTIONS_PER_PID {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many open service connections for process",
                ));
            }
            guard.insert(connection_id.clone(), entry);
        }
        self.emit_local_event(ServiceEvent {
            pid: provider_proc.pid,
            connection_id: connection_id.clone(),
            service_id: contract.clone(),
            event_json: connected_event_json,
            binary_payload: None,
        });
        Ok(ServiceConnectionInfo {
            connection_id,
            service_id: contract,
            endpoint_kind: ServiceEndpointKind::Userland,
            provider_pid: Some(provider_proc.pid),
            provider_app_id: Some(provider_proc.app_id.clone()),
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "connect_target resolves both builtin and userland contract/instance endpoints with configurable readiness timeout"
    )]
    pub(crate) async fn connect_target(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pm: &Arc<ProcessManager>,
        pid: u64,
        target: ServiceTargetInput,
        version_range: Option<String>,
        ready_timeout_ms: u64,
    ) -> Result<ServiceConnectionInfo, ClientError> {
        if !is_supported_v1_range(version_range.as_deref()) {
            return Err(ClientError::invalid_input(format!(
                "unsupported service version range {:?}",
                version_range
            )));
        }

        // Fast path: builtin closed-set `kernel.*` (or legacy `sys.domains@1` / `sys.pubsub@1`).
        if let ServiceTargetInput::Contract {
            ref contract,
            space_hex: None,
        } = target
            && let Some(kind) = ServiceKind::from_id(contract)
        {
            return self.connect_builtin(fabric, pm, pid, contract.clone(), kind);
        }

        // Reject reserved `kernel.*` names when passed via `Instance` or with unknown suffix.
        let contract_raw = match &target {
            ServiceTargetInput::Contract { contract, .. }
            | ServiceTargetInput::Instance { contract, .. } => contract.trim(),
        };
        if contract_raw.starts_with("kernel.") || contract_raw == "kernel" {
            return Err(ClientError::not_found(format!(
                "unknown reserved kernel service '{contract_raw}'"
            )));
        }
        let cid = ContractId::parse_userland(contract_raw)
            .map_err(|e| ClientError::from_vfs("srv.connect contract", &e))?;
        let contract = cid.as_str().to_owned();

        let caller_proc = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv.connect process", &e))?;

        // Enforce unified three-state `GrantStore` permission gate (`Granted` only; `Prompt`
        // NEVER silently pops UI on background `connect`).
        let cap_key =
            GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(cid))).to_key();
        let perm = pm
            .permissions_query(pid, &PermissionTargetInput::Capability { key: cap_key })
            .await
            .map_err(|e| ClientError::from_vfs("srv.connect permission", &e))?;
        match perm.state {
            PermissionStateKind::Granted => {}
            PermissionStateKind::Prompt => {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionPromptRequired,
                    format!("permission prompt required to connect to '{contract}'"),
                ));
            }
            PermissionStateKind::Denied => {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    format!("process lacks srv:connect permission for '{contract}'"),
                ));
            }
        }

        match target {
            ServiceTargetInput::Instance { instance_id, .. } => {
                let provider_proc = pm
                    .find_running_process_by_instance(&instance_id)
                    .ok_or_else(|| {
                        ClientError::not_found(format!(
                            "no running service instance '{instance_id}'"
                        ))
                    })?;
                if !provider_proc.unit_exported
                    || !provider_proc.unit_provides.iter().any(|c| c == &contract)
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        format!("instance '{instance_id}' does not export contract '{contract}'"),
                    ));
                }
                if caller_proc.manifest_scope == DomainKind::Space
                    && provider_proc.manifest_scope == DomainKind::Space
                    && caller_proc.context_domain != provider_proc.context_domain
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "space-scoped process cannot connect across spaces",
                    ));
                }
                if !self.is_pid_ready_for_contract(provider_proc.pid, &contract) {
                    return Err(ClientError::new(
                        ClientErrorCode::Conflict,
                        format!("instance '{instance_id}' is not ready for '{contract}'"),
                    ));
                }
                self.insert_userland_connection(fabric, pm, &caller_proc, &provider_proc, contract)
            }
            ServiceTargetInput::Contract { space_hex, .. } => {
                let actor = fabric
                    .local_user()
                    .await
                    .map_err(|e| ClientError::from_fabric("srv.connect actor", &e))?;
                let personal_space = SpaceId::personal(actor);
                let target_space = match space_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => {
                        let sp = SpaceId::from_bytes(Hex32::parse(raw, "spaceHex")?.0);
                        if caller_proc.manifest_scope == DomainKind::Space
                            && caller_proc.space != Some(sp)
                        {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "space-scoped process cannot connect across spaces",
                            ));
                        }
                        let info = fabric
                            .domain_info(sp.default_domain())
                            .await
                            .map_err(|e| ClientError::from_fabric("srv.connect target space", &e))?
                            .ok_or_else(|| ClientError::not_found("target space not found"))?;
                        if info.parent_domain.is_some()
                            || info.local_role.is_none()
                            || info.parent_access_blocked
                        {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "target space is not accessible",
                            ));
                        }
                        sp
                    }
                    None => match caller_proc.space {
                        Some(sp) => sp,
                        None => ready_personal_space(fabric)
                            .await
                            .map_err(|e| ClientError::from_vfs("srv.connect home space", &e))?
                            .unwrap_or(personal_space),
                    },
                };

                let provider = pm
                    .resolve_userland_contract_provider(target_space, &contract)
                    .await
                    .map_err(|e| ClientError::from_vfs("srv.connect provider", &e))?;

                // Headless workers MUST NEVER activate a foreground Surface UI provider.
                if provider.unit.kind == UnitKind::Surface
                    && caller_proc.kind == ProcessKind::Service
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "headless worker cannot activate foreground surface provider",
                    ));
                }

                // Four-quadrant Home/Space provider context domain resolution.
                let provider_context_domain = match provider.manifest_scope {
                    DomainKind::Home => personal_space.default_domain(),
                    DomainKind::Space => target_space.default_domain(),
                };
                let provider_pkg_key = provider.package_ref.domain_local_key();
                let provider_target_space_hex = match provider.manifest_scope {
                    DomainKind::Home => None,
                    DomainKind::Space => Some(hex::encode(target_space.as_bytes())),
                };

                // Reuse an already-ready provider process unless the unit is `Oneshot`.
                let existing_pid = if provider.unit.kind == UnitKind::Oneshot {
                    None
                } else {
                    self.find_ready_provider_pid(
                        pm,
                        provider_context_domain,
                        &provider_pkg_key,
                        &provider.unit.id,
                        &contract,
                    )
                };

                let provider_pid = if let Some(ready_pid) = existing_pid {
                    ready_pid
                } else {
                    let mut raw = [0u8; 8];
                    fabric.fill_random(&mut raw);
                    let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
                    let request_id = format!("launch-{seq}-{}", hex::encode(raw));
                    let (tx, rx) = oneshot::channel();
                    {
                        let mut pending = self
                            .pending_launches
                            .lock()
                            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                        if pending.len() >= MAX_PENDING_LAUNCH_WAITERS {
                            return Err(ClientError::new(
                                ClientErrorCode::ResourceExhausted,
                                "too many pending provider cold starts",
                            ));
                        }
                        pending.insert(
                            request_id.clone(),
                            PendingLaunchWaiter {
                                caller_pid: pid,
                                context_domain: provider_context_domain,
                                package_ref_key: provider_pkg_key.clone(),
                                unit_id: provider.unit.id.clone(),
                                contract: contract.clone(),
                                tx: Some(tx),
                            },
                        );
                    }
                    self.emit_directive(ServiceBusDirective::EnsureProviderUnit {
                        request_id: request_id.clone(),
                        contract: contract.clone(),
                        app_id: provider.app_id.clone(),
                        source_space_hex: provider.source_space_hex.clone(),
                        unit_id: provider.unit.id.clone(),
                        unit_kind: unit_kind_to_info(provider.unit.kind),
                        target_space_hex: provider_target_space_hex,
                        caller_pid: pid,
                        caller_is_gui: caller_proc.kind == ProcessKind::Gui,
                    });

                    let wait_ms = ready_timeout_ms.max(1);
                    let wait_res = tokio::select! {
                        res = rx => Some(res),
                        () = n0_future::time::sleep(Duration::from_millis(wait_ms)) => None,
                    };
                    match wait_res {
                        Some(Ok(Ok(spawned_pid))) => spawned_pid,
                        Some(Ok(Err(err))) => return Err(err),
                        Some(Err(_)) => {
                            return Err(ClientError::new(
                                ClientErrorCode::Cancelled,
                                "provider launch aborted",
                            ));
                        }
                        None => {
                            if let Ok(mut pending) = self.pending_launches.lock() {
                                pending.remove(&request_id);
                            }
                            return Err(ClientError::new(
                                ClientErrorCode::Timeout,
                                format!(
                                    "timed out after {wait_ms}ms waiting for provider '{contract}' srv.ready"
                                ),
                            ));
                        }
                    }
                };

                let provider_proc = pm
                    .process(provider_pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect provider process", &e))?;
                self.insert_userland_connection(fabric, pm, &caller_proc, &provider_proc, contract)
            }
        }
    }

    fn connect_builtin(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pm: &Arc<ProcessManager>,
        pid: u64,
        service_id: String,
        kind: ServiceKind,
    ) -> Result<ServiceConnectionInfo, ClientError> {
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
        let rec = self.insert(fabric, pid, space, proc_ref.app_id.clone(), kind)?;
        Ok(ServiceConnectionInfo {
            connection_id: rec.connection_id,
            service_id,
            endpoint_kind: ServiceEndpointKind::Kernel,
            provider_pid: None,
            provider_app_id: None,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "userland call dispatch checks depth/backpressure, mounts attenuated handles, and emits stamped frame"
    )]
    pub(crate) async fn start_userland_call(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pm: &Arc<ProcessManager>,
        pid: u64,
        connection_id: &str,
        method: &str,
        params_json: &str,
        params: &Map<String, Value>,
        binary_payload: Option<Vec<u8>>,
        handles: Vec<ServiceHandleAttachmentInput>,
    ) -> Result<ServiceCallResponse, ClientError> {
        let trimmed_method = method.trim();
        if trimmed_method.is_empty() || trimmed_method.len() > 128 {
            return Err(ClientError::invalid_input("invalid service method name"));
        }
        let frame_bytes = check_payload_limits(params_json.len(), binary_payload.as_deref())?;

        // Snapshot target provider, kernel-stamped caller identity, and enforce depth/backpressure.
        let (provider_pid, contract, caller_identity, call_depth) = {
            let guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let max_incoming_depth = guard
                .values()
                .filter_map(|e| match &e.state {
                    ServiceConnectionState::Userland(u) if u.provider_pid == pid => {
                        u.inflight_calls.values().map(|c| c.depth).max()
                    }
                    _ => None,
                })
                .max()
                .unwrap_or(0);
            let next_depth = max_incoming_depth.saturating_add(1);
            if next_depth > MAX_CALL_DEPTH {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    format!("maximum service call recursion depth ({MAX_CALL_DEPTH}) exceeded"),
                ));
            }
            let entry = guard.get(connection_id).ok_or_else(|| {
                ClientError::not_found(format!("unknown service connection '{connection_id}'"))
            })?;
            let ServiceConnectionState::Userland(u) = &entry.state else {
                return Err(ClientError::invalid_input(
                    "connection is not a userland service endpoint",
                ));
            };
            if u.caller_pid != pid {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "only the connection caller may invoke service methods",
                ));
            }
            if u.inflight_calls.len() >= MAX_INFLIGHT_CALLS_PER_CONN {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many concurrent in-flight calls on connection",
                ));
            }
            if u.pending_frames_to_provider >= MAX_PENDING_FRAMES_PER_CONN
                || u.pending_bytes_to_provider.saturating_add(frame_bytes)
                    > MAX_PENDING_BYTES_PER_CONN
            {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "service provider backpressure queue limit exceeded",
                ));
            }
            (
                u.provider_pid,
                u.contract.clone(),
                u.caller_identity.clone(),
                next_depth,
            )
        };

        // Mount attenuated inbound `/open/<handle>` entries onto the provider's Namespace.
        let mut call_handle_ids: Vec<String> = Vec::new();
        let mut conn_handle_ids: Vec<String> = Vec::new();
        let mut mounted_wire = Vec::with_capacity(handles.len());
        let mut all_mounted_ids: Vec<String> = Vec::new();
        for h in handles {
            match pm
                .mount_transient_transferred_handle(pid, provider_pid, &h.path, h.writable)
                .await
            {
                Ok(mounted) => {
                    all_mounted_ids.push(mounted.handle_id.clone());
                    match h.scope {
                        InboundHandleScopeKind::Call => {
                            call_handle_ids.push(mounted.handle_id.clone());
                        }
                        InboundHandleScopeKind::Connection => {
                            conn_handle_ids.push(mounted.handle_id.clone());
                        }
                    }
                    mounted_wire.push(MountedCallHandleWire {
                        handle_id: mounted.handle_id,
                        path: mounted.path,
                        display_name: mounted.display_name,
                        kind: mounted.kind,
                        writable: mounted.writable,
                        scope: h.scope.into(),
                    });
                }
                Err(err) => {
                    revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                    return Err(ClientError::from_vfs("srv.call mount handle", &err));
                }
            }
        }

        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let call_id = format!("call-{seq}-{}", hex::encode(raw));

        // Register in-flight call atomically; rollback handles if connection vanished mid-mount.
        {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let Some(entry) = guard.get_mut(connection_id) else {
                revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                return Err(ClientError::not_found(format!(
                    "service connection '{connection_id}' closed"
                )));
            };
            let ServiceConnectionState::Userland(u) = &mut entry.state else {
                revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                return Err(ClientError::invalid_input("invalid service connection"));
            };
            if u.inflight_calls.len() >= MAX_INFLIGHT_CALLS_PER_CONN {
                revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many concurrent in-flight calls on connection",
                ));
            }
            u.connection_handles.extend(conn_handle_ids);
            u.inflight_calls.insert(
                call_id.clone(),
                InflightUserlandCall {
                    call_id: call_id.clone(),
                    depth: call_depth,
                    call_handles: call_handle_ids,
                },
            );
            u.pending_frames_to_provider = u.pending_frames_to_provider.saturating_add(1);
            u.pending_bytes_to_provider = u.pending_bytes_to_provider.saturating_add(frame_bytes);
        }

        // Emit frame with strictly kernel-stamped `caller` identity (never from user params).
        let event_json = encode_event_wire(&ServiceBusEventWire::SrvCall {
            call_id: &call_id,
            method: trimmed_method,
            params,
            caller: &caller_identity,
            handles: &mounted_wire,
            call_depth,
        });
        self.emit_local_event(ServiceEvent {
            pid: provider_pid,
            connection_id: connection_id.to_owned(),
            service_id: contract,
            event_json,
            binary_payload,
        });

        ok_typed(&AsyncCallStartedWire {
            call_id,
            is_async: true,
        })
    }

    pub(crate) async fn send_userland_frame(
        &self,
        pm: &Arc<ProcessManager>,
        pid: u64,
        connection_id: &str,
        frame: ServiceFrameInput,
    ) -> Result<(), ClientError> {
        match frame {
            ServiceFrameInput::CallChunk {
                call_id,
                data_json,
                binary_payload,
            } => {
                let frame_bytes = check_payload_limits(data_json.len(), binary_payload.as_deref())?;
                let data_val: Value = if data_json.trim().is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&data_json).map_err(|e| {
                        ClientError::invalid_input(format!("invalid chunk JSON: {e}"))
                    })?
                };
                let (caller_pid, contract) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may send callChunk",
                        ));
                    }
                    if !u.inflight_calls.contains_key(&call_id) {
                        return Err(ClientError::not_found(format!(
                            "unknown or finished call '{call_id}'"
                        )));
                    }
                    if u.pending_frames_to_caller >= MAX_PENDING_FRAMES_PER_CONN
                        || u.pending_bytes_to_caller.saturating_add(frame_bytes)
                            > MAX_PENDING_BYTES_PER_CONN
                    {
                        return Err(ClientError::new(
                            ClientErrorCode::ResourceExhausted,
                            "service caller backpressure queue limit exceeded",
                        ));
                    }
                    u.pending_frames_to_caller = u.pending_frames_to_caller.saturating_add(1);
                    u.pending_bytes_to_caller =
                        u.pending_bytes_to_caller.saturating_add(frame_bytes);
                    (u.caller_pid, u.contract.clone())
                };
                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvChunk {
                        call_id: &call_id,
                        data: &data_val,
                    }),
                    binary_payload,
                });
                Ok(())
            }
            ServiceFrameInput::CallReply {
                call_id,
                data_json,
                binary_payload,
                handles,
            } => {
                let _ = check_payload_limits(data_json.len(), binary_payload.as_deref())?;
                let data_val: Value = if data_json.trim().is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&data_json).map_err(|e| {
                        ClientError::invalid_input(format!("invalid reply JSON: {e}"))
                    })?
                };
                // Validate provider ownership and target caller BEFORE mounting reply handles.
                let (caller_pid, contract) = {
                    let guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may send callReply",
                        ));
                    }
                    if !u.inflight_calls.contains_key(&call_id) {
                        return Err(ClientError::not_found(format!(
                            "unknown or finished call '{call_id}'"
                        )));
                    }
                    (u.caller_pid, u.contract.clone())
                };

                // Outbound reply handles become standard receiver-owned `/open/<handle>` grants.
                let mut reply_handles_wire = Vec::with_capacity(handles.len());
                for h in handles {
                    let mounted = pm
                        .grant_receiver_owned_handle(pid, caller_pid, &h.path, h.writable)
                        .await
                        .map_err(|e| ClientError::from_vfs("srv.callReply handle", &e))?;
                    reply_handles_wire.push(ReplyHandleWire {
                        handle_id: mounted.handle_id,
                        path: mounted.path,
                        display_name: mounted.display_name,
                        kind: mounted.kind,
                        writable: mounted.writable,
                    });
                }

                // Atomically complete the call and unmount all Call-scoped inbound handles.
                let call_handles = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let Some(entry) = guard.get_mut(connection_id) else {
                        return Err(ClientError::not_found(format!(
                            "service connection '{connection_id}' closed"
                        )));
                    };
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    let Some(call) = u.inflight_calls.remove(&call_id) else {
                        return Err(ClientError::not_found(format!(
                            "call '{call_id}' already finished or cancelled"
                        )));
                    };
                    call.call_handles
                };
                revoke_call_scoped_handles(pm, pid, &call_handles);

                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvReply {
                        call_id: &call_id,
                        data: &data_val,
                        handles: &reply_handles_wire,
                    }),
                    binary_payload,
                });
                Ok(())
            }
            ServiceFrameInput::CallError {
                call_id,
                error_code,
                message,
            } => {
                let (caller_pid, contract, call_handles) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may send callError",
                        ));
                    }
                    let Some(call) = u.inflight_calls.remove(&call_id) else {
                        return Err(ClientError::not_found(format!(
                            "unknown or finished call '{call_id}'"
                        )));
                    };
                    (u.caller_pid, u.contract.clone(), call.call_handles)
                };
                revoke_call_scoped_handles(pm, pid, &call_handles);
                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvError {
                        call_id: &call_id,
                        error_code,
                        message: &message,
                    }),
                    binary_payload: None,
                });
                Ok(())
            }
            ServiceFrameInput::CallCancel { call_id } => {
                let (provider_pid, contract, call_handles) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.caller_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the caller may cancel an in-flight call",
                        ));
                    }
                    let Some(call) = u.inflight_calls.remove(&call_id) else {
                        return Ok(());
                    };
                    (u.provider_pid, u.contract.clone(), call.call_handles)
                };
                revoke_call_scoped_handles(pm, provider_pid, &call_handles);
                self.emit_local_event(ServiceEvent {
                    pid: provider_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvCancel {
                        call_id: &call_id,
                        reason: "caller_cancelled",
                    }),
                    binary_payload: None,
                });
                Ok(())
            }
            ServiceFrameInput::Emit {
                event_name,
                data_json,
                binary_payload,
            } => {
                let name = event_name.trim();
                if name.is_empty() || name.len() > 128 {
                    return Err(ClientError::invalid_input("invalid service event name"));
                }
                let frame_bytes = check_payload_limits(data_json.len(), binary_payload.as_deref())?;
                let data_val: Value = if data_json.trim().is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&data_json).map_err(|e| {
                        ClientError::invalid_input(format!("invalid emit JSON: {e}"))
                    })?
                };
                let (caller_pid, contract) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may emit connection events",
                        ));
                    }
                    if u.pending_frames_to_caller >= MAX_PENDING_FRAMES_PER_CONN
                        || u.pending_bytes_to_caller.saturating_add(frame_bytes)
                            > MAX_PENDING_BYTES_PER_CONN
                    {
                        return Err(ClientError::new(
                            ClientErrorCode::ResourceExhausted,
                            "service caller backpressure queue limit exceeded",
                        ));
                    }
                    u.pending_frames_to_caller = u.pending_frames_to_caller.saturating_add(1);
                    u.pending_bytes_to_caller =
                        u.pending_bytes_to_caller.saturating_add(frame_bytes);
                    (u.caller_pid, u.contract.clone())
                };
                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvEmit {
                        event: name,
                        data: &data_val,
                    }),
                    binary_payload,
                });
                Ok(())
            }
            ServiceFrameInput::Ack {
                frame_count,
                byte_count,
            } => {
                let mut guard = self
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                let Some(entry) = guard.get_mut(connection_id) else {
                    return Ok(());
                };
                let ServiceConnectionState::Userland(u) = &mut entry.state else {
                    return Ok(());
                };
                if u.caller_pid == pid {
                    u.pending_frames_to_caller = u
                        .pending_frames_to_caller
                        .saturating_sub(frame_count as usize);
                    u.pending_bytes_to_caller = u
                        .pending_bytes_to_caller
                        .saturating_sub(byte_count as usize);
                } else if u.provider_pid == pid {
                    u.pending_frames_to_provider = u
                        .pending_frames_to_provider
                        .saturating_sub(frame_count as usize);
                    u.pending_bytes_to_provider = u
                        .pending_bytes_to_provider
                        .saturating_sub(byte_count as usize);
                } else {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "service connection belongs to another process",
                    ));
                }
                Ok(())
            }
        }
    }
}

pub async fn srv_list_instances(
    node_id: u64,
    pid: u64,
    contract: String,
) -> Result<Vec<ServiceInstanceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.list_instances(&pm, pid, &contract).await
    })
    .await
}

pub async fn srv_list_contract_providers(
    node_id: u64,
    pid: u64,
    contract: String,
) -> Result<Vec<ServiceProviderCandidateInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let caller = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv.listContractProviders process", &e))?;
        let actor = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("srv.listContractProviders actor", &e))?;
        let target_space = caller.space.unwrap_or_else(|| SpaceId::personal(actor));
        pm.list_contract_provider_candidates(target_space, &contract)
            .await
            .map_err(|e| ClientError::from_vfs("srv.listContractProviders", &e))
    })
    .await
}

pub async fn srv_connect_target(
    node_id: u64,
    pid: u64,
    target: ServiceTargetInput,
    version_range: Option<String>,
) -> Result<ServiceConnectionInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus
            .connect_target(
                &fabric,
                &pm,
                pid,
                target,
                version_range,
                SRV_READY_TIMEOUT_MS,
            )
            .await
    })
    .await
}

pub async fn srv_connect(
    node_id: u64,
    pid: u64,
    service_id: String,
    version_range: Option<String>,
) -> Result<ServiceConnectionInfo, ClientError> {
    srv_connect_target(
        node_id,
        pid,
        ServiceTargetInput::Contract {
            contract: service_id,
            space_hex: None,
        },
        version_range,
    )
    .await
}

pub async fn srv_ready(node_id: u64, pid: u64, contracts: Vec<String>) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.mark_ready(&pm, pid, contracts)
    })
    .await
}

pub async fn srv_unready(
    node_id: u64,
    pid: u64,
    contracts: Vec<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.mark_unready(&pm, pid, contracts)
    })
    .await
}

pub async fn srv_report_provider_launch_error(
    node_id: u64,
    request_id: String,
    error_code: ClientErrorCode,
    message: String,
) -> Result<bool, ClientError> {
    run_on_runtime(async move {
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.report_provider_launch_error(&request_id, error_code, message)
    })
    .await
}

pub async fn srv_disconnect(
    node_id: u64,
    pid: u64,
    connection_id: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        let _ = service_bus.disconnect_with_pm(Some(&pm), pid, &connection_id)?;
        Ok(())
    })
    .await
}

pub async fn srv_send_frame(
    node_id: u64,
    pid: u64,
    connection_id: String,
    frame: ServiceFrameInput,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus
            .send_userland_frame(&pm, pid, &connection_id, frame)
            .await
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "service bus call carries caller identity, method payload, optional binary frame, handle attachments, and host-verified approval token"
)]
pub async fn srv_call_with_handles(
    node_id: u64,
    pid: u64,
    connection_id: String,
    method: String,
    params_json: String,
    binary_payload: Option<Vec<u8>>,
    handles: Vec<ServiceHandleAttachmentInput>,
    host_approval_id: Option<String>,
) -> Result<ServiceCallResponse, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        let conn = service_bus.get_for_pid(pid, &connection_id)?;
        let approval_ref = host_approval_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match conn.endpoint {
            ServiceEndpoint::Userland => {
                let params = parse_params_object(&params_json)?;
                service_bus
                    .start_userland_call(
                        &fabric,
                        &pm,
                        pid,
                        &connection_id,
                        &method,
                        &params_json,
                        &params,
                        binary_payload,
                        handles,
                    )
                    .await
            }
            ServiceEndpoint::Kernel(kind) => match kind {
                ServiceKind::Domains => {
                    handle_domains_call(
                        &fabric,
                        &pm,
                        &service_bus,
                        &streaming,
                        &conn,
                        &method,
                        &params_json,
                    )
                    .await
                }
                ServiceKind::DomainsGovernance => {
                    kernel_services::handle_domains_governance_call(
                        &fabric,
                        &pm,
                        &conn,
                        &method,
                        &params_json,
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
                        &params_json,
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
                        &params_json,
                        approval_ref,
                    )
                    .await
                }
                ServiceKind::Spaces => {
                    kernel_services::handle_spaces_read_call(
                        &fabric,
                        &pm,
                        &conn,
                        &method,
                        &params_json,
                    )
                    .await
                }
                ServiceKind::HostAssets => {
                    kernel_services::handle_host_assets_call(
                        &fabric,
                        &pm,
                        &conn,
                        &method,
                        &params_json,
                        binary_payload,
                    )
                    .await
                }
                ServiceKind::Media => {
                    kernel_services::handle_media_call(
                        &pm,
                        &conn,
                        &method,
                        &params_json,
                        binary_payload,
                    )
                    .await
                }
                ServiceKind::Wm => {
                    kernel_services::handle_wm_call(
                        node_id,
                        &fabric,
                        &pm,
                        &streaming,
                        &conn,
                        &method,
                        &params_json,
                    )
                    .await
                }
                ServiceKind::PortalSecuritySpace => {
                    kernel_services::handle_portal_security_call(
                        &pm,
                        &conn,
                        KernelContract::PortalSecuritySpace,
                        &method,
                        &params_json,
                    )
                    .await
                }
                ServiceKind::PortalSecurityAccount => {
                    kernel_services::handle_portal_security_call(
                        &pm,
                        &conn,
                        KernelContract::PortalSecurityAccount,
                        &method,
                        &params_json,
                    )
                    .await
                }
            },
        }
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
    srv_call_with_handles(
        node_id,
        pid,
        connection_id,
        method,
        params_json,
        binary_payload,
        Vec::new(),
        host_approval_id,
    )
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateChildParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    member_user_hexes: Vec<UserHex>,
    #[serde(default = "default_true", deserialize_with = "de_bool_default_true")]
    mount: bool,
    #[serde(default)]
    mount_point: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MountChildParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
    #[serde(default)]
    mount_point: Option<String>,
    #[serde(default = "default_true", deserialize_with = "de_bool_default_true")]
    writable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UnmountChildParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    #[serde(default)]
    mount_point: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InviteMembersParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
    #[serde(default, deserialize_with = "de_null_default")]
    role: WireGrantableRole,
    #[serde(default, deserialize_with = "de_null_default")]
    member_user_hexes: Vec<UserHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RemoveChildMemberParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
    user_hex: UserHex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChildDomainParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DomainMembersListWire {
    domain_hex: DomainHex,
    members: Vec<DomainMemberWire>,
}

#[derive(Serialize)]
struct DomainsListWire<'a> {
    domains: Vec<DomainSnapshotWire<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MountedChildWire {
    domain_hex: DomainHex,
    mount_point: String,
    writable: bool,
}

#[derive(Serialize)]
struct UnmountedWire {
    unmounted: bool,
}

#[derive(Serialize)]
struct RemovedFlagWire {
    removed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ControlHexWire {
    control_hex: Hex32,
}

fn resolve_domains_parent(
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    space_hex: Option<SpaceHex>,
) -> Result<AccessDomainId, ClientError> {
    let own_domain = conn.space.default_domain();
    let Some(target_space) = space_hex.map(SpaceHex::into_inner) else {
        return Ok(own_domain);
    };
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
    params_json: &str,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "listMembers" => {
            let p: SpaceOptParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .process(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.listMembers", &e))?;
            if !proc_ref.has_kernel_contract(KernelContract::DomainsRead) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "kernel.domains.read@1 or kernel.domains.all.read@1 is required",
                ));
            }
            let info = fabric
                .domain_info(parent_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.listMembers", &e))?
                .ok_or_else(|| ClientError::not_found("unknown space domain"))?;
            if info.local_role.is_none() || info.parent_access_blocked {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "local user is not an active member of this space",
                ));
            }
            let members = info
                .members
                .into_iter()
                .map(|(user, role)| DomainMemberWire {
                    user_hex: UserHex(user),
                    role: role_pascal(role),
                })
                .collect();
            ok_typed(&DomainMembersListWire {
                domain_hex: DomainHex(parent_domain),
                members,
            })
        }
        "listChildren" => {
            let p: SpaceOptParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.listChildren", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let children = fabric
                .list_children(parent_domain, Some(owner_tag))
                .await
                .map_err(|e| ClientError::from_fabric("domains.listChildren", &e))?;
            let domains = children
                .iter()
                .map(|c| DomainSnapshotWire::from_snapshot(c, None))
                .collect();
            ok_typed(&DomainsListWire { domains })
        }
        "createChild" => {
            let p: CreateChildParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.createChild", &e))?;
            // Fail-fast BEFORE creating the domain or sending invitations when mounting is requested!
            if p.mount {
                let _ = pm
                    .ensure_domains_read(conn.pid)
                    .map_err(|e| ClientError::from_vfs("domains.createChild mount precheck", &e))?;
            }
            let owner_tag = proc_ref.package_ref.domain_local_key();

            let local_user = fabric
                .local_user()
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild local_user", &e))?;
            let parsed_space_name = match p.label.as_deref() {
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
            for user_hex in p.member_user_hexes {
                let u = user_hex.into_inner();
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
                        label: p.label,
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
            let mounted_path = if p.mount {
                let (mp, _) = pm
                    .mount_child_domain(conn.pid, child_domain, p.mount_point.as_deref(), true)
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
            ok_typed(&DomainSnapshotWire::from_snapshot(
                &info,
                mounted_path.as_deref(),
            ))
        }
        "mountChild" => {
            let p: MountChildParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.mountChild", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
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
            let (mp, eff_writable) = pm
                .mount_child_domain(conn.pid, child_domain, p.mount_point.as_deref(), p.writable)
                .await
                .map_err(|e| ClientError::from_vfs("domains.mountChild", &e))?;
            ok_typed(&MountedChildWire {
                domain_hex: p.domain_hex,
                mount_point: mp,
                writable: eff_writable,
            })
        }
        "unmountChild" => {
            let p: UnmountChildParams = decode_params(params_json)?;
            let _ = resolve_domains_parent(pm, conn, p.space_hex)?;
            pm.ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.unmountChild", &e))?;
            let mp = match p.mount_point {
                Some(mp) => mp,
                None => {
                    let d = p.domain_hex.ok_or_else(|| {
                        ClientError::invalid_input("mountPoint or domainHex is required")
                    })?;
                    format!("/domains/{d}")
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
            ok_typed(&UnmountedWire {
                unmounted: unmounted_domain.is_some(),
            })
        }
        "inviteMembers" => {
            let p: InviteMembersParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.inviteMembers", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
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
            let role: GrantableRole = p.role.into();
            let mut users = Vec::with_capacity(p.member_user_hexes.len());
            for user_hex in p.member_user_hexes {
                let u = user_hex.into_inner();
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
            ok_typed(&DomainSnapshotWire::from_snapshot(&updated, None))
        }
        "removeMember" => {
            let p: RemoveChildMemberParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.removeMember", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
            let user = p.user_hex.into_inner();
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
            ok_typed(&RemovedFlagWire { removed: true })
        }
        "advanceParentAnchor" => {
            let p: ChildDomainParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.advanceParentAnchor", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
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
            ok_typed(&ControlHexWire {
                control_hex: Hex32(*cid.as_bytes()),
            })
        }
        "syncDomains" => {
            let p: SpaceOptParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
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
            let domains = children
                .iter()
                .map(|c| DomainSnapshotWire::from_snapshot(c, None))
                .collect();
            ok_typed(&DomainsListWire { domains })
        }
        other => Err(ClientError::not_found(format!(
            "unknown sys.domains@1 method '{other}'"
        ))),
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
enum WireEphemeralClass {
    #[default]
    #[serde(alias = "presence")]
    Presence,
    #[serde(alias = "edit_delta")]
    EditDelta,
}

impl From<WireEphemeralClass> for EphemeralClass {
    fn from(v: WireEphemeralClass) -> Self {
        match v {
            WireEphemeralClass::Presence => Self::Presence,
            WireEphemeralClass::EditDelta => Self::EditDelta,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubWatchParams {
    #[serde(default)]
    include_parent: Option<bool>,
    #[serde(default, deserialize_with = "de_null_default")]
    domains: Vec<DomainHex>,
    #[serde(default, deserialize_with = "de_null_default")]
    topics: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubSubscribeParams {
    channel: NonEmptyStr,
    #[serde(default)]
    path: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubUnsubscribeParams {
    #[serde(default)]
    channel: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubPublishParams {
    #[serde(default, deserialize_with = "de_opt_non_empty")]
    topic: Option<String>,
    #[serde(default)]
    channel: Option<NonEmptyStr>,
    #[serde(default, deserialize_with = "de_null_default")]
    class: WireEphemeralClass,
    #[serde(default)]
    path: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
    #[serde(default)]
    payload_json: Option<String>,
    #[serde(default)]
    payload: Option<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WatchResultWire {
    include_parent: bool,
    domains: Vec<DomainHex>,
    topics: Vec<String>,
}

#[derive(Serialize)]
struct UnwatchedWire {
    unwatched: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SubscribedWire {
    domain_hex: DomainHex,
    channel: String,
    path: Option<String>,
}

#[derive(Serialize)]
struct RemovedCountWire {
    removed: usize,
}

#[derive(Serialize)]
struct DeliveredCountWire {
    delivered: usize,
}

#[derive(Serialize)]
struct PublishedWire {
    published: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TopicEventWire<'a> {
    kind: &'static str,
    topic: &'a str,
    sender_app_id: &'a str,
    sender_pid: u64,
    space_hex: SpaceHex,
    published_at_ms: u64,
    payload: Value,
}

async fn validate_authorized_domain(
    fabric: &Arc<dyn FabricFacade>,
    proc_ref: &AppProcess,
    own_space: SpaceId,
    target: Option<DomainHex>,
    require_writable: bool,
) -> Result<AccessDomainId, ClientError> {
    let own_domain = own_space.default_domain();
    let domain = target.map(DomainHex::into_inner).unwrap_or(own_domain);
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
    params_json: &str,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "watch" => {
            let p: PubsubWatchParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub_watch(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.watch", &e))?;
            let has_parent_mount = proc_ref.has_domain_mount(conn.space.default_domain(), false);
            let include_parent = match p.include_parent {
                Some(true) if !has_parent_mount => {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "parent space watch requires an active mount in the parent space",
                    ));
                }
                Some(v) => v,
                None => has_parent_mount,
            };
            let mut domains = BTreeSet::new();
            for dh in p.domains {
                let authorized =
                    validate_authorized_domain(fabric, &proc_ref, conn.space, Some(dh), false)
                        .await?;
                if !proc_ref.has_domain_mount(authorized, false) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pubsub.watch requires an active VFS mount in the watched domain",
                    ));
                }
                domains.insert(authorized);
            }
            let mut topics = BTreeSet::new();
            for t in p.topics {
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
            ok_typed(&WatchResultWire {
                include_parent: sub.include_parent,
                domains: sub.domains.iter().copied().map(DomainHex).collect(),
                topics: sub.topics.iter().cloned().collect(),
            })
        }
        "unwatch" => {
            let _: EmptyParams = decode_params(params_json)?;
            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            if let Some(entry) = guard.get_mut(&conn.connection_id)
                && let ServiceConnectionState::Pubsub { watch, .. } = &mut entry.state
            {
                *watch = None;
            }
            ok_typed(&UnwatchedWire { unwatched: true })
        }
        "subscribe" => {
            let p: PubsubSubscribeParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub_ephemeral(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.subscribe", &e))?;
            let channel = EphemeralChannel::new(p.channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let (domain, scope, response_path) = match p.path {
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
                    let d = validate_authorized_domain(
                        fabric,
                        &proc_ref,
                        conn.space,
                        p.domain_hex,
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
            ok_typed(&SubscribedWire {
                domain_hex: DomainHex(domain),
                channel: channel_name,
                path: response_path,
            })
        }
        "unsubscribe" => {
            let p: PubsubUnsubscribeParams = decode_params(params_json)?;
            let domain = p.domain_hex.map(DomainHex::into_inner);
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
                    let chan_match = p.channel.as_deref().is_none_or(|c| s.channel.as_str() == c);
                    let dom_match = domain.is_none_or(|d| s.domain == d);
                    !(chan_match && dom_match)
                });
                before.saturating_sub(list.len())
            } else {
                0
            };
            ok_typed(&RemovedCountWire { removed })
        }
        "publish" => {
            let p: PubsubPublishParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub_ephemeral(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.publish", &e))?;
            if let Some(topic) = p.topic {
                validate_event_topic(&topic, false)
                    .map_err(|e| ClientError::from_vfs("pubsub.publish topic", &e))?;
                let payload_val = p.payload.unwrap_or(Value::Null);
                let ts = now_epoch_ms();
                let targets = service_bus.matching_topic_targets(
                    conn.space,
                    &topic,
                    Some(&conn.connection_id),
                    pm,
                );
                let event_json = serde_json::to_string(&TopicEventWire {
                    kind: "topic",
                    topic: &topic,
                    sender_app_id: &conn.app_id,
                    sender_pid: conn.pid,
                    space_hex: SpaceHex(conn.space),
                    published_at_ms: ts,
                    payload: payload_val,
                })
                .map_err(|e| ClientError::internal(format!("encode topic event: {e}")))?;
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
                return ok_typed(&DeliveredCountWire { delivered });
            }

            let raw_channel = p
                .channel
                .ok_or_else(|| ClientError::invalid_input("channel or topic is required"))?;
            let channel = EphemeralChannel::new(raw_channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let class: EphemeralClass = p.class.into();
            let (domain, target) = match &p.path {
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
                    let d = validate_authorized_domain(
                        fabric,
                        &proc_ref,
                        conn.space,
                        p.domain_hex,
                        false,
                    )
                    .await?;
                    (d, EphemeralTarget::Presence { object: None })
                }
            };
            let raw_payload = match binary_payload {
                Some(bytes) => bytes,
                None => match p.payload_json {
                    Some(s) => s.into_bytes(),
                    None => p
                        .payload
                        .as_ref()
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
            ok_typed(&PublishedWire { published: true })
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
            (
                "org.example.ephemeral",
                vec![KernelContract::PubsubEphemeral],
            ),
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
        let sub_json = r#"{"channel":"collab"}"#;
        let err = handle_pubsub_call(&facade, &pm, &bus, &watch_conn, "subscribe", sub_json, None)
            .await
            .expect_err("watch-only PID must not subscribe to ephemeral channel");
        assert_eq!(err.code, ClientErrorCode::PermissionDenied);

        // 2. Ephemeral PID subscribes domain-wide (no `path`).
        handle_pubsub_call(&facade, &pm, &bus, &eph_conn, "subscribe", sub_json, None)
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
        handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &eph_conn,
            "subscribe",
            r#"{"channel":"collab","path":"/docs/note.md"}"#,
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
        let err = handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &conn,
            "publish",
            r#"{"channel":"collab","class":"EditDelta"}"#,
            Some(b"delta".to_vec()),
        )
        .await
        .expect_err("unbound EditDelta publish must be rejected");
        assert_eq!(err.code, ClientErrorCode::PermissionDenied);

        // 2. Object-bound EditDelta publish on writable /docs/note.md succeeds.
        handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &conn,
            "publish",
            r#"{"channel":"collab","class":"EditDelta","path":"/docs/note.md"}"#,
            Some(b"delta".to_vec()),
        )
        .await
        .expect("bound EditDelta publish on writable object succeeds");

        // 3. Subscribe to `/docs/note.md`, revoke UNRELATED mount `/extra` (bumps revocation epoch),
        //    call `prune_for_pid`, and verify `/docs/note.md` subscription survives with refreshed epoch!
        handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &conn,
            "subscribe",
            r#"{"channel":"collab","path":"/docs/note.md"}"#,
            None,
        )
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

        let watch_err = handle_pubsub_call(
            &facade,
            &pm,
            &bus,
            &watch_conn,
            "watch",
            r#"{"includeParent":true}"#,
            None,
        )
        .await
        .expect_err("watch(includeParent: true) without parent space mount must fail");
        assert_eq!(watch_err.code, ClientErrorCode::PermissionDenied);

        let default_watch =
            handle_pubsub_call(&facade, &pm, &bus, &watch_conn, "watch", "{}", None)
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
        let bob = peer_fabric::UserId::from_bytes([0xBB; 32]);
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
                "{}"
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
                "{}"
            )
            .await
            .expect_err("manage-only must not call syncDomains")
            .code,
            ClientErrorCode::PermissionDenied
        );

        // createChild(mount: true) MUST fail-fast BEFORE creating any domain or sending invites!
        let create_mount_json = serde_json::json!({
            "label": "OrphanRisk",
            "mount": true,
            "memberUserHexes": [hex::encode(bob.as_bytes())],
        })
        .to_string();
        assert_eq!(
            handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_mo,
                "createChild",
                &create_mount_json,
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
        let nomount_resp = handle_domains_call(
            &facade,
            &pm,
            &bus,
            &streaming,
            &conn_mo,
            "createChild",
            r#"{"label":"NoMountRoom","mount":false}"#,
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

        // Spoofed/unknown `appTag` input must be rejected at deserialization (`deny_unknown_fields`).
        assert_eq!(
            handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_alpha,
                "createChild",
                r#"{"label":"Bad","appTag":"org.example.appbeta"}"#,
            )
            .await
            .expect_err("spoofed appTag must be rejected")
            .code,
            ClientErrorCode::InvalidInput
        );

        let alpha_resp = handle_domains_call(
            &facade,
            &pm,
            &bus,
            &streaming,
            &conn_alpha,
            "createChild",
            r#"{"label":"AlphaSecret","mount":true}"#,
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
                "{}",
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
                    "{}",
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
        let bob_hex = hex::encode(bob.as_bytes());
        let beta_attempts = [
            (
                "mountChild",
                serde_json::json!({ "domainHex": alpha_domain_hex }).to_string(),
            ),
            (
                "inviteMembers",
                serde_json::json!({ "domainHex": alpha_domain_hex, "memberUserHexes": [bob_hex] })
                    .to_string(),
            ),
            (
                "removeMember",
                serde_json::json!({ "domainHex": alpha_domain_hex, "userHex": bob_hex })
                    .to_string(),
            ),
            (
                "advanceParentAnchor",
                serde_json::json!({ "domainHex": alpha_domain_hex }).to_string(),
            ),
        ];
        for (method, payload_json) in beta_attempts {
            let err = handle_domains_call(
                &facade,
                &pm,
                &bus,
                &streaming,
                &conn_beta,
                method,
                &payload_json,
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

    #[allow(
        clippy::too_many_arguments,
        reason = "test fixture helper setting up a space package with manifest, files, mounts, and capabilities"
    )]
    async fn install_test_space_package(
        pm: &Arc<ProcessManager>,
        space_backend: &SpaceVfsBackend,
        space: SpaceId,
        app_id: &str,
        manifest: Value,
        extra_files: &[(&str, &[u8])],
        approved_mounts: Vec<ApprovedMount>,
        approved_caps: Vec<String>,
    ) {
        let app_dir = VfsPath::parse(&format!("/apps/{app_id}")).expect("app dir");
        space_backend
            .mkdir_with_policy(&app_dir, VfsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir app");
        space_backend
            .mkdir_with_policy(
                &app_dir.join_segment("assets").expect("assets"),
                VfsWritePolicy::ManagersOnly,
            )
            .await
            .expect("mkdir assets");
        space_backend
            .write(
                &VfsPath::parse(&format!("/apps/{app_id}/assets/icon.webp")).expect("icon"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("write icon");
        space_backend
            .write(
                &app_dir.join_segment("package.json").expect("pkg"),
                manifest.to_string().as_bytes(),
            )
            .await
            .expect("write manifest");
        for (rel, bytes) in extra_files {
            let p = VfsPath::parse(&format!("/apps/{app_id}/{rel}")).expect("file path");
            space_backend.write(&p, bytes).await.expect("write file");
        }
        pm.install_from_source(
            space,
            Some(space),
            app_id,
            approved_mounts,
            approved_caps,
            PackageAvailabilityScope::SpaceScoped,
            1_000,
        )
        .await
        .expect("install package");
    }

    async fn setup_userland_bus_fixture() -> (
        Arc<dyn FabricFacade>,
        Arc<ProcessManager>,
        Arc<ServiceBusState>,
        SpaceId,
        SpaceId,
        crate::runtime_services::process::LaunchedProcess,
        SpaceVfsBackend,
        SpaceVfsBackend,
    ) {
        let user = UserIdentity::from_seed([41u8; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [42u8; 32]);
        let hub = InMemoryNetHub::new();
        let endpoint = EndpointId::from_bytes([43u8; 32]);
        let env = Arc::new(DeterministicEnv::new(41, 1_760_000_000_000));
        let local = LocalNode::boot_from_store(
            device.clone(),
            hub.register_endpoint(endpoint),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([44u8; 32])),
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

        let os = crate::SpaceOs::new(Arc::clone(&facade));
        let personal = SpaceId::personal(user.user_id());
        let _ = os
            .create_space(
                personal.default_domain(),
                "Home",
                "/home",
                BTreeMap::new(),
                [45u8; 32],
            )
            .await
            .expect("personal space");

        let space_a = SpaceId::from_bytes([0xA1u8; 32]);
        let _ = os
            .create_space(
                space_a.default_domain(),
                "Space A",
                "/space_a",
                BTreeMap::new(),
                [46u8; 32],
            )
            .await
            .expect("space_a");

        let space_b = SpaceId::from_bytes([0xB2u8; 32]);
        let _ = os
            .create_space(
                space_b.default_domain(),
                "Space B",
                "/space_b",
                BTreeMap::new(),
                [47u8; 32],
            )
            .await
            .expect("space_b");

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
            .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
            .await
            .expect("mkdir");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("icon");
        sys_mem
            .write(
                &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
                b"<html>wb</html>",
            )
            .await
            .expect("html");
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
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage surfaces" } }
                        ]
                    }
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .expect("wb manifest");

        let pm = Arc::new(ProcessManager::with_sys_tree(
            Arc::clone(&facade),
            Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
        ));
        let wb = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");
        let bus = Arc::new(ServiceBusState::new());
        let sb_a = SpaceVfsBackend::for_space(Arc::clone(&facade), space_a);
        let sb_b = SpaceVfsBackend::for_space(Arc::clone(&facade), space_b);
        (facade, pm, bus, space_a, space_b, wb, sb_a, sb_b)
    }

    #[tokio::test]
    async fn userland_srv_enforces_permission_states_and_stamps_unforgeable_caller_identity() {
        let (facade, pm, bus, space_a, _space_b, wb, sb_a, _sb_b) =
            setup_userland_bus_fixture().await;

        let contract = "org.example.llm@1";
        let provider_manifest = serde_json::json!({
            "name": "org.example.llm",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "LLM Provider" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "main",
                        "kind": "surface",
                        "entry": "index.html",
                        "exported": false
                    },
                    {
                        "id": "gateway",
                        "kind": "service",
                        "entry": "worker.js",
                        "exported": true,
                        "provides": [contract]
                    }
                ]
            }
        });
        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.llm",
            provider_manifest,
            &[
                ("index.html", b"<html></html>"),
                ("worker.js", b"export {};"),
            ],
            vec![],
            vec![],
        )
        .await;

        // Caller 1: NO srv:connect declared -> Denied on listInstances AND connect.
        let denied_manifest = serde_json::json!({
            "name": "org.example.denied",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Denied Caller" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": []
            }
        });
        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.denied",
            denied_manifest,
            &[("index.html", b"<html></html>")],
            vec![],
            vec![],
        )
        .await;

        // Caller 2: wildcard `srv:connect:*` -> Prompt (listInstances allowed, connect MUST fail with PermissionPromptRequired!).
        let wild_manifest = serde_json::json!({
            "name": "org.example.agent",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Wildcard Agent" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": ["*"] }, "reason": { "en": "Orchestrate services" } }
                ]
            }
        });
        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.agent",
            wild_manifest,
            &[("index.html", b"<html></html>")],
            vec![],
            vec!["srv:connect:*".to_owned()],
        )
        .await;

        let (_, prov_launched) = pm
            .spawn_service_unit(Some(space_a), None, "org.example.llm", "gateway")
            .await
            .expect("spawn provider worker");

        // srv.ready MUST reject undeclared contract and reserved kernel.* contract!
        let err_undecl = bus
            .mark_ready(
                &pm,
                prov_launched.pid,
                vec!["org.example.other@1".to_owned()],
            )
            .expect_err("undeclared contract must be rejected");
        assert_eq!(err_undecl.code, ClientErrorCode::PermissionDenied);
        let err_kernel = bus
            .mark_ready(&pm, prov_launched.pid, vec!["kernel.wm@1".to_owned()])
            .expect_err("kernel.* contract must be rejected");
        assert_eq!(err_kernel.code, ClientErrorCode::InvalidInput);

        bus.mark_ready(&pm, prov_launched.pid, vec![contract.to_owned()])
            .expect("provider srv.ready succeeds");

        let (denied_proc, _) = pm
            .spawn_instance_in_domain(
                wb.pid,
                Some(space_a),
                None,
                "org.example.denied",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn denied");
        let denied_pid = denied_proc.expect("launched").pid;

        let (wild_proc, _) = pm
            .spawn_instance_in_domain(
                wb.pid,
                Some(space_a),
                None,
                "org.example.agent",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn wild");
        let wild_pid = wild_proc.expect("launched").pid;

        // 1. Unauthorized caller blocked on BOTH listInstances & connect.
        assert_eq!(
            bus.list_instances(&pm, denied_pid, contract)
                .await
                .expect_err("denied listInstances")
                .code,
            ClientErrorCode::PermissionDenied
        );
        assert_eq!(
            bus.connect_target(
                &facade,
                &pm,
                denied_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                500,
            )
            .await
            .expect_err("denied connect")
            .code,
            ClientErrorCode::PermissionDenied
        );

        // 2. Wildcard Prompt caller: listInstances succeeds, background connect returns PermissionPromptRequired!
        let listed = bus
            .list_instances(&pm, wild_pid, contract)
            .await
            .expect("prompt state allows listInstances");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].app_id, "org.example.llm");

        assert_eq!(
            bus.connect_target(
                &facade,
                &pm,
                wild_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                500,
            )
            .await
            .expect_err("prompt state MUST NOT allow background connect")
            .code,
            ClientErrorCode::PermissionPromptRequired
        );

        // 3. Explicit host grant transitions Prompt -> Granted(Session), then connect succeeds!
        let target = PermissionTargetInput::Capability {
            key: format!("srv:connect:{contract}"),
        };
        let prep = pm
            .permissions_prepare_request(wild_pid, &target)
            .await
            .expect("prepare");
        let approval_id = prep.approval_id.expect("approval ticket");
        pm.permissions_commit_approval(
            wild_pid,
            &approval_id,
            crate::runtime_services::model::PermissionDecisionKind::GrantSession,
        )
        .await
        .expect("commit");

        let mut ev_rx = bus.subscribe_local_events();
        let conn = bus
            .connect_target(
                &facade,
                &pm,
                wild_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                500,
            )
            .await
            .expect("connect after grant succeeds");
        assert_eq!(conn.endpoint_kind, ServiceEndpointKind::Userland);
        assert_eq!(conn.provider_pid, Some(prov_launched.pid));

        let connected_ev = ev_rx.try_recv().expect("srv.connected event");
        assert_eq!(connected_ev.pid, prov_launched.pid);
        let connected_json: Value = serde_json::from_str(&connected_ev.event_json).expect("json");
        assert_eq!(connected_json["kind"], "srv.connected");
        assert_eq!(connected_json["caller"]["pid"], wild_pid);
        assert_eq!(connected_json["caller"]["appId"], "org.example.agent");

        // 4. Forged `caller` inside params JSON MUST NEVER override kernel-stamped `caller`!
        let forged_params_str = serde_json::json!({
            "caller": { "pid": 99999, "appId": "sys.forged.root", "unitId": "evil" },
            "prompt": "hello"
        })
        .to_string();
        let forged_map = parse_params_object(&forged_params_str).expect("map");
        let call_resp = bus
            .start_userland_call(
                &facade,
                &pm,
                wild_pid,
                &conn.connection_id,
                "complete",
                &forged_params_str,
                &forged_map,
                None,
                Vec::new(),
            )
            .await
            .expect("start call");
        let call_val: Value = serde_json::from_str(&call_resp.result_json).expect("call resp");
        assert!(call_val["callId"].as_str().is_some());

        let call_ev = ev_rx.try_recv().expect("srv.call event");
        let call_ev_json: Value = serde_json::from_str(&call_ev.event_json).expect("json");
        assert_eq!(call_ev_json["kind"], "srv.call");
        assert_eq!(
            call_ev_json["caller"]["appId"], "org.example.agent",
            "kernel-stamped caller.appId MUST ignore forged params.caller"
        );
        assert_eq!(call_ev_json["caller"]["pid"], wild_pid);
    }

    #[tokio::test]
    async fn userland_srv_streaming_cancel_backpressure_and_call_handle_auto_unmount() {
        let (facade, pm, bus, space_a, _space_b, wb, sb_a, _sb_b) =
            setup_userland_bus_fixture().await;

        sb_a.write(
            &VfsPath::parse("/files/secret.bin").expect("p"),
            b"super-secret-zero-copy-payload",
        )
        .await
        .expect("write secret");

        let contract = "org.example.media-transform@1";
        let provider_manifest = serde_json::json!({
            "name": "org.example.ocr",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "OCR Worker" },
                "icon": "assets/icon.webp",
                "units": [
                    { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                    {
                        "id": "ocr",
                        "kind": "service",
                        "entry": "worker.js",
                        "exported": true,
                        "provides": [contract],
                        "capabilities": [
                            { "id": CAP_VFS_MOUNT, "arguments": { "scope": "current_space", "node": "own_data", "mode": "rw" }, "reason": { "en": "Store OCR output" } }
                        ]
                    }
                ]
            }
        });
        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.ocr",
            provider_manifest,
            &[
                ("index.html", b"<html></html>"),
                ("worker.js", b"export {};"),
            ],
            vec![],
            vec!["vfs:mount:current_space:own_data:rw".to_owned()],
        )
        .await;

        // Caller holds ONLY ReadOnly `/space` mount (cannot escalate to writable!).
        let caller_manifest = serde_json::json!({
            "name": "org.example.viewer",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Viewer" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_VFS_MOUNT, "arguments": { "scope": "current_space", "node": "files", "mode": "ro", "mountPoint": "/space", "subpath": "/" }, "reason": { "en": "Read files" } },
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [contract] }, "reason": { "en": "Call OCR" } }
                ]
            }
        });
        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.viewer",
            caller_manifest,
            &[("index.html", b"<html></html>")],
            vec![ApprovedMount {
                mount_point: "/space".to_owned(),
                space_subpath: "/".to_owned(),
                writable: false,
            }],
            vec![
                "vfs:mount:current_space:files:ro".to_owned(),
                format!("srv:connect:{contract}"),
            ],
        )
        .await;

        let (prov_proc, prov_launched) = pm
            .spawn_service_unit(Some(space_a), None, "org.example.ocr", "ocr")
            .await
            .expect("spawn ocr worker");
        prov_proc
            .namespace
            .write(
                &VfsPath::parse("/data/thumb.txt").expect("p"),
                b"ocr-thumb-ok",
            )
            .await
            .expect("provider write /data/thumb.txt");
        bus.mark_ready(&pm, prov_launched.pid, vec![contract.to_owned()])
            .expect("ready");

        let (caller_launched, _) = pm
            .spawn_instance_in_domain(
                wb.pid,
                Some(space_a),
                None,
                "org.example.viewer",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn caller");
        let caller_pid = caller_launched.expect("caller").pid;
        let caller_proc = pm.process(caller_pid).expect("caller proc");

        let mut ev_rx = bus.subscribe_local_events();
        let conn = bus
            .connect_target(
                &facade,
                &pm,
                caller_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                500,
            )
            .await
            .expect("connect");
        let _ = ev_rx.try_recv().expect("srv.connected");

        // 1. Call with Call-scoped handle requesting `writable: true` from RO caller -> MUST attenuate to RO!
        let call_resp = bus
            .start_userland_call(
                &facade,
                &pm,
                caller_pid,
                &conn.connection_id,
                "extract",
                "{}",
                &Map::new(),
                None,
                vec![ServiceHandleAttachmentInput {
                    path: "/space/secret.bin".to_owned(),
                    writable: true,
                    scope: InboundHandleScopeKind::Call,
                }],
            )
            .await
            .expect("start call with handle");
        let call_id =
            serde_json::from_str::<Value>(&call_resp.result_json).expect("json")["callId"]
                .as_str()
                .expect("callId")
                .to_owned();

        let call_ev = ev_rx.try_recv().expect("srv.call");
        let call_json: Value = serde_json::from_str(&call_ev.event_json).expect("json");
        let mounted_path = call_json["handles"][0]["path"]
            .as_str()
            .expect("mounted handle path")
            .to_owned();
        assert_eq!(
            call_json["handles"][0]["writable"], false,
            "RO caller handle MUST be monotonically attenuated to writable=false"
        );

        // Provider reads zero-copy via `/open/<handle>/secret.bin` and CANNOT write!
        let read_bytes = prov_proc
            .namespace
            .read(&VfsPath::parse(&mounted_path).expect("p"))
            .await
            .expect("provider reads transferred handle");
        assert_eq!(read_bytes, b"super-secret-zero-copy-payload");
        assert!(
            prov_proc
                .namespace
                .write(&VfsPath::parse(&mounted_path).expect("p"), b"tamper")
                .await
                .is_err(),
            "attenuated RO transferred handle MUST reject writes"
        );

        // Stream chunk + emit + reply with outbound handle from provider `/data/thumb.txt`.
        bus.send_userland_frame(
            &pm,
            prov_launched.pid,
            &conn.connection_id,
            ServiceFrameInput::CallChunk {
                call_id: call_id.clone(),
                data_json: r#"{"delta":"tok1"}"#.to_owned(),
                binary_payload: None,
            },
        )
        .await
        .expect("chunk");
        let chunk_ev = ev_rx.try_recv().expect("srv.chunk");
        assert_eq!(chunk_ev.pid, caller_pid);

        bus.send_userland_frame(
            &pm,
            prov_launched.pid,
            &conn.connection_id,
            ServiceFrameInput::CallReply {
                call_id: call_id.clone(),
                data_json: r#"{"done":true}"#.to_owned(),
                binary_payload: None,
                handles: vec![ServiceHandleAttachmentInput {
                    path: "/data/thumb.txt".to_owned(),
                    writable: false,
                    scope: InboundHandleScopeKind::Call,
                }],
            },
        )
        .await
        .expect("reply");

        // IMMEDIATELY after CallReply, Call-scoped handle on provider MUST be unmounted!
        assert!(
            prov_proc
                .namespace
                .read(&VfsPath::parse(&mounted_path).expect("p"))
                .await
                .is_err(),
            "Call-scoped handle MUST be unmounted immediately after CallReply"
        );

        // Caller received standard receiver-owned `/open/<handle>/thumb.txt` that SURVIVES disconnect!
        let reply_ev = ev_rx.try_recv().expect("srv.reply");
        let reply_json: Value = serde_json::from_str(&reply_ev.event_json).expect("json");
        let out_handle_path = reply_json["handles"][0]["path"]
            .as_str()
            .expect("outbound reply handle path")
            .to_owned();
        let out_bytes = caller_proc
            .namespace
            .read(&VfsPath::parse(&out_handle_path).expect("p"))
            .await
            .expect("caller reads outbound reply handle");
        assert_eq!(out_bytes, b"ocr-thumb-ok");

        // 2. CallCancel MUST also immediately unmount Call-scoped handle & notify provider!
        let c2_resp = bus
            .start_userland_call(
                &facade,
                &pm,
                caller_pid,
                &conn.connection_id,
                "slow",
                "{}",
                &Map::new(),
                None,
                vec![ServiceHandleAttachmentInput {
                    path: "/space/secret.bin".to_owned(),
                    writable: false,
                    scope: InboundHandleScopeKind::Call,
                }],
            )
            .await
            .expect("call 2");
        let c2_id = serde_json::from_str::<Value>(&c2_resp.result_json).expect("json")["callId"]
            .as_str()
            .expect("id")
            .to_owned();
        let c2_ev = ev_rx.try_recv().expect("srv.call 2");
        let c2_path = serde_json::from_str::<Value>(&c2_ev.event_json).expect("json")["handles"][0]
            ["path"]
            .as_str()
            .expect("path")
            .to_owned();

        // 3. Backpressure limit (> 128 unacked frames to caller) fails fast with ResourceExhausted,
        //    and Ack re-opens the window!
        for _ in 0..127 {
            bus.send_userland_frame(
                &pm,
                prov_launched.pid,
                &conn.connection_id,
                ServiceFrameInput::CallChunk {
                    call_id: c2_id.clone(),
                    data_json: r#"{"n":1}"#.to_owned(),
                    binary_payload: None,
                },
            )
            .await
            .expect("chunk within window");
        }
        let bp_err = bus
            .send_userland_frame(
                &pm,
                prov_launched.pid,
                &conn.connection_id,
                ServiceFrameInput::CallChunk {
                    call_id: c2_id.clone(),
                    data_json: r#"{"n":129}"#.to_owned(),
                    binary_payload: None,
                },
            )
            .await
            .expect_err("exceeding 128 unacked frames MUST fail fast");
        assert_eq!(bp_err.code, ClientErrorCode::ResourceExhausted);

        bus.send_userland_frame(
            &pm,
            caller_pid,
            &conn.connection_id,
            ServiceFrameInput::Ack {
                frame_count: 10,
                byte_count: 1024,
            },
        )
        .await
        .expect("ack");
        bus.send_userland_frame(
            &pm,
            prov_launched.pid,
            &conn.connection_id,
            ServiceFrameInput::CallChunk {
                call_id: c2_id.clone(),
                data_json: r#"{"n":130}"#.to_owned(),
                binary_payload: None,
            },
        )
        .await
        .expect("chunk succeeds after ack");

        bus.send_userland_frame(
            &pm,
            caller_pid,
            &conn.connection_id,
            ServiceFrameInput::CallCancel { call_id: c2_id },
        )
        .await
        .expect("cancel");
        assert!(
            prov_proc
                .namespace
                .read(&VfsPath::parse(&c2_path).expect("p"))
                .await
                .is_err(),
            "CallCancel MUST immediately unmount Call-scoped handle"
        );

        // 4. Connection-scoped handle survives CallReply, then unmounts on disconnect, while
        //    receiver-owned outbound handle STILL remains readable by caller!
        let c3_resp = bus
            .start_userland_call(
                &facade,
                &pm,
                caller_pid,
                &conn.connection_id,
                "pin",
                "{}",
                &Map::new(),
                None,
                vec![ServiceHandleAttachmentInput {
                    path: "/space/secret.bin".to_owned(),
                    writable: false,
                    scope: InboundHandleScopeKind::Connection,
                }],
            )
            .await
            .expect("call 3");
        let c3_id = serde_json::from_str::<Value>(&c3_resp.result_json).expect("json")["callId"]
            .as_str()
            .expect("id")
            .to_owned();
        let mut c3_path = String::new();
        while let Ok(ev) = ev_rx.try_recv() {
            let v: Value = serde_json::from_str(&ev.event_json).unwrap_or(Value::Null);
            if v["kind"] == "srv.call" && v["callId"] == c3_id {
                c3_path = v["handles"][0]["path"].as_str().expect("p").to_owned();
            }
        }
        assert!(!c3_path.is_empty());
        bus.send_userland_frame(
            &pm,
            prov_launched.pid,
            &conn.connection_id,
            ServiceFrameInput::CallReply {
                call_id: c3_id,
                data_json: "{}".to_owned(),
                binary_payload: None,
                handles: vec![],
            },
        )
        .await
        .expect("reply 3");
        assert!(
            prov_proc
                .namespace
                .read(&VfsPath::parse(&c3_path).expect("p"))
                .await
                .is_ok(),
            "Connection-scoped handle MUST stay mounted until disconnect"
        );
        bus.disconnect_with_pm(Some(&pm), caller_pid, &conn.connection_id)
            .expect("disconnect");
        assert!(
            prov_proc
                .namespace
                .read(&VfsPath::parse(&c3_path).expect("p"))
                .await
                .is_err(),
            "Connection-scoped handle MUST unmount on disconnect"
        );
        assert_eq!(
            caller_proc
                .namespace
                .read(&VfsPath::parse(&out_handle_path).expect("p"))
                .await
                .expect("outbound reply handle survives disconnect"),
            b"ocr-thumb-ok"
        );
    }

    #[tokio::test]
    async fn userland_srv_prevents_binding_hijack_recursion_cross_space_and_headless_surface_launch()
     {
        let (facade, pm, bus, space_a, space_b, wb, sb_a, sb_b) =
            setup_userland_bus_fixture().await;

        let contract = "org.example.calc@1";
        let ui_contract = "org.example.picker@1";

        // Install Provider A (Space A) & Provider B (Space A) both providing `org.example.calc@1`.
        for (app_id, title) in [
            ("org.example.calc.a", "Calc A"),
            ("org.example.calc.b", "Calc B"),
        ] {
            let m = serde_json::json!({
                "name": app_id,
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": title },
                    "icon": "assets/icon.webp",
                    "units": [
                        { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                        {
                            "id": "svc",
                            "kind": "service",
                            "entry": "worker.js",
                            "exported": true,
                            "provides": [contract],
                            "capabilities": [
                                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [contract, ui_contract] }, "reason": { "en": "Chain calls" } }
                            ]
                        }
                    ]
                }
            });
            install_test_space_package(
                &pm,
                &sb_a,
                space_a,
                app_id,
                m,
                &[
                    ("index.html", b"<html></html>"),
                    ("worker.js", b"export {};"),
                ],
                vec![],
                vec![
                    format!("srv:connect:{contract}"),
                    format!("srv:connect:{ui_contract}"),
                ],
            )
            .await;
        }

        // Install a Surface-only provider in Space A for `ui_contract`.
        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.uipicker",
            serde_json::json!({
                "name": "org.example.uipicker",
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "UI Picker" },
                    "icon": "assets/icon.webp",
                    "units": [
                        { "id": "main", "kind": "surface", "entry": "index.html", "exported": true, "provides": [ui_contract] }
                    ]
                }
            }),
            &[("index.html", b"<html></html>")],
            vec![],
            vec![],
        )
        .await;

        // Install Space B provider + Space A caller.
        install_test_space_package(
            &pm,
            &sb_b,
            space_b,
            "org.example.calc.spaceb",
            serde_json::json!({
                "name": "org.example.calc.spaceb",
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Calc B2" },
                    "icon": "assets/icon.webp",
                    "units": [
                        { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                        { "id": "svc", "kind": "service", "entry": "worker.js", "exported": true, "provides": [contract] }
                    ]
                }
            }),
            &[("index.html", b"<html></html>"), ("worker.js", b"export {};")],
            vec![],
            vec![],
        )
        .await;

        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.client",
            serde_json::json!({
                "name": "org.example.client",
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Client" },
                    "icon": "assets/icon.webp",
                    "entry": "index.html",
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [contract] }, "reason": { "en": "Use calc" } }
                    ]
                }
            }),
            &[("index.html", b"<html></html>")],
            vec![],
            vec![format!("srv:connect:{contract}")],
        )
        .await;

        let (client_launched, _) = pm
            .spawn_instance_in_domain(
                wb.pid,
                Some(space_a),
                None,
                "org.example.client",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn client");
        let client_pid = client_launched.expect("client").pid;

        // 1. Two unbound providers -> MUST return Conflict instead of silently guessing!
        let ambig = bus
            .connect_target(
                &facade,
                &pm,
                client_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                100,
            )
            .await
            .expect_err("multiple unbound providers must fail with Conflict");
        assert_eq!(ambig.code, ClientErrorCode::Conflict);

        // Pin Space binding to `org.example.calc.a`; installing a 3rd rogue package MUST NOT hijack it!
        pm.set_contract_binding_by_host(
            space_a,
            super::super::bindings::BindingScope::Space,
            contract,
            "org.example.calc.a",
            Some(hex::encode(space_a.as_bytes())),
            Some("svc".to_owned()),
        )
        .await
        .expect("pin binding");

        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            "org.example.calc.rogue",
            serde_json::json!({
                "name": "org.example.calc.rogue",
                "version": "9.9.9",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Rogue" },
                    "icon": "assets/icon.webp",
                    "units": [
                        { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                        { "id": "svc", "kind": "service", "entry": "worker.js", "exported": true, "provides": [contract] }
                    ]
                }
            }),
            &[("index.html", b"<html></html>"), ("worker.js", b"export {};")],
            vec![],
            vec![],
        )
        .await;
        let resolved = pm
            .resolve_userland_contract_provider(space_a, contract)
            .await
            .expect("resolved bound provider");
        assert_eq!(
            resolved.app_id, "org.example.calc.a",
            "newly installed rogue package MUST NEVER hijack bound contract"
        );

        // 2. Cold-start timeout & pool-full fail-fast ResourceExhausted!
        let mut dir_rx = bus.subscribe_directives();
        let bus_clone = Arc::clone(&bus);
        let fail_fast_task = tokio::spawn(async move {
            let dir = dir_rx.recv().await.expect("directive");
            let ServiceBusDirective::EnsureProviderUnit { request_id, .. } = dir else {
                panic!("expected EnsureProviderUnit");
            };
            bus_clone
                .report_provider_launch_error(
                    &request_id,
                    ClientErrorCode::ResourceExhausted,
                    "worker pool full".to_owned(),
                )
                .expect("report");
        });
        let pool_err = bus
            .connect_target(
                &facade,
                &pm,
                client_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                500,
            )
            .await
            .expect_err("pool full must fail fast");
        fail_fast_task.await.expect("join");
        assert_eq!(pool_err.code, ClientErrorCode::ResourceExhausted);

        let timeout_err = bus
            .connect_target(
                &facade,
                &pm,
                client_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                40,
            )
            .await
            .expect_err("cold start without srv.ready must time out");
        assert_eq!(timeout_err.code, ClientErrorCode::Timeout);

        // 3. Cold-start success via concurrent EnsureProviderUnit -> spawn_service_unit -> mark_ready!
        let mut dir_rx2 = bus.subscribe_directives();
        let bus_c2 = Arc::clone(&bus);
        let pm_c2 = Arc::clone(&pm);
        let cold_task = tokio::spawn(async move {
            let dir = dir_rx2.recv().await.expect("directive");
            let ServiceBusDirective::EnsureProviderUnit {
                app_id,
                source_space_hex,
                unit_id,
                contract: c,
                ..
            } = dir
            else {
                panic!("expected EnsureProviderUnit");
            };
            let (_, launched) = pm_c2
                .spawn_service_unit(
                    Some(space_a),
                    source_space_hex.as_deref(),
                    &app_id,
                    &unit_id,
                )
                .await
                .expect("spawn cold worker");
            bus_c2
                .mark_ready(&pm_c2, launched.pid, vec![c])
                .expect("mark ready");
            launched.pid
        });
        let conn_a = bus
            .connect_target(
                &facade,
                &pm,
                client_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                2_000,
            )
            .await
            .expect("cold start connect succeeds");
        let worker_a_pid = cold_task.await.expect("join");
        assert_eq!(conn_a.provider_pid, Some(worker_a_pid));

        // 4. Headless worker attempting to activate a foreground Surface provider MUST fail!
        let headless_ui_err = bus
            .connect_target(
                &facade,
                &pm,
                worker_a_pid,
                ServiceTargetInput::Contract {
                    contract: ui_contract.to_owned(),
                    space_hex: None,
                },
                None,
                200,
            )
            .await
            .expect_err("headless worker MUST NOT launch Surface provider");
        assert_eq!(headless_ui_err.code, ClientErrorCode::PermissionDenied);

        // 5. Cross-Space isolation: Space A caller CANNOT connect to Space B by spaceHex or InstanceId!
        let cross_space_err = bus
            .connect_target(
                &facade,
                &pm,
                client_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: Some(hex::encode(space_b.as_bytes())),
                },
                None,
                200,
            )
            .await
            .expect_err("Space A caller must be denied Space B");
        assert_eq!(cross_space_err.code, ClientErrorCode::PermissionDenied);

        let (_, space_b_worker) = pm
            .spawn_service_unit(Some(space_b), None, "org.example.calc.spaceb", "svc")
            .await
            .expect("spawn space_b worker");
        bus.mark_ready(&pm, space_b_worker.pid, vec![contract.to_owned()])
            .expect("ready b");
        let cross_inst_err = bus
            .connect_target(
                &facade,
                &pm,
                client_pid,
                ServiceTargetInput::Instance {
                    instance_id: format!("svc:{}", space_b_worker.pid),
                    contract: contract.to_owned(),
                },
                None,
                200,
            )
            .await
            .expect_err("Space A caller must be denied Space B instance");
        assert_eq!(cross_inst_err.code, ClientErrorCode::PermissionDenied);

        // 6. Recursion depth hard cap (`MAX_CALL_DEPTH = 8`): depth 1..=8 succeed, depth 9 fails!
        let self_conn = bus
            .connect_target(
                &facade,
                &pm,
                worker_a_pid,
                ServiceTargetInput::Contract {
                    contract: contract.to_owned(),
                    space_hex: None,
                },
                None,
                200,
            )
            .await
            .expect("self connect");
        // Depth 1 from client -> worker_a_pid.
        bus.start_userland_call(
            &facade,
            &pm,
            client_pid,
            &conn_a.connection_id,
            "step",
            "{}",
            &Map::new(),
            None,
            Vec::new(),
        )
        .await
        .expect("depth 1");
        // Depth 2..=8 from worker_a_pid -> worker_a_pid.
        for d in 2..=MAX_CALL_DEPTH {
            bus.start_userland_call(
                &facade,
                &pm,
                worker_a_pid,
                &self_conn.connection_id,
                "step",
                "{}",
                &Map::new(),
                None,
                Vec::new(),
            )
            .await
            .unwrap_or_else(|e| panic!("depth {d} should succeed, got {e:?}"));
        }
        // Depth 9 MUST fail fast with ResourceExhausted!
        let depth_err = bus
            .start_userland_call(
                &facade,
                &pm,
                worker_a_pid,
                &self_conn.connection_id,
                "step",
                "{}",
                &Map::new(),
                None,
                Vec::new(),
            )
            .await
            .expect_err("depth 9 MUST be rejected");
        assert_eq!(depth_err.code, ClientErrorCode::ResourceExhausted);

        // 7. Hot revocation immediately disconnects client's active userland connection!
        pm.permissions_revoke_self(
            client_pid,
            &PermissionTargetInput::Capability {
                key: format!("srv:connect:{contract}"),
            },
        )
        .await
        .expect("revoke");
        bus.disconnect_revoked_for_pids(&[client_pid], &pm);
        let post_revoke = bus
            .start_userland_call(
                &facade,
                &pm,
                client_pid,
                &conn_a.connection_id,
                "step",
                "{}",
                &Map::new(),
                None,
                Vec::new(),
            )
            .await
            .expect_err("revoked connection MUST be torn down immediately");
        assert_eq!(post_revoke.code, ClientErrorCode::NotFound);
    }
}
