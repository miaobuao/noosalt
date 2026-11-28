use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsString;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::OpenOptions;
use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
use std::num::NonZeroU64;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use peer_fabric::{
    AccessDomainId, ApproverPairingSnapshot, ApproverPairingStateSnapshot, CLIENT_IDENTITY_PROFILE,
    DeviceId, DeviceRef, DomainControlOp, DomainGenesisSpec, DomainSyncPhase,
    EncryptedRecoveryCard, EnrolleePairingPhase, FabricEvent, FabricFacade, GrantAudience,
    GrantableRole, InvitationBundleV1, InvitationClaimPhase, InvitationId, JoinGrantLifecycle,
    JoinGrantState, NodeIdentityStatus, ObjectId, OperationId, PairingBundleV1, PairingCeremonyId,
    RecoveryAssistBundleV1, RecoveryCard, Role, SpaceId, UserDeviceStatus, UserId, WireValue,
};
use space_vfs::{
    VfsError, VfsLogEvent, VfsLogEventContent, VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection,
    VfsNodeKind as CoreVfsNodeKind, VfsPath, VfsWritePolicy as CoreVfsWritePolicy,
};
use zeroize::Zeroizing;

use super::accounts::{
    AccountBinding, ensure_no_duplicate_user, now_epoch_ms, record_bound_identity,
};
use super::bindings::{BindingMatchKind, BindingScope};
use super::driver::{OpenNodeRequest, ShutdownHook, platform_driver};
use super::error::{ClientError, ClientErrorCode};
use super::host_assets;
use super::manifest::{
    ApprovedMount, DomainKind, GrantedCapability, LaunchType, SecurityActionGroup, UnitActivation,
    UnitKind,
};
use super::media::{self, SafeImageBounds, SafeRasterImage};
use super::member_profiles;
use super::model::*;
use super::open::{MatchTier, OpenDecision as CoreOpenDecision};
use super::package::{
    PackageAvailabilityScope, PackageInstallStatus, PackageSummary, UpdateIfNotExpandedOutcome,
};
use super::process::{
    AppProcess, CommittedOpenOutcome as ProcCommittedOpenOutcome, LaunchedProcess,
    OpenTargetInfo as ProcOpenTargetInfo, ProcessKind, ProcessManager, TargetKind,
};
use super::service_bus::ServiceBusState;
#[cfg(not(target_arch = "wasm32"))]
use super::shell::ShellRuntimeState;
use super::space_meta::{
    SpaceIconCache, clear_space_icon as clear_space_icon_vfs, resolve_space_icon_data_url,
    set_space_icon as set_space_icon_vfs,
};
use super::streaming::{
    MAX_NON_SPACE_BUFFERED_WRITE_BYTES, STREAMING_CHUNK_BYTES_HINT, STREAMING_MAX_CHUNK_BYTES,
    STREAMING_SESSION_IDLE_TIMEOUT_MS, SaveAsWriteSession, StreamingSessionRegistry,
    VfsWriteSession,
};
use crate::projectors::SpaceName;
use crate::vfs::SpaceVfsBackend;

pub use super::service_bus::{srv_call, srv_connect, srv_disconnect};
pub use super::shell::{
    shell_exec, shell_pty_close, shell_pty_open, shell_pty_resize, shell_pty_transcript,
    shell_pty_write, shell_reset,
};

type BoundFabricPair = (AccountBinding, Arc<dyn FabricFacade>);
type NodeStreamingTuple = (
    Arc<dyn FabricFacade>,
    Arc<ProcessManager>,
    Arc<StreamingSessionRegistry>,
);

struct NodeEntry {
    fabric: Arc<dyn FabricFacade>,
    shutdown: Mutex<Option<ShutdownHook>>,
    vfs_apps: Arc<ProcessManager>,
    service_bus: Arc<ServiceBusState>,
    streaming: Arc<StreamingSessionRegistry>,
    #[cfg(not(target_arch = "wasm32"))]
    shell_state: Arc<ShellRuntimeState>,
    space_icon_cache: Arc<SpaceIconCache>,
    account_binding: Option<AccountBinding>,
    recorded_subject: Mutex<Option<DeviceRef>>,
    event_cursor: Arc<AtomicU64>,
    pairing_poll_gen: Arc<AtomicU64>,
    pairing_poll_cancel: Arc<tokio::sync::Notify>,
}

const ENROLLEE_PAIRING_FAST_POLL_MS: u64 = 1_000;
const ENROLLEE_PAIRING_SLOW_POLL_MS: u64 = 3_000;
const ENROLLEE_PAIRING_FAST_ATTEMPTS: usize = 30;
// Bounded strictly below L3 `MAX_SEEN_POLL_NONCES` (256) over the 10-minute pairing offer TTL
// (30 * 1s + 190 * 3s = 600s = 220 polls).
const ENROLLEE_PAIRING_MAX_POLL_ATTEMPTS: usize = 220;

static NODES: OnceLock<Mutex<BTreeMap<u64, NodeEntry>>> = OnceLock::new();
static NEXT_NODE_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
static TOKIO_RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

#[cfg(not(target_arch = "wasm32"))]
fn tokio_rt() -> Result<&'static tokio::runtime::Runtime, ClientError> {
    match TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("build space-os tokio runtime: {err}"))
    }) {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(ClientError::internal(msg.clone())),
    }
}

fn nodes_map() -> &'static Mutex<BTreeMap<u64, NodeEntry>> {
    NODES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn run_on_runtime<T: Send + 'static>(
    fut: impl Future<Output = Result<T, ClientError>> + Send + 'static,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ClientError>> + Send>> {
    Box::pin(async move {
        tokio_rt()?
            .spawn(fut)
            .await
            .map_err(|err| ClientError::internal(format!("runtime task join error: {err}")))?
    })
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn run_on_runtime<'a, T: 'a>(
    fut: impl Future<Output = Result<T, ClientError>> + 'a,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ClientError>> + 'a>> {
    Box::pin(fut)
}

fn get_node(node_id: u64) -> Result<Arc<dyn FabricFacade>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.fabric))
}

fn get_node_with_icon_cache(
    node_id: u64,
) -> Result<(Arc<dyn FabricFacade>, Arc<SpaceIconCache>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        Arc::clone(&entry.fabric),
        Arc::clone(&entry.space_icon_cache),
    ))
}

pub(crate) fn get_node_binding(node_id: u64) -> Result<Option<AccountBinding>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(entry.account_binding.clone())
}

pub(crate) fn get_node_fabric(node_id: u64) -> Result<Option<Arc<dyn FabricFacade>>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard.get(&node_id).map(|entry| Arc::clone(&entry.fabric)))
}

pub(crate) fn find_open_node_for_binding(
    binding: &AccountBinding,
) -> Result<Option<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard.iter().find_map(|(id, entry)| {
        entry
            .account_binding
            .as_ref()
            .is_some_and(|b| b.root_key == binding.root_key && b.account_id == binding.account_id)
            .then_some(*id)
    }))
}

pub(crate) fn open_nodes_for_binding(binding: &AccountBinding) -> Result<Vec<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .account_binding
                .as_ref()
                .is_some_and(|b| {
                    b.root_key == binding.root_key && b.account_id == binding.account_id
                })
                .then_some(*id)
        })
        .collect())
}

pub(crate) fn open_nodes_for_root(root_key: &str) -> Result<Vec<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .account_binding
                .as_ref()
                .is_some_and(|b| b.root_key == root_key)
                .then_some(*id)
        })
        .collect())
}

pub(crate) fn other_bound_fabrics(
    binding: &AccountBinding,
) -> Result<Vec<BoundFabricPair>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .values()
        .filter_map(|entry| {
            entry
                .account_binding
                .as_ref()
                .filter(|b| b.root_key == binding.root_key && b.account_id != binding.account_id)
                .map(|b| (b.clone(), Arc::clone(&entry.fabric)))
        })
        .collect())
}

fn has_recorded_subject(node_id: u64, subject: DeviceRef) -> Result<bool, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let Some(entry) = guard.get(&node_id) else {
        return Ok(false);
    };
    let recorded = entry
        .recorded_subject
        .lock()
        .map_err(|_| ClientError::internal("recorded subject lock poisoned"))?;
    Ok(*recorded == Some(subject))
}

pub(crate) fn mark_recorded_subject(node_id: u64, subject: DeviceRef) -> Result<(), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    if let Some(entry) = guard.get(&node_id) {
        let mut recorded = entry
            .recorded_subject
            .lock()
            .map_err(|_| ClientError::internal("recorded subject lock poisoned"))?;
        *recorded = Some(subject);
    }
    Ok(())
}

pub(crate) fn get_node_vfs(
    node_id: u64,
) -> Result<(Arc<dyn FabricFacade>, Arc<ProcessManager>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((Arc::clone(&entry.fabric), Arc::clone(&entry.vfs_apps)))
}

pub(crate) fn get_node_service_bus(node_id: u64) -> Result<Arc<ServiceBusState>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.service_bus))
}

pub(crate) fn get_node_streaming(node_id: u64) -> Result<NodeStreamingTuple, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        Arc::clone(&entry.fabric),
        Arc::clone(&entry.vfs_apps),
        Arc::clone(&entry.streaming),
    ))
}

type NodeEventParts = (
    Arc<dyn FabricFacade>,
    Arc<ProcessManager>,
    Arc<ServiceBusState>,
    Arc<AtomicU64>,
);

fn get_node_event_parts(node_id: u64) -> Result<NodeEventParts, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        Arc::clone(&entry.fabric),
        Arc::clone(&entry.vfs_apps),
        Arc::clone(&entry.service_bus),
        Arc::clone(&entry.event_cursor),
    ))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn get_node_shell_state(node_id: u64) -> Result<Arc<ShellRuntimeState>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.shell_state))
}

fn rand_32() -> Result<[u8; 32], ClientError> {
    let mut out = [0_u8; 32];
    getrandom::fill(&mut out).map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    Ok(out)
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], ClientError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| ClientError::invalid_input(format!("invalid {label} hex")))?;
    bytes
        .try_into()
        .map_err(|_| ClientError::invalid_input(format!("{label} must be 32 bytes (64 hex chars)")))
}

fn map_role(role: Role) -> MemberRole {
    match role {
        Role::Owner => MemberRole::Owner,
        Role::Manager => MemberRole::Manager,
        Role::Editor => MemberRole::Editor,
        Role::Viewer => MemberRole::Viewer,
    }
}

fn map_grantable_role(role: GrantableRole) -> GrantableRoleKind {
    match role {
        GrantableRole::Manager => GrantableRoleKind::Manager,
        GrantableRole::Editor => GrantableRoleKind::Editor,
        GrantableRole::Viewer => GrantableRoleKind::Viewer,
    }
}

fn grantable_role_into_kernel(role: GrantableRoleKind) -> GrantableRole {
    match role {
        GrantableRoleKind::Manager => GrantableRole::Manager,
        GrantableRoleKind::Editor => GrantableRole::Editor,
        GrantableRoleKind::Viewer => GrantableRole::Viewer,
    }
}

fn map_device_status(status: UserDeviceStatus) -> DeviceStatusKind {
    match status {
        UserDeviceStatus::ManagementHost => DeviceStatusKind::ManagementHost,
        UserDeviceStatus::Active => DeviceStatusKind::Active,
        UserDeviceStatus::Retired => DeviceStatusKind::Retired,
    }
}

fn map_pairing_candidate(cand: DeviceRef) -> PairingCandidateInfo {
    PairingCandidateInfo {
        user_hex: hex::encode(cand.user.as_bytes()),
        device_hex: hex::encode(cand.device.as_bytes()),
    }
}

fn map_approver_pairing(p: ApproverPairingSnapshot) -> ApproverPairingInfo {
    let state = match p.state {
        ApproverPairingStateSnapshot::Offered => ApproverPairingStateInfo::Offered,
        ApproverPairingStateSnapshot::Verified { candidate } => {
            ApproverPairingStateInfo::Verified {
                candidate: map_pairing_candidate(candidate),
            }
        }
        ApproverPairingStateSnapshot::Approved { candidate } => {
            ApproverPairingStateInfo::Approved {
                candidate: map_pairing_candidate(candidate),
            }
        }
        ApproverPairingStateSnapshot::Rejected { candidate } => {
            ApproverPairingStateInfo::Rejected {
                candidate: candidate.map(map_pairing_candidate),
            }
        }
    };
    ApproverPairingInfo {
        ceremony_hex: hex::encode(p.ceremony.as_bytes()),
        state,
    }
}

fn map_enrollee_phase(phase: EnrolleePairingPhase) -> EnrolleePairingPhaseKind {
    match phase {
        EnrolleePairingPhase::ApproverVerified => EnrolleePairingPhaseKind::ApproverVerified,
        EnrolleePairingPhase::Enrolled => EnrolleePairingPhaseKind::Enrolled,
        EnrolleePairingPhase::Rejected => EnrolleePairingPhaseKind::Rejected,
    }
}

fn map_claimer_phase(phase: InvitationClaimPhase) -> InvitationPhaseKind {
    match phase {
        InvitationClaimPhase::Admitted => InvitationPhaseKind::Admitted,
        InvitationClaimPhase::PendingHost => InvitationPhaseKind::PendingHost,
        InvitationClaimPhase::Rejected => InvitationPhaseKind::Rejected,
    }
}

fn map_grant_lifecycle(g: &JoinGrantState, now_secs: u64) -> GrantLifecycleKind {
    match g.lifecycle() {
        JoinGrantLifecycle::Revoked => GrantLifecycleKind::Revoked,
        JoinGrantLifecycle::Exhausted => GrantLifecycleKind::Exhausted,
        JoinGrantLifecycle::Active => {
            if g.spec()
                .expires_at_unix_secs
                .is_some_and(|exp| now_secs > exp)
            {
                GrantLifecycleKind::Expired
            } else {
                GrantLifecycleKind::Active
            }
        }
    }
}

fn map_log_event(ev: VfsLogEvent) -> VfsLogEventInfo {
    let content = match ev.content {
        VfsLogEventContent::Active(body) => VfsLogEventContentInfo::Active(body),
        VfsLogEventContent::Redacted => VfsLogEventContentInfo::Redacted,
    };
    VfsLogEventInfo {
        subkey_owner_hex: ev.subkey_owner_hex,
        subkey_nonce_hex: ev.subkey_nonce_hex,
        subkey_id_hex: ev.subkey_id_hex,
        author_user_hex: ev.author_user_hex,
        storage_epoch: ev.storage_epoch,
        latest_causal_height: ev.latest_causal_height,
        latest_record_hex: ev.latest_record_hex,
        active_record_hexes: ev.active_record_hexes,
        content,
    }
}

fn map_sync_phase(phase: DomainSyncPhase) -> DomainSyncPhaseKind {
    match phase {
        DomainSyncPhase::Idle => DomainSyncPhaseKind::Idle,
        DomainSyncPhase::WaitingPeer => DomainSyncPhaseKind::WaitingPeer,
        DomainSyncPhase::WaitingHost => DomainSyncPhaseKind::WaitingHost,
        DomainSyncPhase::Connecting => DomainSyncPhaseKind::Connecting,
        DomainSyncPhase::SyncingMetadata => DomainSyncPhaseKind::SyncingMetadata,
        DomainSyncPhase::SyncingBodies => DomainSyncPhaseKind::SyncingBodies,
    }
}

fn map_vfs_kind(kind: CoreVfsNodeKind) -> VfsNodeKind {
    match kind {
        CoreVfsNodeKind::File => VfsNodeKind::File,
        CoreVfsNodeKind::Directory => VfsNodeKind::Directory,
        CoreVfsNodeKind::AppendLog => VfsNodeKind::AppendLog,
    }
}

fn map_vfs_write_policy(policy: CoreVfsWritePolicy) -> VfsWritePolicy {
    match policy {
        CoreVfsWritePolicy::ManagersOnly => VfsWritePolicy::ManagersOnly,
        CoreVfsWritePolicy::AuthorOnly => VfsWritePolicy::AuthorOnly,
        CoreVfsWritePolicy::DomainEditors => VfsWritePolicy::DomainEditors,
        CoreVfsWritePolicy::Group(g) => VfsWritePolicy::Group(g),
    }
}

fn from_model_write_policy(policy: VfsWritePolicy) -> CoreVfsWritePolicy {
    match policy {
        VfsWritePolicy::ManagersOnly => CoreVfsWritePolicy::ManagersOnly,
        VfsWritePolicy::AuthorOnly => CoreVfsWritePolicy::AuthorOnly,
        VfsWritePolicy::DomainEditors => CoreVfsWritePolicy::DomainEditors,
        VfsWritePolicy::Group(g) => CoreVfsWritePolicy::Group(g),
    }
}

fn map_mounts(mounts: Vec<space_vfs::MountInfo>) -> Vec<VfsMountInfo> {
    mounts
        .into_iter()
        .map(|m| VfsMountInfo {
            mount_point: m.mount_point.as_str().to_owned(),
            readonly: !m.writable,
            source: m.label,
        })
        .collect()
}

fn map_launch_type(m: LaunchType) -> LaunchTypeKind {
    match m {
        LaunchType::Singleton => LaunchTypeKind::Singleton,
        LaunchType::Specified => LaunchTypeKind::Specified,
        LaunchType::Multiton => LaunchTypeKind::Multiton,
    }
}

fn map_domain_kind(k: DomainKind) -> DomainKindInfo {
    match k {
        DomainKind::Space => DomainKindInfo::Space,
        DomainKind::Home => DomainKindInfo::Home,
    }
}

fn map_process_kind(k: ProcessKind) -> ProcessKindInfo {
    match k {
        ProcessKind::Gui => ProcessKindInfo::Gui,
        ProcessKind::Service => ProcessKindInfo::Service,
    }
}

fn map_install_status(s: PackageInstallStatus) -> PackageInstallStatusKind {
    match s {
        PackageInstallStatus::BuiltIn => PackageInstallStatusKind::BuiltIn,
        PackageInstallStatus::NotInstalled => PackageInstallStatusKind::NotInstalled,
        PackageInstallStatus::Installed => PackageInstallStatusKind::Installed,
        PackageInstallStatus::UpdateAvailable => PackageInstallStatusKind::UpdateAvailable,
    }
}

fn map_target_kind(t: TargetKindInfo) -> TargetKind {
    match t {
        TargetKindInfo::SessionGraphical => TargetKind::SessionGraphical,
        TargetKindInfo::SessionRescue => TargetKind::SessionRescue,
    }
}

fn map_unit_kind(k: UnitKind) -> UnitKindInfo {
    match k {
        UnitKind::Surface => UnitKindInfo::Surface,
        UnitKind::Service => UnitKindInfo::Service,
        UnitKind::Oneshot => UnitKindInfo::Oneshot,
    }
}

fn map_unit_activation(a: UnitActivation) -> UnitActivationInfo {
    match a {
        UnitActivation::Manual => UnitActivationInfo::Manual,
        UnitActivation::OnDemand => UnitActivationInfo::OnDemand,
    }
}

fn map_binding_scope(s: BindingScope) -> BindingScopeKind {
    match s {
        BindingScope::Global => BindingScopeKind::Global,
        BindingScope::Space => BindingScopeKind::Space,
    }
}

fn unmap_binding_scope(s: BindingScopeKind) -> BindingScope {
    match s {
        BindingScopeKind::Global => BindingScope::Global,
        BindingScopeKind::Space => BindingScope::Space,
    }
}

fn map_binding_match_kind(k: BindingMatchKind) -> BindingMatchKindInfo {
    match k {
        BindingMatchKind::Contract => BindingMatchKindInfo::Contract,
        BindingMatchKind::Extension => BindingMatchKindInfo::Extension,
        BindingMatchKind::MimeExact => BindingMatchKindInfo::MimeExact,
        BindingMatchKind::MimeFamily => BindingMatchKindInfo::MimeFamily,
    }
}

fn unmap_binding_match_kind(k: BindingMatchKindInfo) -> BindingMatchKind {
    match k {
        BindingMatchKindInfo::Contract => BindingMatchKind::Contract,
        BindingMatchKindInfo::Extension => BindingMatchKind::Extension,
        BindingMatchKindInfo::MimeExact => BindingMatchKind::MimeExact,
        BindingMatchKindInfo::MimeFamily => BindingMatchKind::MimeFamily,
    }
}

fn map_package_availability(a: PackageAvailabilityScope) -> PackageAvailabilityKind {
    match a {
        PackageAvailabilityScope::Global => PackageAvailabilityKind::Global,
        PackageAvailabilityScope::SpaceScoped => PackageAvailabilityKind::SpaceScoped,
    }
}

fn unmap_package_availability(a: PackageAvailabilityKind) -> PackageAvailabilityScope {
    match a {
        PackageAvailabilityKind::Global => PackageAvailabilityScope::Global,
        PackageAvailabilityKind::SpaceScoped => PackageAvailabilityScope::SpaceScoped,
    }
}

fn map_package_summary(p: PackageSummary) -> PackageSummaryInfo {
    let mut mount_reasons = BTreeMap::new();
    let requested_mounts = p
        .requested_mounts
        .into_iter()
        .map(|m| {
            if let Some(reason) = m.reason {
                mount_reasons.insert(m.mount_point.clone(), reason);
            }
            AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            }
        })
        .collect();
    PackageSummaryInfo {
        app_id: p.app_id,
        source_space_hex: p.source_space_hex,
        name: p.name,
        version: p.version,
        entry: p.entry,
        icon_data_url: p.icon_data_url,
        scope: map_domain_kind(p.scope),
        description: p.description,
        ui_kit: p.ui_kit,
        launch_type: map_launch_type(p.launch_type),
        built_in: p.built_in,
        availability: map_package_availability(p.availability),
        source_path: p.source_path,
        install_status: map_install_status(p.install_status),
        installed_hash_hex: p.installed_hash_hex,
        source_hash_hex: p.source_hash_hex,
        permission_set_hash_hex: p.permission_set_hash_hex,
        http_hosts: p.http_hosts,
        requested_mounts,
        approved_mounts: p
            .approved_mounts
            .into_iter()
            .map(|m| AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect(),
        mount_reasons,
        requested_capabilities: p.requested_capabilities,
        approved_capabilities: p.approved_capabilities,
        capability_reasons: p.capability_reasons,
        file_handlers: p
            .file_handlers
            .into_iter()
            .map(|h| FileHandlerInfo {
                id: h.id,
                actions: h.actions,
                mime_types: h.mime_types,
                extensions: h.extensions,
            })
            .collect(),
        services: p
            .services
            .into_iter()
            .map(|s| ServiceSpecInfo {
                id: s.id,
                entry: s.entry,
                triggers: s.triggers,
            })
            .collect(),
        provides: p.provides,
        units: p
            .units
            .into_iter()
            .map(|u| UnitSummaryInfo {
                id: u.id,
                kind: map_unit_kind(u.kind),
                activation: map_unit_activation(u.activation),
                launch_type: map_launch_type(u.launch_type),
                exported: u.exported,
                provides: u.provides,
            })
            .collect(),
    }
}

fn map_open_target(t: ProcOpenTargetInfo) -> OpenTargetInfo {
    OpenTargetInfo {
        handle_id: t.handle_id,
        path: t.path,
        display_path: t.display_path,
        name: t.name,
        mime: t.mime,
        action: t.action,
        writable: t.writable,
    }
}

fn map_launched_process(l: LaunchedProcess) -> LaunchedProcessInfo {
    LaunchedProcessInfo {
        pid: l.pid,
        ppid: l.ppid,
        kind: map_process_kind(l.kind),
        app_id: l.app_id,
        source_space_hex: l.source_space_hex,
        name: l.name,
        icon_data_url: l.icon_data_url,
        scope: map_domain_kind(l.scope),
        ui_kit: l.ui_kit,
        launch_type: map_launch_type(l.launch_type),
        built_in: l.built_in,
        tree_hash_hex: l.tree_hash_hex,
        entry_path: l.entry_path,
        entry_html: l.entry_html,
        app_files: l
            .app_files
            .into_iter()
            .map(|f| AppBundleFileInfo {
                path: f.path,
                mime: f.mime,
                bytes: f.bytes,
            })
            .collect(),
        mounts: map_mounts(l.mounts),
        capabilities: l.capabilities,
        http_hosts: l.http_hosts,
    }
}

// ==================== Node Lifecycle ====================

pub async fn open_node(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<u64, ClientError> {
    open_node_with_binding(data_dir, key_file, bind_addr, no_relay, None).await
}

pub(crate) async fn open_node_with_binding(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    account_binding: Option<AccountBinding>,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let driver = platform_driver()?;
        let opened = driver
            .open_node(OpenNodeRequest {
                data_dir,
                key_file,
                bind_addr,
                no_relay,
            })
            .await?;
        let sys = driver.shared_sys_tree()?;
        let fabric = opened.fabric;
        let id = NEXT_NODE_ID.fetch_add(1, Ordering::Relaxed);
        let mut guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        guard.insert(
            id,
            NodeEntry {
                vfs_apps: Arc::new(ProcessManager::with_sys_tree(Arc::clone(&fabric), sys)),
                service_bus: Arc::new(ServiceBusState::new()),
                streaming: Arc::new(StreamingSessionRegistry::new()),
                #[cfg(not(target_arch = "wasm32"))]
                shell_state: Arc::new(ShellRuntimeState::new()),
                space_icon_cache: Arc::new(SpaceIconCache::default()),
                account_binding,
                recorded_subject: Mutex::new(None),
                event_cursor: Arc::new(AtomicU64::new(0)),
                pairing_poll_gen: Arc::new(AtomicU64::new(0)),
                pairing_poll_cancel: Arc::new(tokio::sync::Notify::new()),
                fabric,
                shutdown: Mutex::new(Some(opened.shutdown)),
            },
        );
        Ok(id)
    })
    .await
}

pub async fn close_node(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let entry = {
            let mut guard = nodes_map()
                .lock()
                .map_err(|_| ClientError::internal("node registry poisoned"))?;
            guard.remove(&node_id)
        };
        let Some(entry) = entry else {
            return Ok(());
        };
        entry.pairing_poll_gen.fetch_add(1, Ordering::AcqRel);
        entry.pairing_poll_cancel.notify_waiters();
        entry.vfs_apps.invalidate_all();
        entry.service_bus.clear();
        #[cfg(not(target_arch = "wasm32"))]
        entry.shell_state.try_clear();
        entry.streaming.abort_all(&entry.fabric).await;
        let shutdown_fn = entry.shutdown.lock().ok().and_then(|mut s| s.take());
        if let Some(f) = shutdown_fn {
            f().await;
        }
        Ok(())
    })
    .await
}

pub async fn lock_node(node_id: u64) -> Result<LockState, ClientError> {
    run_on_runtime(async move {
        stop_enrollee_pairing_poller(node_id)?;
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        streaming.abort_all(&fabric).await;
        fabric
            .lock()
            .await
            .map_err(|e| ClientError::from_fabric("lock node", &e))?;
        pm.invalidate_all();
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.clear();
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(shell_state) = get_node_shell_state(node_id) {
            shell_state.clear().await;
        }
        Ok(LockState::Locked)
    })
    .await
}

pub async fn node_status(node_id: u64) -> Result<NodeStatus, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status", &e))?;
        let identity = match status.identity {
            NodeIdentityStatus::Uninitialized => NodeIdentityState::Uninitialized,
            NodeIdentityStatus::Locked => NodeIdentityState::Locked,
            NodeIdentityStatus::Unlocked { user, device } => {
                let subj = DeviceRef { user, device };
                if !has_recorded_subject(node_id, subj)? {
                    record_bound_identity(node_id, subj).await?;
                    mark_recorded_subject(node_id, subj)?;
                }
                NodeIdentityState::Unlocked {
                    user_hex: hex::encode(user.as_bytes()),
                    device_hex: hex::encode(device.as_bytes()),
                }
            }
        };
        Ok(NodeStatus {
            node_id,
            store_hex: hex::encode(fabric.store_id()),
            identity,
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            addrs: status.addrs,
        })
    })
    .await
}

pub async fn list_domain_sync_progress(
    node_id: u64,
) -> Result<Vec<DomainSyncProgressInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let domains = fabric
            .list_domains()
            .await
            .map_err(|e| ClientError::from_fabric("list domains for progress", &e))?;
        let mut out = Vec::with_capacity(domains.len());
        for domain in domains {
            if let Ok(p) = fabric.sync_progress(domain).await {
                out.push(DomainSyncProgressInfo {
                    domain_hex: hex::encode(p.domain.as_bytes()),
                    phase: map_sync_phase(p.phase),
                    meta_done: p.meta.done(),
                    meta_total: p.meta.total(),
                    files_done: p.files.done(),
                    files_total: p.files.total(),
                    bytes_done: p.bytes.done(),
                    bytes_total: p.bytes.total(),
                });
            }
        }
        Ok(out)
    })
    .await
}

pub async fn trigger_sync(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        fabric
            .trigger_sync()
            .await
            .map_err(|e| ClientError::from_fabric("trigger sync", &e))
    })
    .await
}

pub async fn latest_cursor(node_id: u64) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, _, _, cursor) = get_node_event_parts(node_id)?;
        Ok(cursor.load(Ordering::Relaxed))
    })
    .await
}

fn map_fabric_event_to_watch(cursor: u64, ev: &FabricEvent) -> Option<WatchEvent> {
    let (kind, domain_hex, space_hex, resource_hex, detail) = match ev {
        FabricEvent::HostChanged => (WatchEventKind::HostChanged, None, None, None, String::new()),
        FabricEvent::LocalRetired => (
            WatchEventKind::LocalRetired,
            None,
            None,
            None,
            String::new(),
        ),
        FabricEvent::PairingUpdated => (
            WatchEventKind::PairingUpdated,
            None,
            None,
            None,
            String::new(),
        ),
        FabricEvent::InvitationUpdated => (
            WatchEventKind::InvitationUpdated,
            None,
            None,
            None,
            String::new(),
        ),
        FabricEvent::DomainControlUpdated { domain, head } => {
            let d_hex = hex::encode(domain.as_bytes());
            (
                WatchEventKind::SpaceChanged,
                Some(d_hex.clone()),
                Some(d_hex),
                None,
                hex::encode(head.as_bytes()),
            )
        }
        FabricEvent::RecordAccepted {
            domain,
            object,
            record_id,
        } => (
            WatchEventKind::ResourceUpdated,
            Some(hex::encode(domain.as_bytes())),
            None,
            Some(hex::encode(object.as_bytes())),
            hex::encode(record_id.as_bytes()),
        ),
        FabricEvent::OfflineDeliveryStateChanged {
            obligation_id,
            state,
        } => (
            WatchEventKind::OutboxUpdated,
            None,
            None,
            None,
            format!("{} {state:?}", hex::encode(obligation_id.as_bytes())),
        ),
        FabricEvent::DropUserPayloadReceived { parent_domain, .. } => {
            let d_hex = hex::encode(parent_domain.as_bytes());
            (
                WatchEventKind::DomainConverged,
                Some(d_hex.clone()),
                Some(d_hex),
                None,
                "drop".to_owned(),
            )
        }
        FabricEvent::EphemeralReceived(_) | FabricEvent::DropGapDetected { .. } => return None,
    };
    Some(WatchEvent {
        cursor,
        kind,
        domain_hex,
        space_hex,
        resource_hex,
        detail,
    })
}

async fn refresh_cross_space_mounts_and_prune(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
) {
    let Ok(updated_pids) = pm.refresh_cross_space_mounts().await else {
        return;
    };
    if updated_pids.is_empty() {
        return;
    }
    let service_bus = get_node_service_bus(node_id).ok();
    let streaming = get_node_streaming(node_id).ok().map(|(_, _, s)| s);
    for pid in updated_pids {
        if let Some(ref sb) = service_bus {
            sb.prune_for_pid(pid, pm);
        }
        if let Some(ref st) = streaming
            && let Ok(proc_ref) = pm.process(pid)
        {
            st.abort_stale_vfs_writes_for_pid(
                fabric,
                pid,
                proc_ref.namespace.mount_revocation_epoch(),
            )
            .await;
        }
    }
}

pub fn subscribe_events(
    node_id: u64,
    _cursor: u64,
    mut on_batch: impl FnMut(WatchBatch) -> bool + Send + 'static,
) -> Result<(), ClientError> {
    let (fabric, pm, service_bus, cursor_counter) = get_node_event_parts(node_id)?;
    let task_fut = async move {
        let mut fabric_rx = fabric.watch();
        let mut local_rx = service_bus.subscribe_local_events();
        loop {
            enum NextPoll {
                Fabric(Result<FabricEvent, tokio::sync::broadcast::error::RecvError>),
                Local(Result<ServiceEvent, tokio::sync::broadcast::error::RecvError>),
            }

            let next = tokio::select! {
                res = fabric_rx.recv() => NextPoll::Fabric(res),
                res = local_rx.recv() => NextPoll::Local(res),
            };

            match next {
                NextPoll::Local(Ok(first)) => {
                    let mut service_events = vec![first];
                    while service_events.len() < 128 {
                        match local_rx.try_recv() {
                            Ok(ev) => service_events.push(ev),
                            Err(_) => break,
                        }
                    }
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: false,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    continue;
                }
                NextPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                NextPoll::Fabric(Ok(first)) => {
                    let mut raw_events = vec![first];
                    while raw_events.len() < 128 {
                        match fabric_rx.try_recv() {
                            Ok(ev) => raw_events.push(ev),
                            Err(_) => break,
                        }
                    }
                    let mut watch_events = Vec::new();
                    let mut service_events = Vec::new();
                    let mut vfs_trigger_domains = BTreeSet::new();
                    let mut refresh_mounts = false;
                    for fev in &raw_events {
                        let cur = cursor_counter.fetch_add(1, Ordering::Relaxed) + 1;
                        if let Some(we) = map_fabric_event_to_watch(cur, fev) {
                            watch_events.push(we);
                        }
                        if matches!(
                            fev,
                            FabricEvent::DomainControlUpdated { .. }
                                | FabricEvent::InvitationUpdated
                        ) {
                            refresh_mounts = true;
                        }
                        if let FabricEvent::RecordAccepted { domain, .. }
                        | FabricEvent::DomainControlUpdated { domain, .. } = fev
                        {
                            vfs_trigger_domains.insert(*domain);
                        }
                        service_events.extend(service_bus.dispatch_fabric_event(fev, &pm));
                    }
                    if refresh_mounts {
                        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
                    }
                    for domain in vfs_trigger_domains {
                        if let Ok(Some(info)) = fabric.domain_info(domain).await
                            && info.parent_domain.is_none()
                        {
                            let space = SpaceId::from_domain(domain);
                            if let Ok(matches) = pm.resolve_matching_vfs_triggers(space, None).await
                            {
                                for m in matches {
                                    if matches!(m.unit_kind, UnitKind::Service | UnitKind::Oneshot)
                                        && m.activation == UnitActivation::OnDemand
                                    {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "background VFS trigger activation is best-effort"
                                        )]
                                        let _ = pm
                                            .ensure_service_unit_running(
                                                space,
                                                m.source_space_hex.as_deref(),
                                                &m.app_id,
                                                &m.unit_id,
                                            )
                                            .await;
                                    }
                                }
                            }
                        }
                    }
                    if watch_events.is_empty() && service_events.is_empty() {
                        continue;
                    }
                    let batch = WatchBatch {
                        events: watch_events,
                        service_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: false,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Fabric(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Fabric(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
            }
        }
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio_rt()?.spawn(task_fut);
    }
    #[cfg(target_arch = "wasm32")]
    {
        n0_future::task::spawn(task_fut);
    }
    Ok(())
}

// ==================== Recovery & Identity ====================

fn prepared_identities_map() -> &'static Mutex<HashMap<String, Zeroizing<Vec<u8>>>> {
    static PREPARED_IDENTITIES: OnceLock<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>> =
        OnceLock::new();
    PREPARED_IDENTITIES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_for_containment(path: &Path) -> Result<PathBuf, ClientError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| ClientError::new(ClientErrorCode::StorageError, format!("cwd: {e}")))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    let mut probe = normalized;
    let mut suffix: Vec<OsString> = Vec::new();
    let base = loop {
        match std::fs::canonicalize(&probe) {
            Ok(canonical) => break canonical,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(meta) = probe.symlink_metadata()
                    && meta.file_type().is_symlink()
                {
                    return Err(ClientError::invalid_input(
                        "recovery card path cannot traverse a broken symlink",
                    ));
                }
                let Some(name) = probe.file_name().map(|s| s.to_os_string()) else {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageError,
                        "cannot resolve recovery card path root",
                    ));
                };
                suffix.push(name);
                if !probe.pop() {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageError,
                        "cannot resolve recovery card path ancestor",
                    ));
                }
            }
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("inspect path {}: {err}", probe.display()),
                ));
            }
        }
    };
    let mut resolved = base;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

#[cfg(not(target_arch = "wasm32"))]
fn ensure_path_outside_dir(target: &Path, dir: &Path) -> Result<(), ClientError> {
    if target.as_os_str().is_empty() {
        return Err(ClientError::invalid_input("recovery card path is empty"));
    }
    let resolved_target = resolve_for_containment(target)?;
    let resolved_dir = resolve_for_containment(dir)?;
    if resolved_target == resolved_dir || resolved_target.starts_with(&resolved_dir) {
        return Err(ClientError::invalid_input(
            "recovery card path must be outside the workspace data directory",
        ));
    }
    Ok(())
}

fn generate_prepared_encrypted_recovery_card(
    password: Zeroizing<String>,
    hint: Option<String>,
    display_name: Option<String>,
) -> Result<(PreparedEncryptedRecoveryCard, Zeroizing<Vec<u8>>), ClientError> {
    let operation = OperationId::from_bytes(rand_32()?);
    let entropy_32 = rand_32()?;
    let prep_rand = rand_32()?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    getrandom::fill(&mut nonce).map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    let card = RecoveryCard::generate_with_display_name(
        operation,
        CLIENT_IDENTITY_PROFILE,
        entropy_32,
        display_name.as_deref(),
    )
    .map_err(|e| ClientError::from_recovery("generate recovery card", &e))?;
    let encrypted = EncryptedRecoveryCard::seal(&card, &password, hint.as_deref(), salt, nonce)
        .map_err(|e| ClientError::from_recovery("encrypt recovery card", &e))?;
    let preparation_id = hex::encode(&prep_rand[..16]);
    let raw = card.expose_bytes();
    let raw_bytes = Zeroizing::new(raw.as_bytes().to_vec());
    drop(raw);
    let prepared = PreparedEncryptedRecoveryCard {
        preparation_id,
        user_hex: hex::encode(card.binding().user.as_bytes()),
        card_id_hex: hex::encode(card.id().as_bytes()),
        card_type: encrypted.card_type().to_owned(),
        hint: encrypted.hint().map(str::to_owned),
        card_bytes: encrypted.to_bytes(),
        card_armor: encrypted.to_armor(),
    };
    Ok((prepared, raw_bytes))
}

pub async fn prepare_encrypted_recovery_card(
    password: String,
    hint: Option<String>,
    display_name: Option<String>,
) -> Result<PreparedEncryptedRecoveryCard, ClientError> {
    let password = Zeroizing::new(password);
    let hint = hint.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    });
    let display_name = member_profiles::normalize_member_name(display_name.as_deref())?;
    let (prepared, raw_bytes) = {
        #[cfg(not(target_arch = "wasm32"))]
        {
            run_on_runtime(async move {
                tokio::task::spawn_blocking(move || {
                    generate_prepared_encrypted_recovery_card(password, hint, display_name)
                })
                .await
                .map_err(|e| ClientError::internal(format!("prepare recovery task failed: {e}")))?
            })
            .await?
        }
        #[cfg(target_arch = "wasm32")]
        {
            generate_prepared_encrypted_recovery_card(password, hint, display_name)?
        }
    };
    let mut guard = prepared_identities_map()
        .lock()
        .map_err(|_| ClientError::internal("prepared recovery registry poisoned"))?;
    guard.insert(prepared.preparation_id.clone(), raw_bytes);
    Ok(prepared)
}

pub fn discard_prepared_recovery_card(preparation_id: String) {
    if let Ok(mut guard) = prepared_identities_map().lock() {
        guard.remove(preparation_id.trim());
    }
}

pub fn inspect_recovery_card(card_input: Vec<u8>) -> Result<RecoveryCardPreview, ClientError> {
    let card_input = Zeroizing::new(card_input);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::from_recovery("decode encrypted recovery card", &e))?;
    let preview = encrypted.preview();
    if preview.profile != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    Ok(RecoveryCardPreview {
        card_type: preview.card_type,
        user_hex: hex::encode(preview.user.as_bytes()),
        hint: preview.hint,
    })
}

pub fn export_recovery_card_file(
    target_path: String,
    disallowed_data_dir: String,
    card_bytes: Vec<u8>,
) -> Result<(), ClientError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (target_path, disallowed_data_dir, card_bytes);
        Err(ClientError::invalid_input(
            "direct filesystem export is unavailable on Web",
        ))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let encrypted = EncryptedRecoveryCard::from_bytes(&card_bytes)
            .map_err(|e| ClientError::from_recovery("invalid encrypted recovery card", &e))?;
        if encrypted.preview().profile != CLIENT_IDENTITY_PROFILE {
            return Err(ClientError::invalid_input(
                "unexpected recovery card identity profile",
            ));
        }
        if target_path.trim().is_empty() {
            return Err(ClientError::invalid_input("recovery card path is empty"));
        }
        let target = Path::new(&target_path);
        ensure_path_outside_dir(target, Path::new(&disallowed_data_dir))?;
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create recovery dir: {e}"),
                )
            })?;
        }
        match target.symlink_metadata() {
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(ClientError::invalid_input(
                    "recovery card target path must be a regular file",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("stat recovery card target: {err}"),
                ));
            }
        }
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
                .open(target)
                .map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("open recovery card file: {e}"),
                    )
                })?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("set recovery card permissions: {e}"),
                    )
                })?;
            file
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(target)
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("open recovery card file: {e}"),
                )
            })?;
        file.write_all(&card_bytes).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("write recovery card file: {e}"),
            )
        })?;
        file.sync_all().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("sync recovery card file: {e}"),
            )
        })?;
        #[cfg(unix)]
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort parent directory fsync"
            )]
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

async fn ensure_root_space_initialized(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    name: &str,
    owner: UserId,
) -> Result<ObjectId, ClientError> {
    let domain = space.default_domain();
    let parsed_name =
        SpaceName::parse(name).map_err(|_| ClientError::invalid_input("invalid space name"))?;
    if fabric.domain_info(domain).await.ok().flatten().is_none() {
        fabric
            .create_domain(DomainGenesisSpec {
                domain,
                parent_domain: None,
                initial_members: BTreeMap::new(),
            })
            .await
            .map_err(|e| ClientError::from_fabric("create space domain", &e))?;
    }
    let parts =
        crate::vfs::ensure_domain_five_partitions(fabric, domain, Some(parsed_name), owner, None)
            .await
            .map_err(|e| ClientError::from_vfs("init domain five partitions", &e))?;

    Ok(parts.domain_root)
}

pub async fn initialize_node_identity_from_prepared(
    node_id: u64,
    preparation_id: String,
) -> Result<NodeInit, ClientError> {
    let trimmed_id = preparation_id.trim().to_owned();
    let raw_bytes = {
        let guard = prepared_identities_map()
            .lock()
            .map_err(|_| ClientError::internal("prepared recovery registry poisoned"))?;
        guard
            .get(&trimmed_id)
            .cloned()
            .ok_or_else(|| ClientError::not_found("prepared recovery card not found"))?
    };
    let card = RecoveryCard::import(&raw_bytes)
        .map_err(|e| ClientError::from_recovery("import prepared recovery card", &e))?;
    if card.binding().profile != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    let preview_user = card.binding().user;
    let initial_display_name = card.display_name().map(str::to_owned);
    let user_identity = card.user_identity();
    let device_seed = rand_32()?;
    let init = run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        stop_enrollee_pairing_poller(node_id)?;
        let fabric = get_node(node_id)?;
        let subject = fabric
            .initialize_identity(user_identity, device_seed)
            .await
            .map_err(|e| ClientError::from_fabric("initialize identity", &e))?;
        let personal = SpaceId::personal(subject.user);
        let _ = ensure_root_space_initialized(&fabric, personal, "Personal", subject.user).await?;
        if let Some(ref name) = initial_display_name {
            member_profiles::initialize_default_display_name(&fabric, Some(name), now_epoch_ms())
                .await?;
        }
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status after init", &e))?;
        Ok(NodeInit {
            store_hex: hex::encode(fabric.store_id()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            display_name: initial_display_name,
        })
    })
    .await?;
    discard_prepared_recovery_card(trimmed_id);
    Ok(init)
}

pub async fn recover_node_identity(
    node_id: u64,
    card_input: Vec<u8>,
    password: String,
    assist_bundle_hex: String,
) -> Result<NodeInit, ClientError> {
    let assist = RecoveryAssistBundleV1::from_hex(&assist_bundle_hex)
        .map_err(|e| ClientError::invalid_input(format!("decode recovery assist bundle: {e:?}")))?;
    let card_input = Zeroizing::new(card_input);
    let password = Zeroizing::new(password);
    let encrypted = EncryptedRecoveryCard::from_bytes_or_armor(&card_input)
        .map_err(|e| ClientError::from_recovery("decode encrypted recovery card", &e))?;
    let preview = encrypted.preview();
    if preview.profile != CLIENT_IDENTITY_PROFILE {
        return Err(ClientError::invalid_input(
            "unexpected recovery card identity profile",
        ));
    }
    let preview_user = preview.user;
    run_on_runtime(async move {
        ensure_no_duplicate_user(node_id, preview_user).await?;
        #[cfg(not(target_arch = "wasm32"))]
        let recovery_card = tokio::task::spawn_blocking(move || {
            encrypted
                .open(&password)
                .map_err(|e| ClientError::from_recovery("decrypt recovery card", &e))
        })
        .await
        .map_err(|e| ClientError::internal(format!("decrypt task join error: {e}")))??;
        #[cfg(target_arch = "wasm32")]
        let recovery_card = encrypted
            .open(&password)
            .map_err(|e| ClientError::from_recovery("decrypt recovery card", &e))?;

        let card_display_name = recovery_card.display_name().map(str::to_owned);
        let fabric = get_node(node_id)?;
        stop_enrollee_pairing_poller(node_id)?;
        let subject = fabric
            .recover_identity_from_peer(recovery_card.user_identity(), assist)
            .await
            .map_err(|e| ClientError::from_fabric("recover identity", &e))?;
        let existing_profile_name = member_profiles::read_default_display_name(&fabric)
            .await
            .ok()
            .flatten();
        if existing_profile_name.is_none()
            && let Some(ref name) = card_display_name
        {
            drop(
                member_profiles::initialize_default_display_name(
                    &fabric,
                    Some(name),
                    now_epoch_ms(),
                )
                .await,
            );
        }
        let resolved_display_name = existing_profile_name.or(card_display_name);
        record_bound_identity(node_id, subject).await?;
        mark_recorded_subject(node_id, subject)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status after recover", &e))?;
        Ok(NodeInit {
            store_hex: hex::encode(fabric.store_id()),
            user_hex: hex::encode(subject.user.as_bytes()),
            device_hex: hex::encode(subject.device.as_bytes()),
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            display_name: resolved_display_name,
        })
    })
    .await
}

pub async fn create_recovery_assist_bundle(node_id: u64) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let bundle = fabric
            .create_recovery_assist_bundle()
            .await
            .map_err(|e| ClientError::from_fabric("create recovery assist bundle", &e))?;
        Ok(bundle.to_hex())
    })
    .await
}

pub async fn list_devices(node_id: u64) -> Result<Vec<DeviceInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status", &e))?;
        let devices = fabric
            .list_devices()
            .await
            .map_err(|e| ClientError::from_fabric("list devices", &e))?;
        Ok(devices
            .into_iter()
            .map(|d| DeviceInfo {
                device_hex: hex::encode(d.device.as_bytes()),
                endpoint_hex: d
                    .endpoint
                    .map(|ep| hex::encode(ep.as_bytes()))
                    .unwrap_or_default(),
                is_local: status.device() == Some(d.device),
                status: map_device_status(d.status),
            })
            .collect())
    })
    .await
}

pub async fn request_management_handover(
    node_id: u64,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let rec = fabric
            .request_management_handover()
            .await
            .map_err(|e| ClientError::from_fabric("request management handover", &e))?;
        Ok(ManagementActionResult {
            control_hex: hex::encode(blake3::hash(&rec.to_canonical_bytes()).as_bytes()),
        })
    })
    .await
}

pub async fn retire_device(
    node_id: u64,
    device_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let device = DeviceId::from_bytes(parse_hex_32(&device_hex, "device")?);
        let rec = fabric
            .retire_device(device)
            .await
            .map_err(|e| ClientError::from_fabric("retire device", &e))?;
        Ok(ManagementActionResult {
            control_hex: hex::encode(blake3::hash(&rec.to_canonical_bytes()).as_bytes()),
        })
    })
    .await
}

// ==================== Pairing ====================

pub async fn create_pairing_offer(node_id: u64) -> Result<PairingOfferInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let bundle = fabric
            .create_pairing_offer()
            .await
            .map_err(|e| ClientError::from_fabric("create pairing offer", &e))?;
        Ok(PairingOfferInfo {
            ceremony_hex: hex::encode(bundle.offer.ceremony.as_bytes()),
            bundle_hex: bundle.to_hex(),
        })
    })
    .await
}

fn stop_enrollee_pairing_poller(node_id: u64) -> Result<(), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    if let Some(entry) = guard.get(&node_id) {
        entry.pairing_poll_gen.fetch_add(1, Ordering::AcqRel);
        entry.pairing_poll_cancel.notify_waiters();
    }
    Ok(())
}

fn spawn_enrollee_pairing_poller(node_id: u64) -> Result<(), ClientError> {
    let (fabric, poll_gen, cancel, gen_id) = {
        let guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        let entry = guard
            .get(&node_id)
            .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
        let gen_id = entry.pairing_poll_gen.fetch_add(1, Ordering::AcqRel) + 1;
        entry.pairing_poll_cancel.notify_waiters();
        (
            Arc::clone(&entry.fabric),
            Arc::clone(&entry.pairing_poll_gen),
            Arc::clone(&entry.pairing_poll_cancel),
            gen_id,
        )
    };
    let task_fut = async move {
        for attempt in 0..ENROLLEE_PAIRING_MAX_POLL_ATTEMPTS {
            let delay_ms = if attempt < ENROLLEE_PAIRING_FAST_ATTEMPTS {
                ENROLLEE_PAIRING_FAST_POLL_MS
            } else {
                ENROLLEE_PAIRING_SLOW_POLL_MS
            };
            tokio::select! {
                () = n0_future::time::sleep(Duration::from_millis(delay_ms)) => {}
                () = cancel.notified() => break,
            }
            if poll_gen.load(Ordering::Acquire) != gen_id {
                break;
            }
            match fabric.enrollee_pairing_status().await {
                Ok(Some(status)) => match status.phase {
                    EnrolleePairingPhase::ApproverVerified => {}
                    EnrolleePairingPhase::Enrolled => {
                        let subj = DeviceRef {
                            user: status.user,
                            device: status.device,
                        };
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort registry update; node_status also reconciles bound subject"
                        )]
                        let _ = record_bound_identity(node_id, subj).await;
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort subject marker after background enrollment"
                        )]
                        let _ = mark_recorded_subject(node_id, subj);
                        break;
                    }
                    EnrolleePairingPhase::Rejected => break,
                },
                Ok(None) => break,
                Err(_) => {
                    // Transient transport errors retry on the next bounded poll tick.
                }
            }
        }
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio_rt()?.spawn(task_fut);
    }
    #[cfg(target_arch = "wasm32")]
    {
        n0_future::task::spawn(task_fut);
    }
    Ok(())
}

pub async fn enrollee_pairing_status(
    node_id: u64,
) -> Result<Option<EnrolleePairingInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .enrollee_pairing_status()
            .await
            .map_err(|e| ClientError::from_fabric("enrollee pairing status", &e))?;
        if let Some(ref s) = status
            && s.phase == EnrolleePairingPhase::Enrolled
        {
            stop_enrollee_pairing_poller(node_id)?;
            let subj = DeviceRef {
                user: s.user,
                device: s.device,
            };
            if !has_recorded_subject(node_id, subj)? {
                record_bound_identity(node_id, subj).await?;
                mark_recorded_subject(node_id, subj)?;
            }
        }
        Ok(status.map(|s| EnrolleePairingInfo {
            ceremony_hex: hex::encode(s.ceremony.as_bytes()),
            phase: map_enrollee_phase(s.phase),
            user_hex: hex::encode(s.user.as_bytes()),
            device_hex: hex::encode(s.device.as_bytes()),
        }))
    })
    .await
}

pub async fn reset_enrollee_pairing(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        stop_enrollee_pairing_poller(node_id)?;
        let fabric = get_node(node_id)?;
        fabric
            .reset_enrollee_pairing()
            .await
            .map_err(|e| ClientError::from_fabric("reset enrollee pairing", &e))
    })
    .await
}

pub async fn join_pairing(
    node_id: u64,
    bundle_hex: String,
) -> Result<EnrolleePairingInfo, ClientError> {
    run_on_runtime(async move {
        let bundle = PairingBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode pairing bundle: {e:?}")))?;
        ensure_no_duplicate_user(node_id, bundle.offer.user()).await?;
        let fabric = get_node(node_id)?;
        let status = fabric
            .join_pairing(bundle)
            .await
            .map_err(|e| ClientError::from_fabric("join pairing", &e))?;
        match status.phase {
            EnrolleePairingPhase::Enrolled => {
                stop_enrollee_pairing_poller(node_id)?;
                let subj = DeviceRef {
                    user: status.user,
                    device: status.device,
                };
                record_bound_identity(node_id, subj).await?;
                mark_recorded_subject(node_id, subj)?;
            }
            EnrolleePairingPhase::ApproverVerified => {
                spawn_enrollee_pairing_poller(node_id)?;
            }
            EnrolleePairingPhase::Rejected => {
                stop_enrollee_pairing_poller(node_id)?;
            }
        }
        Ok(EnrolleePairingInfo {
            ceremony_hex: hex::encode(status.ceremony.as_bytes()),
            phase: map_enrollee_phase(status.phase),
            user_hex: hex::encode(status.user.as_bytes()),
            device_hex: hex::encode(status.device.as_bytes()),
        })
    })
    .await
}

pub async fn list_pairings(node_id: u64) -> Result<Vec<ApproverPairingInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let list = fabric
            .list_pairings()
            .await
            .map_err(|e| ClientError::from_fabric("list pairings", &e))?;
        Ok(list.into_iter().map(map_approver_pairing).collect())
    })
    .await
}

pub async fn approve_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        let p = fabric
            .approve_pairing(ceremony)
            .await
            .map_err(|e| ClientError::from_fabric("approve pairing", &e))?;
        Ok(map_approver_pairing(p))
    })
    .await
}

pub async fn reject_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        let p = fabric
            .reject_pairing(ceremony)
            .await
            .map_err(|e| ClientError::from_fabric("reject pairing", &e))?;
        Ok(map_approver_pairing(p))
    })
    .await
}

pub async fn dismiss_pairing(node_id: u64, ceremony_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let ceremony = PairingCeremonyId::from_bytes(parse_hex_32(&ceremony_hex, "ceremony")?);
        fabric
            .dismiss_pairing(ceremony)
            .await
            .map_err(|e| ClientError::from_fabric("dismiss pairing", &e))
    })
    .await
}

// ==================== Spaces & Members ====================

async fn build_space_info(
    fabric: &Arc<dyn FabricFacade>,
    icon_cache: &Arc<SpaceIconCache>,
    local_user: Option<UserId>,
    info: peer_fabric::DomainInfoSnapshot,
) -> SpaceInfo {
    let space = SpaceId::from_domain(info.domain);
    let is_personal = local_user.is_some_and(|u| SpaceId::personal(u) == space);
    let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), space);
    let name = if info.crypto_ready && !info.domain_roots.is_empty() {
        backend
            .space_name()
            .await
            .ok()
            .flatten()
            .or_else(|| info.label.clone())
            .unwrap_or_else(|| {
                if is_personal {
                    "Personal".to_owned()
                } else {
                    hex::encode(space.as_bytes())
                }
            })
    } else {
        info.label
            .clone()
            .unwrap_or_else(|| hex::encode(space.as_bytes()))
    };
    let icon_data_url = if info.crypto_ready && !info.domain_roots.is_empty() {
        resolve_space_icon_data_url(space, &backend, icon_cache).await
    } else {
        None
    };
    let root_resource_hex = info
        .domain_roots
        .first()
        .map(|o| hex::encode(o.as_bytes()))
        .unwrap_or_default();
    SpaceInfo {
        space_hex: hex::encode(space.as_bytes()),
        domain_hex: hex::encode(info.domain.as_bytes()),
        root_resource_hex,
        name,
        owner_hex: hex::encode(info.owner.as_bytes()),
        role: info.local_role.map(map_role),
        member_count: info.member_count(),
        crypto_ready: info.crypto_ready,
        is_personal,
        icon_data_url,
    }
}

pub async fn list_spaces(node_id: u64) -> Result<Vec<SpaceInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let local_user = fabric.local_user().await.ok();
        let domains = fabric
            .list_domains()
            .await
            .map_err(|e| ClientError::from_fabric("list spaces", &e))?;
        let mut out = Vec::new();
        for domain in domains {
            if let Ok(Some(info)) = fabric.domain_info(domain).await
                && info.parent_domain.is_none()
            {
                out.push(build_space_info(&fabric, &icon_cache, local_user, info).await);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.is_personal));
        Ok(out)
    })
    .await
}

pub async fn create_space(node_id: u64, name: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(ClientError::invalid_input("invalid space name"));
        }
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (_, pm) = get_node_vfs(node_id)?;
        let owner = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("create space local_user", &e))?;
        let space = SpaceId::from_bytes(rand_32()?);
        let _ = ensure_root_space_initialized(&fabric, space, trimmed, owner).await?;
        member_profiles::backfill_default_profile_for_space(&fabric, space, now_epoch_ms()).await;
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        let info = fabric
            .domain_info(space.default_domain())
            .await
            .map_err(|e| ClientError::from_fabric("create space info", &e))?
            .ok_or_else(|| ClientError::internal("created space missing"))?;
        Ok(build_space_info(&fabric, &icon_cache, Some(owner), info).await)
    })
    .await
}

pub async fn remove_space(node_id: u64, space_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (_, pm) = get_node_vfs(node_id)?;
        let owner = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("remove space local_user", &e))?;
        if space == SpaceId::personal(owner) {
            return Err(ClientError::invalid_input(
                "personal home space cannot be removed",
            ));
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of processes bound to a removed space"
        )]
        let _ = pm.kill_processes_for_space(space);
        icon_cache.invalidate(space);
        fabric
            .forget_domain_tree(space.default_domain())
            .await
            .map_err(|e| ClientError::from_fabric("remove space forget_domain_tree", &e))?;
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        Ok(())
    })
    .await
}

async fn require_space_icon_maintainer(
    fabric: &Arc<dyn FabricFacade>,
    space_hex: &str,
) -> Result<(SpaceId, peer_fabric::DomainInfoSnapshot), ClientError> {
    let space = SpaceId::from_bytes(parse_hex_32(space_hex, "space")?);
    let info = fabric
        .domain_info(space.default_domain())
        .await
        .map_err(|e| ClientError::from_fabric("space icon info", &e))?
        .ok_or_else(|| ClientError::not_found(format!("unknown space '{space_hex}'")))?;
    if !matches!(info.local_role, Some(Role::Owner | Role::Manager)) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "only space owners and managers can change the space icon",
        ));
    }
    Ok((space, info))
}

pub async fn set_space_icon(
    node_id: u64,
    space_hex: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let local_user = fabric.local_user().await.ok();
        let (space, info) = require_space_icon_maintainer(&fabric, &space_hex).await?;
        let backend = SpaceVfsBackend::for_space(Arc::clone(&fabric), space);
        let _ = set_space_icon_vfs(space, &backend, &icon_cache, &file_name, &bytes)
            .await
            .map_err(|e| ClientError::from_vfs("set space icon", &e))?;
        Ok(build_space_info(&fabric, &icon_cache, local_user, info).await)
    })
    .await
}

pub async fn clear_space_icon(node_id: u64, space_hex: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let local_user = fabric.local_user().await.ok();
        let (space, info) = require_space_icon_maintainer(&fabric, &space_hex).await?;
        let backend = SpaceVfsBackend::for_space(Arc::clone(&fabric), space);
        clear_space_icon_vfs(space, &backend, &icon_cache)
            .await
            .map_err(|e| ClientError::from_vfs("clear space icon", &e))?;
        Ok(build_space_info(&fabric, &icon_cache, local_user, info).await)
    })
    .await
}

pub async fn claim_invitation(
    node_id: u64,
    bundle_hex: String,
) -> Result<InvitationClaimed, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let bundle = InvitationBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode invitation bundle: {e:?}")))?;
        let status = fabric
            .claim_invitation(bundle)
            .await
            .map_err(|e| ClientError::from_fabric("claim invitation", &e))?;
        if status.phase == InvitationClaimPhase::Admitted {
            member_profiles::backfill_default_profile_for_space(
                &fabric,
                SpaceId::from_domain(status.domain),
                now_epoch_ms(),
            )
            .await;
        }
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        Ok(InvitationClaimed {
            invitation_hex: hex::encode(status.invitation_id.as_bytes()),
            domain_hex: hex::encode(status.domain.as_bytes()),
            phase: map_claimer_phase(status.phase),
            hint_space_name: status.hint_space_name,
        })
    })
    .await
}

pub async fn list_pending_invitations(
    node_id: u64,
) -> Result<Vec<PendingInvitationInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let domains: BTreeSet<AccessDomainId> = fabric
            .list_domains()
            .await
            .map_err(|e| ClientError::from_fabric("list domains", &e))?
            .into_iter()
            .collect();
        let records = fabric
            .list_pending_invitations()
            .await
            .map_err(|e| ClientError::from_fabric("list pending invitations", &e))?;
        Ok(records
            .into_iter()
            .filter(|rec| {
                rec.phase != InvitationClaimPhase::Rejected && !domains.contains(&rec.domain)
            })
            .map(|rec| PendingInvitationInfo {
                invitation_hex: hex::encode(rec.invitation_id.as_bytes()),
                domain_hex: hex::encode(rec.domain.as_bytes()),
                space_hex: rec.space.map(|s| hex::encode(s.as_bytes())),
                hint_space_name: rec.hint_space_name,
                role: map_grantable_role(rec.role),
                include_history: rec.include_history,
                phase: map_claimer_phase(rec.phase),
                expires_at_unix_secs: rec.expires_at_unix_secs,
                inviter_hex: hex::encode(rec.inviter.as_bytes()),
            })
            .collect())
    })
    .await
}

pub async fn cancel_pending_invitation(
    node_id: u64,
    invitation_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let invitation = InvitationId::from_bytes(parse_hex_32(&invitation_hex, "invitation")?);
        fabric
            .cancel_pending_invitation(invitation)
            .await
            .map_err(|e| ClientError::from_fabric("cancel pending invitation", &e))
    })
    .await
}

fn map_join_grant_state(
    domain: AccessDomainId,
    space: Option<SpaceId>,
    g: JoinGrantState,
    now_secs: u64,
) -> SpaceGrantInfo {
    let lifecycle = map_grant_lifecycle(&g, now_secs);
    let spec = g.spec();
    let audience = match spec.audience {
        GrantAudience::Targeted(u) => GrantAudienceInfo::Targeted {
            user_hex: hex::encode(u.as_bytes()),
        },
        GrantAudience::Open { max_uses } => GrantAudienceInfo::Open { max_uses },
    };
    SpaceGrantInfo {
        grant_id_hex: hex::encode(spec.grant_id.as_bytes()),
        domain_hex: hex::encode(domain.as_bytes()),
        space_hex: space.map(|s| hex::encode(s.as_bytes())),
        issuer_hex: hex::encode(spec.issuer.user.as_bytes()),
        role: map_grantable_role(spec.role),
        include_history: spec.include_history,
        audience,
        expires_at_unix_secs: spec.expires_at_unix_secs.and_then(NonZeroU64::new),
        uses: g.uses(),
        lifecycle,
    }
}

pub async fn members_list(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
) -> Result<Vec<MemberInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space, include_private_aliases, allow_default_backfill) = pm
            .ensure_members_read(pid, space_hex.as_deref())
            .map_err(|e| ClientError::from_vfs("members list", &e))?;
        member_profiles::list_resolved_space_members_with_scope(
            &fabric,
            space,
            now_epoch_ms(),
            include_private_aliases,
            allow_default_backfill,
        )
        .await
    })
    .await
}

pub async fn get_self_profile(
    node_id: u64,
    space_hex: Option<String>,
) -> Result<SelfProfileInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let space = match space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => Some(SpaceId::from_bytes(parse_hex_32(hex_str, "space_hex")?)),
            None => None,
        };
        member_profiles::get_self_profile_info(&fabric, space).await
    })
    .await
}

pub async fn get_self_avatar_bytes(
    node_id: u64,
) -> Result<Option<SafeRasterImageInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("self avatar status", &e))?;
        if !status.is_unlocked() {
            return Ok(None);
        }
        let img = member_profiles::read_verified_self_avatar(&fabric).await?;
        Ok(img.map(map_safe_raster))
    })
    .await
}

pub async fn set_self_profile(
    node_id: u64,
    name_update: ProfileTextUpdate,
    avatar_update: ProfileAvatarUpdate,
) -> Result<SelfProfileInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        member_profiles::set_self_profile_and_propagate(
            &fabric,
            name_update,
            avatar_update,
            now_epoch_ms(),
        )
        .await
    })
    .await
}

pub async fn members_get_self_profile(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
) -> Result<SelfProfileInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (space, include_default) = pm
            .ensure_etc_members_profile_read(pid, space_hex.as_deref())
            .map_err(|e| ClientError::from_vfs("members getSelfProfile", &e))?;
        let mut info = member_profiles::get_self_profile_info(&fabric, space).await?;
        if !include_default {
            info.default_display_name = None;
            info.default_avatar = None;
        }
        Ok(info)
    })
    .await
}

pub async fn members_set_self_profile(
    node_id: u64,
    pid: u64,
    name_update: ProfileTextUpdate,
    avatar_update: ProfileAvatarUpdate,
) -> Result<SelfProfileInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let _ = pm
            .ensure_personal_etc_members_write(pid)
            .map_err(|e| ClientError::from_vfs("members setSelfProfile", &e))?;
        member_profiles::set_self_profile_and_propagate(
            &fabric,
            name_update,
            avatar_update,
            now_epoch_ms(),
        )
        .await
    })
    .await
}

pub async fn members_set_space_profile(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
    name_update: ProfileTextUpdate,
    avatar_update: ProfileAvatarUpdate,
) -> Result<SelfProfileInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space, include_default) = pm
            .ensure_space_etc_members_write(pid, space_hex.as_deref())
            .map_err(|e| ClientError::from_vfs("members setSpaceProfile", &e))?;
        let mut info = member_profiles::set_space_member_profile(
            &fabric,
            space,
            name_update,
            avatar_update,
            now_epoch_ms(),
        )
        .await?;
        if !include_default {
            info.default_display_name = None;
            info.default_avatar = None;
        }
        Ok(info)
    })
    .await
}

pub async fn members_set_alias(
    node_id: u64,
    pid: u64,
    target_user_hex: String,
    alias: Option<String>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let _ = pm
            .ensure_member_aliases_write(pid)
            .map_err(|e| ClientError::from_vfs("members setAlias", &e))?;
        member_profiles::set_member_alias(
            &fabric,
            &target_user_hex,
            alias.as_deref(),
            now_epoch_ms(),
        )
        .await
    })
    .await
}

pub async fn members_create_invitation(
    node_id: u64,
    pid: u64,
    role: GrantableRoleKind,
    audience: GrantAudienceInfo,
    expires_at_unix_secs: Option<NonZeroU64>,
    space_hex: Option<String>,
) -> Result<InvitationCreated, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space) = pm
            .ensure_governable_space(pid, space_hex.as_deref(), false)
            .map_err(|e| ClientError::from_vfs("members invite", &e))?;
        let kernel_audience = match audience {
            GrantAudienceInfo::Targeted { user_hex } => {
                let user = UserId::from_bytes(parse_hex_32(&user_hex, "expected_user")?);
                GrantAudience::Targeted(user)
            }
            GrantAudienceInfo::Open { max_uses } => GrantAudience::Open { max_uses },
        };
        let backend = SpaceVfsBackend::for_space(Arc::clone(&fabric), space);
        let hint_space_name = backend.space_name().await.ok().flatten();
        let domain = space.default_domain();
        let (inv_id, bundle) = fabric
            .create_invitation(
                domain,
                Some(space),
                grantable_role_into_kernel(role),
                kernel_audience,
                expires_at_unix_secs,
                hint_space_name,
            )
            .await
            .map_err(|e| ClientError::from_fabric("members invite", &e))?;
        Ok(InvitationCreated {
            invitation_hex: hex::encode(inv_id.as_bytes()),
            domain_hex: hex::encode(domain.as_bytes()),
            bundle_hex: bundle.to_hex(),
        })
    })
    .await
}

pub async fn members_list_grants(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
) -> Result<Vec<SpaceGrantInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space) = pm
            .ensure_governable_space(pid, space_hex.as_deref(), true)
            .map_err(|e| ClientError::from_vfs("members list grants", &e))?;
        let domain = space.default_domain();
        let grants = fabric
            .list_domain_grants(domain)
            .await
            .map_err(|e| ClientError::from_fabric("members list grants", &e))?;
        let now_secs = now_epoch_ms() / 1000;
        Ok(grants
            .into_iter()
            .map(|g| map_join_grant_state(domain, Some(space), g, now_secs))
            .collect())
    })
    .await
}

pub async fn members_revoke_grant(
    node_id: u64,
    pid: u64,
    grant_id_hex: String,
    space_hex: Option<String>,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space) = pm
            .ensure_governable_space(pid, space_hex.as_deref(), false)
            .map_err(|e| ClientError::from_vfs("members revoke grant", &e))?;
        let domain = space.default_domain();
        let grant_id = InvitationId::from_bytes(parse_hex_32(&grant_id_hex, "grant_id")?);
        let cid = fabric
            .revoke_domain_grant(domain, grant_id)
            .await
            .map_err(|e| ClientError::from_fabric("members revoke grant", &e))?;
        Ok(ManagementActionResult {
            control_hex: hex::encode(cid.as_bytes()),
        })
    })
    .await
}

pub async fn members_set_role(
    node_id: u64,
    pid: u64,
    user_hex: String,
    role: GrantableRoleKind,
    space_hex: Option<String>,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space) = pm
            .ensure_governable_space(pid, space_hex.as_deref(), false)
            .map_err(|e| ClientError::from_vfs("members set role", &e))?;
        let user = UserId::from_bytes(parse_hex_32(&user_hex, "user_hex")?);
        let cid = fabric
            .apply_domain_control(
                space.default_domain(),
                DomainControlOp::SetMemberRole {
                    user,
                    role: grantable_role_into_kernel(role),
                },
            )
            .await
            .map_err(|e| ClientError::from_fabric("members set role", &e))?;
        Ok(ManagementActionResult {
            control_hex: hex::encode(cid.as_bytes()),
        })
    })
    .await
}

pub async fn members_remove_member(
    node_id: u64,
    pid: u64,
    user_hex: String,
    space_hex: Option<String>,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space) = pm
            .ensure_governable_space(pid, space_hex.as_deref(), false)
            .map_err(|e| ClientError::from_vfs("members remove member", &e))?;
        let user = UserId::from_bytes(parse_hex_32(&user_hex, "user_hex")?);
        let cid = fabric
            .apply_domain_control(
                space.default_domain(),
                DomainControlOp::RemoveMember { user },
            )
            .await
            .map_err(|e| ClientError::from_fabric("members remove member", &e))?;
        Ok(ManagementActionResult {
            control_hex: hex::encode(cid.as_bytes()),
        })
    })
    .await
}

pub async fn members_transfer_ownership(
    node_id: u64,
    pid: u64,
    new_owner_hex: String,
    space_hex: Option<String>,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let (_, space) = pm
            .ensure_governable_space(pid, space_hex.as_deref(), false)
            .map_err(|e| ClientError::from_vfs("members transfer ownership", &e))?;
        let new_owner = UserId::from_bytes(parse_hex_32(&new_owner_hex, "new_owner_hex")?);
        let cid = fabric
            .apply_domain_control(
                space.default_domain(),
                DomainControlOp::TransferOwnership { new_owner },
            )
            .await
            .map_err(|e| ClientError::from_fabric("members transfer ownership", &e))?;
        Ok(ManagementActionResult {
            control_hex: hex::encode(cid.as_bytes()),
        })
    })
    .await
}

pub async fn proc_check_security_action(
    node_id: u64,
    pid: u64,
    group: SecurityActionGroupKind,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let core_group = match group {
            SecurityActionGroupKind::SpaceLifecycle => SecurityActionGroup::SpaceLifecycle,
            SecurityActionGroupKind::AccountAndDevice => SecurityActionGroup::AccountAndDevice,
        };
        let _ = pm
            .ensure_security_action(pid, core_group)
            .map_err(|e| ClientError::from_vfs("security action", &e))?;
        Ok(())
    })
    .await
}

// ==================== Apps, Packages, Open/SaveAs, Bindings ====================

pub async fn read_sys_asset(path: String) -> Result<Vec<u8>, ClientError> {
    let vfs_path =
        VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("sys asset path", &e))?;
    let rel_path = VfsPath::parse("/sys")
        .ok()
        .and_then(|prefix| vfs_path.strip_prefix(&prefix))
        .unwrap_or(vfs_path);
    let sys = platform_driver()?.shared_sys_tree()?;
    sys.backend().read(&rel_path).await.map_err(|e| match e {
        VfsError::NotFound => ClientError::not_found(format!("missing sys asset '{path}'")),
        other => ClientError::from_vfs("read sys asset", &other),
    })
}

pub async fn proc_spawn_app(
    node_id: u64,
    desktop_pid: u64,
    app_id: String,
    source_space_hex: Option<String>,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let launched = pm
            .spawn_app_from(desktop_pid, source_space_hex.as_deref(), &app_id)
            .await
            .map_err(|e| ClientError::from_vfs("spawn app", &e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_list(node_id: u64, pid: u64) -> Result<Vec<ProcessSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_processes_for_pid(pid)
            .map_err(|e| ClientError::from_vfs("list processes", &e))?;
        Ok(list
            .into_iter()
            .map(|p| ProcessSummaryInfo {
                pid: p.pid,
                ppid: p.ppid,
                kind: map_process_kind(p.kind),
                app_id: p.app_id,
                source_space_hex: p.source_space_hex,
                name: p.name,
                space_hex: p.space_hex,
                built_in: p.built_in,
                active_target: p.active_target.map(map_open_target),
            })
            .collect())
    })
    .await
}

pub async fn proc_kill(node_id: u64, pid: u64) -> Result<Vec<u64>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let killed = pm
            .kill_process(pid)
            .map_err(|e| ClientError::from_vfs("kill process", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !killed.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&killed).await;
        }
        if !killed.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids(&killed);
            }
            streaming.abort_for_pids(&fabric, &killed).await;
        }
        Ok(killed)
    })
    .await
}

pub async fn proc_grant_mount(
    node_id: u64,
    pid: u64,
    mount_point: String,
    space_subpath: String,
    writable: bool,
) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let mounts = pm
            .grant_process_mount(pid, &mount_point, &space_subpath, writable)
            .await
            .map_err(|e| ClientError::from_vfs("grant mount", &e))?;
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.prune_for_pid(pid, &pm);
        }
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_vfs_writes_for_pid(
                    &fabric,
                    pid,
                    proc_ref.namespace.mount_revocation_epoch(),
                )
                .await;
        }
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn proc_revoke_mount(
    node_id: u64,
    pid: u64,
    mount_point: String,
) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let mounts = pm
            .revoke_process_mount(pid, &mount_point)
            .map_err(|e| ClientError::from_vfs("revoke mount", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(shell_state) = get_node_shell_state(node_id) {
            shell_state.remove_pids(&[pid]).await;
        }
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.prune_for_pid(pid, &pm);
        }
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_vfs_writes_for_pid(
                    &fabric,
                    pid,
                    proc_ref.namespace.mount_revocation_epoch(),
                )
                .await;
        }
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn proc_grant_space_mount(
    node_id: u64,
    pid: u64,
    space_hex: String,
    mount_point: String,
    space_subpath: String,
    writable: bool,
) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let target_space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let mounts = pm
            .grant_space_mount(pid, target_space, &mount_point, &space_subpath, writable)
            .await
            .map_err(|e| ClientError::from_vfs("grant space mount", &e))?;
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.prune_for_pid(pid, &pm);
        }
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_vfs_writes_for_pid(
                    &fabric,
                    pid,
                    proc_ref.namespace.mount_revocation_epoch(),
                )
                .await;
        }
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn pkg_list_installed(
    node_id: u64,
    pid: u64,
) -> Result<Vec<PackageSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_installed_packages_for_pid(pid)
            .await
            .map_err(|e| ClientError::from_vfs("list installed packages", &e))?;
        Ok(list.into_iter().map(map_package_summary).collect())
    })
    .await
}

pub async fn pkg_inspect_source(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    source_path: String,
) -> Result<PackageSummaryInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let pkg = pm
            .inspect_source_package_for_pid(pid, source_space_hex.as_deref(), &source_path)
            .await
            .map_err(|e| ClientError::from_vfs("inspect package", &e))?;
        Ok(map_package_summary(pkg))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn pkg_install_from_source(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    source_path: String,
    approved_mounts: Vec<AppMountSpec>,
    approved_capabilities: Vec<String>,
    availability: PackageAvailabilityKind,
    installed_at_ms: u64,
    expected_source_hash_hex: Option<String>,
) -> Result<PackageInstallOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let mounts = approved_mounts
            .into_iter()
            .map(|m| ApprovedMount {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect();
        let outcome = pm
            .install_from_source_for_pid(
                pid,
                source_space_hex.as_deref(),
                &source_path,
                mounts,
                approved_capabilities,
                unmap_package_availability(availability),
                installed_at_ms,
                expected_source_hash_hex.as_deref(),
            )
            .await
            .map_err(|e| ClientError::from_vfs("install package", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !outcome.killed_pids.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&outcome.killed_pids).await;
        }
        if !outcome.killed_pids.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids(&outcome.killed_pids);
            }
            streaming
                .abort_for_pids(&fabric, &outcome.killed_pids)
                .await;
        }
        Ok(PackageInstallOutcomeInfo {
            summary: map_package_summary(outcome.summary),
            killed_pids: outcome.killed_pids,
        })
    })
    .await
}

pub async fn pkg_update_if_not_expanded(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    source_path: String,
    installed_at_ms: u64,
) -> Result<PackageUpdateOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .update_if_not_expanded_for_pid(
                pid,
                source_space_hex.as_deref(),
                &source_path,
                installed_at_ms,
            )
            .await
            .map_err(|e| ClientError::from_vfs("update package", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !outcome.killed_pids.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&outcome.killed_pids).await;
        }
        if !outcome.killed_pids.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids(&outcome.killed_pids);
            }
            streaming
                .abort_for_pids(&fabric, &outcome.killed_pids)
                .await;
        }
        let (reapproval_required, summary) = match outcome.outcome {
            UpdateIfNotExpandedOutcome::Unchanged(s) | UpdateIfNotExpandedOutcome::Updated(s) => {
                (false, s)
            }
            UpdateIfNotExpandedOutcome::ReapprovalRequired(s) => (true, s),
        };
        Ok(PackageUpdateOutcomeInfo {
            reapproval_required,
            summary: map_package_summary(summary),
            killed_pids: outcome.killed_pids,
        })
    })
    .await
}

pub async fn pkg_uninstall(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    app_id: String,
) -> Result<PackageUninstallOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .uninstall_package_for_pid(pid, source_space_hex.as_deref(), &app_id)
            .await
            .map_err(|e| ClientError::from_vfs("uninstall package", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !outcome.killed_pids.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&outcome.killed_pids).await;
        }
        if !outcome.killed_pids.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids(&outcome.killed_pids);
            }
            streaming
                .abort_for_pids(&fabric, &outcome.killed_pids)
                .await;
        }
        Ok(PackageUninstallOutcomeInfo {
            removed: outcome.removed,
            killed_pids: outcome.killed_pids,
        })
    })
    .await
}

pub async fn sys_resolve_open(
    node_id: u64,
    caller_pid: u64,
    path: String,
    action: String,
    force_chooser: bool,
) -> Result<OpenResolutionInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let res = pm
            .resolve_open(caller_pid, &path, &action, force_chooser)
            .await
            .map_err(|e| ClientError::from_vfs("resolve open", &e))?;
        Ok(OpenResolutionInfo {
            path: res.path,
            file_name: res.file_name,
            mime: res.mime,
            extension: res.extension,
            action: res.action,
            writable: res.writable,
            decision: match res.decision {
                CoreOpenDecision::AutoLaunch(target) => {
                    OpenDecisionInfo::AutoLaunch(PackageTargetInfo {
                        app_id: target.app_id,
                        source_space_hex: target.source_space_hex,
                    })
                }
                CoreOpenDecision::Choose => OpenDecisionInfo::Choose,
                CoreOpenDecision::NoHandler => OpenDecisionInfo::NoHandler,
            },
            active_pref: res.active_pref.map(|pref| ActiveOpenPreferenceInfo {
                scope: map_binding_scope(pref.scope),
                target: PackageTargetInfo {
                    app_id: pref.target.app_id,
                    source_space_hex: pref.target.source_space_hex,
                },
            }),
            candidates: res
                .candidates
                .into_iter()
                .map(|c| OpenHandlerCandidateInfo {
                    app_id: c.app_id,
                    source_space_hex: c.source_space_hex,
                    name: c.name,
                    icon_data_url: c.icon_data_url,
                    built_in: c.built_in,
                    handler_id: c.handler_id,
                    tier: match c.tier {
                        MatchTier::Exact => OpenHandlerMatchTierKind::Exact,
                        MatchTier::Family => OpenHandlerMatchTierKind::Family,
                        MatchTier::Fallback => OpenHandlerMatchTierKind::Fallback,
                    },
                    match_reason: c.match_reason,
                })
                .collect(),
        })
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn sys_commit_open(
    node_id: u64,
    caller_pid: u64,
    desktop_pid: u64,
    path: String,
    action: String,
    target_app_id: String,
    target_source_space_hex: Option<String>,
    save_binding: Option<SaveBindingSpec>,
) -> Result<CommittedOpenInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let save_binding = save_binding.map(|spec| {
            (
                unmap_binding_scope(spec.scope),
                unmap_binding_match_kind(spec.match_kind),
            )
        });
        let committed = pm
            .commit_open(
                caller_pid,
                desktop_pid,
                &path,
                &action,
                &target_app_id,
                target_source_space_hex.as_deref(),
                save_binding,
            )
            .await
            .map_err(|e| ClientError::from_vfs("commit open", &e))?;
        let outcome = match committed.outcome {
            ProcCommittedOpenOutcome::ReusedExisting { pid } => {
                CommittedOpenOutcome::ReusedExisting { pid }
            }
            ProcCommittedOpenOutcome::SpawnedNew(launched) => {
                CommittedOpenOutcome::SpawnedNew(Box::new(map_launched_process(*launched)))
            }
        };
        Ok(CommittedOpenInfo {
            outcome,
            target: map_open_target(committed.target),
        })
    })
    .await
}

pub async fn sys_commit_save_as(
    node_id: u64,
    caller_pid: u64,
    dir_subpath: String,
    file_name: String,
    data: Vec<u8>,
    target_space_hex: Option<String>,
) -> Result<OpenTargetInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let target = pm
            .commit_save_as(
                caller_pid,
                &dir_subpath,
                &file_name,
                &data,
                target_space_hex.as_deref(),
            )
            .await
            .map_err(|e| ClientError::from_vfs("save as", &e))?;
        Ok(map_open_target(target))
    })
    .await
}

pub async fn sys_begin_save_as(
    node_id: u64,
    caller_pid: u64,
    dir_subpath: String,
    file_name: String,
    total_size: Option<u64>,
    target_space_hex: Option<String>,
) -> Result<SaveAsStreamSessionInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        streaming.ensure_pid_quota(caller_pid)?;
        let target = pm
            .begin_save_as_stream(
                caller_pid,
                &dir_subpath,
                &file_name,
                target_space_hex.as_deref(),
            )
            .await
            .map_err(|e| ClientError::from_vfs("begin save as", &e))?;
        let session_id = streaming.mint_id(&fabric, "saveas");
        let rollback_sid = target.stream.session_id();
        if let Err(err) = streaming.insert_save_as(
            session_id.clone(),
            node_id,
            caller_pid,
            SaveAsWriteSession {
                expected_total_size: total_size,
                received_bytes: 0,
                last_activity_ms: now_ms,
                target,
            },
        ) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "rollback save_as streaming blob write on session insert failure"
            )]
            let _ = fabric.abort_blob_write(rollback_sid).await;
            return Err(err);
        }
        Ok(SaveAsStreamSessionInfo {
            session_id,
            max_chunk_bytes: STREAMING_MAX_CHUNK_BYTES,
            chunk_bytes_hint: STREAMING_CHUNK_BYTES_HINT,
        })
    })
    .await
}

pub async fn sys_write_save_as_chunk(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<VfsWriteChunkAckInfo, ClientError> {
    run_on_runtime(async move {
        if data.is_empty() || (data.len() as u64) > STREAMING_MAX_CHUNK_BYTES {
            return Err(ClientError::invalid_input(format!(
                "chunk length must be between 1 and {STREAMING_MAX_CHUNK_BYTES} bytes"
            )));
        }
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let caller = pm
            .process(caller_pid)
            .map_err(|e| ClientError::from_vfs("save as chunk pid", &e))?;
        if !caller.has_capability(&GrantedCapability::IntentSaveAs) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "permission denied: intent:save_as required",
            ));
        }
        let entry = streaming.get_save_as(node_id, caller_pid, &session_id)?;
        let mut guard = entry.lock().await;
        let session = guard.as_mut().ok_or_else(|| {
            ClientError::not_found(format!("unknown save_as session '{session_id}'"))
        })?;
        if offset != session.received_bytes {
            return Err(ClientError::invalid_input(format!(
                "offset mismatch: expected {}, got {offset}",
                session.received_bytes
            )));
        }
        let Some(next_total) = session.received_bytes.checked_add(data.len() as u64) else {
            return Err(ClientError::invalid_input("save_as write offset overflow"));
        };
        if session
            .expected_total_size
            .is_some_and(|exp| next_total > exp)
        {
            return Err(ClientError::invalid_input(
                "chunk exceeds declared total_size",
            ));
        }
        session
            .target
            .space_backend
            .feed_streaming_write_chunk(&session.target.stream, &data)
            .await
            .map_err(|e| ClientError::from_vfs("save as chunk", &e))?;
        session.target.capture_header_bytes(&data);
        session.received_bytes = next_total;
        session.last_activity_ms = now_ms;
        Ok(VfsWriteChunkAckInfo {
            session_id,
            received_bytes: session.received_bytes,
        })
    })
    .await
}

pub async fn sys_commit_save_as_stream(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
) -> Result<OpenTargetInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let entry = streaming.get_save_as(node_id, caller_pid, &session_id)?;
        let session = {
            let mut guard = entry.lock().await;
            let session_ref = guard.as_ref().ok_or_else(|| {
                ClientError::not_found(format!("unknown save_as session '{session_id}'"))
            })?;
            if let Some(exp) = session_ref.expected_total_size
                && session_ref.received_bytes != exp
            {
                return Err(ClientError::invalid_input(format!(
                    "expected {exp} bytes, received {}",
                    session_ref.received_bytes
                )));
            }
            let taken = guard.take().ok_or_else(|| {
                ClientError::not_found(format!("unknown save_as session '{session_id}'"))
            })?;
            streaming.remove_save_as_entry(&session_id);
            taken
        };
        let target = pm
            .commit_save_as_stream(caller_pid, session.target)
            .await
            .map_err(|e| ClientError::from_vfs("commit save as stream", &e))?;
        Ok(map_open_target(target))
    })
    .await
}

pub async fn sys_abort_save_as(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, streaming) = get_node_streaming(node_id)?;
        let entry = streaming.take_save_as(node_id, caller_pid, &session_id)?;
        let Some(session) = entry.lock().await.take() else {
            return Ok(());
        };
        session
            .target
            .abort()
            .await
            .map_err(|e| ClientError::from_vfs("abort save as", &e))
    })
    .await
}

pub async fn bindings_list(node_id: u64, pid: u64) -> Result<Vec<BindingEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_bindings_for_pid(pid)
            .await
            .map_err(|e| ClientError::from_vfs("list bindings", &e))?;
        Ok(list
            .into_iter()
            .map(|b| BindingEntryInfo {
                scope: map_binding_scope(b.scope),
                match_kind: map_binding_match_kind(b.match_kind),
                key: b.key,
                target_package_id: b.target_package_id,
                target_source_space_hex: b.target_source_space_hex,
                target_unit_id: b.target_unit_id,
            })
            .collect())
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn bindings_set(
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    match_kind: BindingMatchKindInfo,
    key: String,
    target_package_id: String,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.set_binding_for_pid(
            pid,
            unmap_binding_scope(scope),
            unmap_binding_match_kind(match_kind),
            &key,
            &target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
        .map_err(|e| ClientError::from_vfs("set binding", &e))
    })
    .await
}

pub async fn bindings_clear(
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    match_kind: BindingMatchKindInfo,
    key: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.clear_binding_for_pid(
            pid,
            unmap_binding_scope(scope),
            unmap_binding_match_kind(match_kind),
            &key,
        )
        .await
        .map_err(|e| ClientError::from_vfs("clear binding", &e))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn bindings_set_privileged_contract(
    node_id: u64,
    space_hex: String,
    scope: BindingScopeKind,
    contract: String,
    target_package_id: String,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        pm.set_privileged_contract_binding(
            space,
            unmap_binding_scope(scope),
            &contract,
            &target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
        .map_err(|e| ClientError::from_vfs("set privileged contract binding", &e))
    })
    .await
}

pub async fn bindings_clear_privileged_contract(
    node_id: u64,
    space_hex: String,
    scope: BindingScopeKind,
    contract: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        if !super::bindings::is_local_only_binding(BindingMatchKind::Contract, &contract) {
            return Err(ClientError::invalid_input(
                "contract is not a privileged local-only surface contract",
            ));
        }
        pm.clear_binding(
            space,
            unmap_binding_scope(scope),
            BindingMatchKind::Contract,
            &contract,
        )
        .await
        .map_err(|e| ClientError::from_vfs("clear privileged contract binding", &e))
    })
    .await
}

pub async fn proc_check_http_target(
    node_id: u64,
    pid: u64,
    scheme: String,
    host: String,
    port: u16,
) -> Result<HttpHostPolicyDecision, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.check_process_http_target(pid, &scheme, &host, port)
            .await
            .map_err(|e| ClientError::from_vfs("check http target", &e))
    })
    .await
}

pub async fn proc_approve_http_host(
    node_id: u64,
    pid: u64,
    host: String,
    port: u16,
    persist: bool,
) -> Result<ApprovedHttpHostInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.approve_process_http_host(pid, &host, port, persist)
            .await
            .map_err(|e| ClientError::from_vfs("approve http host", &e))
    })
    .await
}

pub async fn revoke_approved_http_host(
    node_id: u64,
    context_domain_hex: String,
    package_ref_key: String,
    unit_id: String,
    host: String,
    port: u16,
) -> Result<bool, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let actor = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("revoke http host local_user", &e))?;
        pm.revoke_approved_http_host(
            actor,
            &context_domain_hex,
            &package_ref_key,
            &unit_id,
            &host,
            port,
        )
        .await
        .map_err(|e| ClientError::from_vfs("revoke http host", &e))
    })
    .await
}

pub async fn list_approved_http_hosts(
    node_id: u64,
) -> Result<Vec<ApprovedHttpHostInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let actor = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("list http hosts local_user", &e))?;
        pm.list_approved_http_hosts(actor)
            .await
            .map_err(|e| ClientError::from_vfs("list http hosts", &e))
    })
    .await
}

pub async fn merge_app_data_conflicts(
    node_id: u64,
    domain_hex: String,
    domain_local_key: String,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let domain = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domain")?);
        let merged = crate::vfs::merge_app_data_conflicts(&fabric, domain, &domain_local_key)
            .await
            .map_err(|e| ClientError::from_vfs("merge app data conflicts", &e))?;
        Ok(merged.merged_entries as u64)
    })
    .await
}

pub async fn proc_spawn_workbench(
    node_id: u64,
    target: TargetKindInfo,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("node status", &e))?;
        if !status.is_unlocked() {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "node is locked",
            ));
        }
        let launched = pm
            .spawn_workbench(map_target_kind(target))
            .await
            .map_err(|e| ClientError::from_vfs("spawn workbench", &e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_session_snapshot_json(
    node_id: u64,
    workbench_pid: u64,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let snap = pm
            .session_snapshot_for_pid(workbench_pid)
            .map_err(|e| ClientError::from_vfs("session snapshot", &e))?;
        serde_json::to_string(&snap).map_err(|e| ClientError::internal(e.to_string()))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "host bridge entry maps directly to FRB multi-domain spawn parameters"
)]
pub async fn proc_spawn_instance_in_domain(
    node_id: u64,
    workbench_pid: u64,
    target_space_hex: Option<String>,
    source_space_hex: Option<String>,
    app_id: String,
    launch_origin: String,
    source_surface: Option<String>,
    focus_grant: Option<String>,
    seat_epoch: Option<u64>,
) -> Result<LaunchedInstanceResultInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let target_space = match target_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => Some(SpaceId::from_bytes(parse_hex_32(hex_str, "target_space")?)),
            None => None,
        };
        let origin = match launch_origin.as_str() {
            "sidebar" => super::instances::LaunchOrigin::Sidebar,
            "derived_intent" => super::instances::LaunchOrigin::DerivedIntent,
            "companion" => super::instances::LaunchOrigin::Companion,
            "system_restore" => super::instances::LaunchOrigin::SystemRestore,
            _ => super::instances::LaunchOrigin::Launcher,
        };
        let (launched, ev) = pm
            .spawn_instance_in_domain(
                workbench_pid,
                target_space,
                source_space_hex.as_deref(),
                &app_id,
                origin,
                source_surface,
                focus_grant,
                seat_epoch,
            )
            .await
            .map_err(|e| ClientError::from_vfs("spawn instance", &e))?;
        let event_json =
            serde_json::to_string(&ev).map_err(|e| ClientError::internal(e.to_string()))?;
        Ok(LaunchedInstanceResultInfo {
            launched: launched.map(map_launched_process),
            event_json,
        })
    })
    .await
}

pub async fn proc_close_instance(
    node_id: u64,
    workbench_pid: u64,
    instance_id: String,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let closed = pm
            .close_instance_for_pid(
                workbench_pid,
                &instance_id,
                super::instances::InstanceCloseReason::UserClosed,
            )
            .map_err(|e| ClientError::from_vfs("close instance", &e))?;
        match closed {
            Some((_, ev)) => {
                let json =
                    serde_json::to_string(&ev).map_err(|e| ClientError::internal(e.to_string()))?;
                Ok(Some(json))
            }
            None => Ok(None),
        }
    })
    .await
}

pub async fn proc_set_suspendable(
    node_id: u64,
    pid: u64,
    suspendable: bool,
) -> Result<bool, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.set_instance_suspendable(pid, suspendable)
            .map_err(|e| ClientError::from_vfs("set suspendable", &e))
    })
    .await
}

pub async fn proc_report_surface_crashed(
    node_id: u64,
    pid: u64,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let ev = pm
            .report_surface_crashed(pid)
            .map_err(|e| ClientError::from_vfs("report surface crashed", &e))?;
        match ev {
            Some(e) => Ok(Some(
                serde_json::to_string(&e).map_err(|err| ClientError::internal(err.to_string()))?,
            )),
            None => Ok(None),
        }
    })
    .await
}

pub async fn proc_list_spaces_for_pid(
    node_id: u64,
    pid: u64,
) -> Result<Vec<SpaceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let _ = pm
            .ensure_spaces_read(pid)
            .map_err(|e| ClientError::from_vfs("spaces.list", &e))?;
        list_spaces(node_id).await
    })
    .await
}

pub async fn proc_list_installed_in_domain(
    node_id: u64,
    pid: u64,
    target_space_hex: Option<String>,
) -> Result<Vec<PackageSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let target_space = match target_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => Some(SpaceId::from_bytes(parse_hex_32(hex_str, "target_space")?)),
            None => None,
        };
        let list = pm
            .list_installed_packages_in_domain_for_pid(pid, target_space)
            .await
            .map_err(|e| ClientError::from_vfs("list installed in domain", &e))?;
        Ok(list.into_iter().map(map_package_summary).collect())
    })
    .await
}

// ==================== VFS Operations (File, Dir, AppendLog, Streaming) ====================

fn resolve_proc_namespace(
    proc_ref: &AppProcess,
    shell_scoped: bool,
) -> Result<Arc<space_vfs::Namespace>, ClientError> {
    if shell_scoped {
        proc_ref
            .fork_shell_namespace()
            .map_err(|e| ClientError::from_vfs("shell fork namespace", &e))
    } else {
        Ok(Arc::clone(&proc_ref.namespace))
    }
}

pub async fn vfs_stat_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<VfsStatInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs stat pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs stat path", &e))?;
        let st = ns
            .stat(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs stat", &e))?;
        Ok(VfsStatInfo {
            path: st.path.as_str().to_owned(),
            kind: map_vfs_kind(st.kind),
            size: st.size,
            readonly: st.readonly,
            version_hex: st.version_hex,
            resource_hex: st.resource_hex,
            entry_hex: st.entry_hex,
            write_policy: st.write_policy.map(map_vfs_write_policy),
            creator_user_hex: st.creator_user_hex,
        })
    })
    .await
}

pub async fn vfs_readdir_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<Vec<VfsDirEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs readdir pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs readdir path", &e))?;
        let items = ns
            .readdir(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs readdir", &e))?;
        Ok(items
            .into_iter()
            .map(|e| VfsDirEntryInfo {
                name: e.name.into_string(),
                kind: map_vfs_kind(e.kind),
                size: e.size,
                readonly: e.readonly,
                resource_hex: e.resource_hex,
                entry_hex: e.entry_hex,
                write_policy: e.write_policy.map(map_vfs_write_policy),
                creator_user_hex: e.creator_user_hex,
            })
            .collect())
    })
    .await
}

pub async fn vfs_read_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs read path", &e))?;
        ns.read(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read", &e))
    })
    .await
}

pub async fn vfs_write_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs write path", &e))?;
        ns.write(&vfs_path, &data)
            .await
            .map_err(|e| ClientError::from_vfs("vfs write", &e))
    })
    .await
}

pub async fn vfs_write_with_policy_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    write_policy: VfsWritePolicy,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write_with_policy pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path = VfsPath::parse(&path)
            .map_err(|e| ClientError::from_vfs("vfs write_with_policy path", &e))?;
        let _ = ns
            .write_with_policy(&vfs_path, &data, from_model_write_policy(write_policy))
            .await
            .map_err(|e| ClientError::from_vfs("vfs write_with_policy", &e))?;
        Ok(())
    })
    .await
}

pub async fn vfs_mkdir_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    write_policy: Option<VfsWritePolicy>,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs mkdir pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs mkdir path", &e))?;
        match write_policy {
            Some(policy) => ns
                .mkdir_with_policy(&vfs_path, from_model_write_policy(policy))
                .await
                .map_err(|e| ClientError::from_vfs("vfs mkdir", &e)),
            None => ns
                .mkdir(&vfs_path)
                .await
                .map_err(|e| ClientError::from_vfs("vfs mkdir", &e)),
        }
    })
    .await
}

pub async fn vfs_remove_scoped(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs remove pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs remove path", &e))?;
        ns.remove(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs remove", &e))
    })
    .await
}

pub async fn vfs_rename_scoped(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
    shell_scoped: bool,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs rename pid", &e))?;
        let ns = resolve_proc_namespace(&proc_ref, shell_scoped)?;
        let from_path =
            VfsPath::parse(&from).map_err(|e| ClientError::from_vfs("vfs rename from", &e))?;
        let to_path =
            VfsPath::parse(&to).map_err(|e| ClientError::from_vfs("vfs rename to", &e))?;
        ns.rename(&from_path, &to_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs rename", &e))
    })
    .await
}

pub async fn vfs_open(
    node_id: u64,
    pid: u64,
    path: String,
    writable: bool,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs open pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs open path", &e))?;
        proc_ref
            .vfs_open_handle(&vfs_path, writable)
            .await
            .map_err(|e| ClientError::from_vfs("vfs open", &e))
    })
    .await
}

pub async fn vfs_read_range(
    node_id: u64,
    pid: u64,
    handle_id: u64,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read range pid", &e))?;
        let chunk = proc_ref
            .vfs_read_handle_range(handle_id, offset, len)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read range", &e))?;
        let total_size = chunk.total_size();
        let eof = chunk.eof();
        Ok(VfsReadChunkInfo {
            data: chunk.into_data(),
            total_size,
            eof,
        })
    })
    .await
}

pub async fn vfs_write_cas(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    expected_version_hex: Option<String>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write cas pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs write cas path", &e))?;
        proc_ref
            .vfs_write_cas(&vfs_path, &data, expected_version_hex.as_deref())
            .await
            .map_err(|e| ClientError::from_vfs("vfs write cas", &e))
    })
    .await
}

pub async fn vfs_begin_write(
    node_id: u64,
    pid: u64,
    path: String,
    expected_version_hex: Option<String>,
    total_size: Option<u64>,
) -> Result<VfsWriteSessionInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs begin_write pid", &e))?;
        streaming.ensure_pid_quota(pid)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs begin_write path", &e))?;
        let target = proc_ref
            .begin_streaming_write(&vfs_path, expected_version_hex.as_deref())
            .await
            .map_err(|e| ClientError::from_vfs("vfs begin_write", &e))?;
        let session_id = streaming.mint_id(&fabric, "vfsw");
        let rollback_sid = target.session_id();
        if let Err(err) = streaming.insert_vfs_write(
            session_id.clone(),
            node_id,
            pid,
            VfsWriteSession {
                expected_total_size: total_size,
                received_bytes: 0,
                last_activity_ms: now_ms,
                target,
            },
        ) {
            if let Some(sid) = rollback_sid {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "rollback streaming blob write on session insert failure"
                )]
                let _ = fabric.abort_blob_write(sid).await;
            }
            return Err(err);
        }
        Ok(VfsWriteSessionInfo {
            session_id,
            max_chunk_bytes: STREAMING_MAX_CHUNK_BYTES,
            chunk_bytes_hint: STREAMING_CHUNK_BYTES_HINT,
        })
    })
    .await
}

pub async fn vfs_write_chunk(
    node_id: u64,
    pid: u64,
    session_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<VfsWriteChunkAckInfo, ClientError> {
    run_on_runtime(async move {
        if data.is_empty() || (data.len() as u64) > STREAMING_MAX_CHUNK_BYTES {
            return Err(ClientError::invalid_input(format!(
                "chunk length must be between 1 and {STREAMING_MAX_CHUNK_BYTES} bytes"
            )));
        }
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write_chunk pid", &e))?;
        let entry = streaming.get_vfs_write(node_id, pid, &session_id)?;
        let mut guard = entry.lock().await;
        let session = guard.as_mut().ok_or_else(|| {
            ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
        })?;
        if let Err(err) = proc_ref.verify_streaming_epoch(session.target.mount_revocation_epoch()) {
            let stale = guard.take();
            streaming.remove_vfs_write_entry(&session_id);
            drop(guard);
            if let Some(s) = stale {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "abort invalidated streaming write after mount epoch change"
                )]
                let _ = s.target.abort().await;
            }
            return Err(ClientError::from_vfs("vfs write_chunk epoch", &err));
        }
        if offset != session.received_bytes {
            return Err(ClientError::invalid_input(format!(
                "offset mismatch: expected {}, got {offset}",
                session.received_bytes
            )));
        }
        let Some(next_total) = session.received_bytes.checked_add(data.len() as u64) else {
            return Err(ClientError::invalid_input("write offset overflow"));
        };
        if session
            .expected_total_size
            .is_some_and(|exp| next_total > exp)
        {
            return Err(ClientError::invalid_input(
                "chunk exceeds declared total_size",
            ));
        }
        session
            .target
            .write_chunk(offset, &data, MAX_NON_SPACE_BUFFERED_WRITE_BYTES)
            .await
            .map_err(|e| ClientError::from_vfs("vfs write_chunk", &e))?;
        session.received_bytes = next_total;
        session.last_activity_ms = now_ms;
        Ok(VfsWriteChunkAckInfo {
            session_id,
            received_bytes: session.received_bytes,
        })
    })
    .await
}

pub async fn vfs_commit_write(
    node_id: u64,
    pid: u64,
    session_id: String,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs commit_write pid", &e))?;
        let entry = streaming.get_vfs_write(node_id, pid, &session_id)?;
        let session = {
            let mut guard = entry.lock().await;
            let session_ref = guard.as_ref().ok_or_else(|| {
                ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
            })?;
            if let Err(err) =
                proc_ref.verify_streaming_epoch(session_ref.target.mount_revocation_epoch())
            {
                let stale = guard.take();
                streaming.remove_vfs_write_entry(&session_id);
                drop(guard);
                if let Some(s) = stale {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "abort invalidated streaming write after mount epoch change"
                    )]
                    let _ = s.target.abort().await;
                }
                return Err(ClientError::from_vfs("vfs commit_write epoch", &err));
            }
            if let Some(exp) = session_ref.expected_total_size
                && session_ref.received_bytes != exp
            {
                return Err(ClientError::invalid_input(format!(
                    "expected {exp} bytes, received {}",
                    session_ref.received_bytes
                )));
            }
            let taken = guard.take().ok_or_else(|| {
                ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
            })?;
            streaming.remove_vfs_write_entry(&session_id);
            taken
        };
        session
            .target
            .commit(&proc_ref)
            .await
            .map_err(|e| ClientError::from_vfs("vfs commit_write", &e))
    })
    .await
}

pub async fn vfs_abort_write(
    node_id: u64,
    pid: u64,
    session_id: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, streaming) = get_node_streaming(node_id)?;
        let entry = streaming.take_vfs_write(node_id, pid, &session_id)?;
        let Some(session) = entry.lock().await.take() else {
            return Ok(());
        };
        session
            .target
            .abort()
            .await
            .map_err(|e| ClientError::from_vfs("vfs abort_write", &e))
    })
    .await
}

pub async fn vfs_close(node_id: u64, pid: u64, handle_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs close pid", &e))?;
        proc_ref
            .vfs_close_handle(handle_id)
            .map_err(|e| ClientError::from_vfs("vfs close", &e))
    })
    .await
}

pub async fn vfs_read_tips(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsFileTipInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read tips pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs read tips path", &e))?;
        let tips = proc_ref
            .read_tips(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read tips", &e))?;
        Ok(tips
            .into_iter()
            .map(|t| VfsFileTipInfo {
                version_hex: t.version_hex,
                size: t.size,
            })
            .collect())
    })
    .await
}

pub async fn vfs_read_version(
    node_id: u64,
    pid: u64,
    path: String,
    version_hex: String,
) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read version pid", &e))?;
        let vfs_path = VfsPath::parse(&path)
            .map_err(|e| ClientError::from_vfs("vfs read version path", &e))?;
        proc_ref
            .read_version(&vfs_path, &version_hex)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read version", &e))
    })
    .await
}

pub async fn vfs_merge_write(
    node_id: u64,
    pid: u64,
    path: String,
    parent_version_hexes: Vec<String>,
    data: Vec<u8>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs merge write pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs merge write path", &e))?;
        proc_ref
            .merge_write(&vfs_path, &parent_version_hexes, &data)
            .await
            .map_err(|e| ClientError::from_vfs("vfs merge write", &e))
    })
    .await
}

pub async fn vfs_list_mounts(node_id: u64, pid: u64) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs mounts pid", &e))?;
        let mounts = proc_ref
            .namespace
            .mounts()
            .map_err(|e| ClientError::from_vfs("vfs mounts", &e))?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn vfs_file_history(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FileVersionInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs history pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs history path", &e))?;
        let versions = proc_ref
            .file_history(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs history", &e))?;
        Ok(versions
            .into_iter()
            .map(|v| FileVersionInfo {
                version_hex: v.version_hex,
                author_user_hex: v.author_user_hex,
                author_device_hex: v.author_device_hex,
                total_length: v.total_length,
                parent_count: v.parent_count,
            })
            .collect())
    })
    .await
}

pub async fn vfs_create_log(
    node_id: u64,
    pid: u64,
    path: String,
    flags: u8,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs create_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs create_log path", &e))?;
        let log_flags = VfsLogFlags::from_bits(flags)
            .map_err(|e| ClientError::from_vfs("vfs create_log flags", &e))?;
        proc_ref
            .vfs_create_log(&vfs_path, log_flags)
            .await
            .map_err(|e| ClientError::from_vfs("vfs create_log", &e))
    })
    .await
}

pub async fn vfs_append_log(
    node_id: u64,
    pid: u64,
    path: String,
    body: Vec<u8>,
) -> Result<VfsLogEventInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs append_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs append_log path", &e))?;
        let ev = proc_ref
            .vfs_append_log(&vfs_path, &body)
            .await
            .map_err(|e| ClientError::from_vfs("vfs append_log", &e))?;
        Ok(map_log_event(ev))
    })
    .await
}

pub async fn vfs_mutate_log(
    node_id: u64,
    pid: u64,
    path: String,
    owner_hex: String,
    nonce_hex: String,
    parent_record_hexes: Vec<String>,
    op: VfsLogMutationOpInfo,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs mutate_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs mutate_log path", &e))?;
        let core_op = match op {
            VfsLogMutationOpInfo::Edit(bytes) => VfsLogMutationOp::Edit(bytes),
            VfsLogMutationOpInfo::Redact => VfsLogMutationOp::Redact,
        };
        proc_ref
            .vfs_mutate_log(
                &vfs_path,
                &owner_hex,
                &nonce_hex,
                &parent_record_hexes,
                core_op,
            )
            .await
            .map_err(|e| ClientError::from_vfs("vfs mutate_log", &e))
    })
    .await
}

pub async fn vfs_read_log(
    node_id: u64,
    pid: u64,
    path: String,
    cursor: Option<String>,
    limit: u32,
    direction: VfsLogReadDirectionKind,
) -> Result<VfsLogReadPageInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs read_log path", &e))?;
        let core_dir = match direction {
            VfsLogReadDirectionKind::Forward => VfsLogReadDirection::Forward,
            VfsLogReadDirectionKind::Backward => VfsLogReadDirection::Backward,
        };
        let page = proc_ref
            .vfs_read_log(&vfs_path, cursor.as_deref(), limit, core_dir)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read_log", &e))?;
        Ok(VfsLogReadPageInfo {
            events: page.events.into_iter().map(map_log_event).collect(),
            next_cursor: page.next_cursor,
        })
    })
    .await
}

pub async fn sys_inspect_host_asset_source(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    path: String,
) -> Result<HostAssetSourceInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        host_assets::inspect_host_asset_source(&pm, caller_pid, &slot, &path).await
    })
    .await
}

pub async fn sys_commit_host_asset_from_vfs(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    path: String,
    expected_source_pin: String,
) -> Result<HostAssetInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        host_assets::commit_host_asset_from_vfs(
            &fabric,
            &pm,
            caller_pid,
            &slot,
            &path,
            &expected_source_pin,
        )
        .await
    })
    .await
}

pub async fn host_set_asset_bytes(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<HostAssetInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        host_assets::set_host_asset_bytes(&fabric, &pm, caller_pid, &slot, &file_name, &bytes).await
    })
    .await
}

pub async fn host_clear_asset(
    node_id: u64,
    caller_pid: u64,
    slot: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        host_assets::clear_host_asset(&fabric, &pm, caller_pid, &slot).await
    })
    .await
}

pub async fn host_get_asset_meta(
    node_id: u64,
    caller_pid: u64,
    slot: String,
) -> Result<Option<HostAssetInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        host_assets::get_host_asset_meta(&fabric, &pm, caller_pid, &slot).await
    })
    .await
}

pub async fn host_read_asset_range(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        host_assets::read_host_asset_range(&fabric, &pm, caller_pid, &slot, offset, len).await
    })
    .await
}

fn map_image_bounds(bounds: Option<SafeImageBoundsInfo>) -> SafeImageBounds {
    match bounds {
        Some(b) => SafeImageBounds {
            max_bytes: b.max_bytes,
            max_width: b.max_width,
            max_height: b.max_height,
            max_frames: b.max_frames,
            max_total_pixels: b.max_total_pixels,
        }
        .clamped(),
        None => SafeImageBounds::AVATAR_DEFAULT,
    }
}

fn map_safe_raster(img: SafeRasterImage) -> SafeRasterImageInfo {
    SafeRasterImageInfo {
        bytes: img.bytes,
        mime: img.mime.as_str().to_owned(),
        digest: img.digest.to_canonical_string(),
        width: img.width,
        height: img.height,
        size_bytes: img.size_bytes,
        frames: img.frames,
        animated: img.animated,
        creator_user_hex: img.creator_user_hex,
    }
}

pub async fn media_sanitize_raster(
    bytes: Vec<u8>,
    bounds: Option<SafeImageBoundsInfo>,
) -> Result<SafeRasterImageInfo, ClientError> {
    let img = media::sanitize_raster(&bytes, map_image_bounds(bounds))?;
    Ok(map_safe_raster(img))
}

pub async fn media_read_safe_image(
    node_id: u64,
    caller_pid: u64,
    path: String,
    bounds: Option<SafeImageBoundsInfo>,
) -> Result<SafeRasterImageInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let img = media::read_safe_image(&pm, caller_pid, &path, map_image_bounds(bounds)).await?;
        Ok(map_safe_raster(img))
    })
    .await
}
