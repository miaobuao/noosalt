use std::collections::BTreeMap;
use std::num::NonZeroU64;

use super::error::ClientError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeIdentityState {
    Uninitialized,
    Locked,
    Unlocked {
        user_hex: String,
        device_hex: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberRole {
    Owner,
    Manager,
    Editor,
    Viewer,
}

/// Non-owner role that can be granted via invitations, grants, or role changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantableRoleKind {
    Manager,
    Editor,
    Viewer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolleePairingPhaseKind {
    ApproverVerified,
    Enrolled,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationPhaseKind {
    Admitted,
    PendingHost,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchEventKind {
    HostChanged,
    DomainConverged,
    SpaceChanged,
    ResourceUpdated,
    OutboxUpdated,
    PairingUpdated,
    InvitationUpdated,
    LocalRetired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainSyncPhaseKind {
    Idle,
    WaitingPeer,
    WaitingHost,
    Connecting,
    SyncingMetadata,
    SyncingBodies,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleKind {
    Pairing,
    Invitation,
    RecoveryAssist,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedEncryptedRecoveryCard {
    pub preparation_id: String,
    pub user_hex: String,
    pub card_id_hex: String,
    pub card_type: String,
    pub hint: Option<String>,
    pub card_bytes: Vec<u8>,
    pub card_armor: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCardPreview {
    pub card_type: String,
    pub user_hex: String,
    pub hint: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceStatusKind {
    ManagementHost,
    Active,
    Retired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfo {
    pub device_hex: String,
    pub endpoint_hex: String,
    pub is_local: bool,
    pub status: DeviceStatusKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementActionResult {
    pub control_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeInit {
    pub store_hex: String,
    pub user_hex: String,
    pub device_hex: String,
    pub endpoint_hex: String,
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatus {
    pub node_id: u64,
    pub store_hex: String,
    pub identity: NodeIdentityState,
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
}

/// Category tag for an individual large file entry in the local storage overview.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageItemCategory {
    File,
    AppData,
}

/// Metadata-only descriptor for one of the largest items stored locally.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LargeFileInfo {
    pub space_hex: String,
    pub space_name: String,
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub category: StorageItemCategory,
}

/// Per-Space local storage usage summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceStorageInfo {
    pub space_hex: String,
    pub name: String,
    pub is_personal: bool,
    pub can_remove: bool,
    pub icon_data_url: Option<String>,
    pub total_bytes: u64,
    pub files_bytes: u64,
    pub app_data_bytes: u64,
    pub other_bytes: u64,
    pub largest_files: Vec<LargeFileInfo>,
}

/// Complete local device storage overview aggregated across Spaces and substrate accounting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageOverview {
    pub total_used_bytes: u64,
    pub physical_blob_bytes: u64,
    pub quota_bytes: Option<u64>,
    pub available_disk_bytes: Option<u64>,
    pub files_bytes: u64,
    pub app_data_bytes: u64,
    pub history_bytes: u64,
    pub reclaimable_bytes: u64,
    pub other_bytes: u64,
    pub reclaimable_chunk_count: u64,
    pub reclaim_blocked_pending_sync: bool,
    pub truncated: bool,
    pub large_file_threshold_bytes: u64,
    pub spaces: Vec<SpaceStorageInfo>,
    pub largest_files: Vec<LargeFileInfo>,
}

/// Summary returned after an explicit local cache reclamation sweep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageReclaimResult {
    pub freed_bytes: u64,
    pub freed_chunks: u64,
    pub remaining_physical_bytes: u64,
    pub aborted_pending_deps: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceInfo {
    pub space_hex: String,
    pub domain_hex: String,
    pub root_resource_hex: String,
    pub name: String,
    pub owner_hex: String,
    pub role: Option<MemberRole>,
    pub member_count: u64,
    pub crypto_ready: bool,
    pub is_personal: bool,
    pub icon_data_url: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberAvatarInfo {
    pub digest: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub frames: u32,
    pub animated: bool,
    pub file_name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberInfo {
    pub user_hex: String,
    pub role: MemberRole,
    pub display_name: Option<String>,
    pub profile_name: Option<String>,
    pub local_alias: Option<String>,
    pub avatar: Option<MemberAvatarInfo>,
    pub has_space_name_override: bool,
    pub has_space_avatar_override: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelfProfileInfo {
    pub default_display_name: Option<String>,
    pub default_avatar: Option<MemberAvatarInfo>,
    pub space_display_name: Option<String>,
    pub space_avatar: Option<MemberAvatarInfo>,
    pub has_space_name_override: bool,
    pub has_space_avatar_override: bool,
}

/// Explicit three-state text field patch so callers distinguish "leave unchanged",
/// "set value", and "clear / reset to default".
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileTextUpdate {
    Keep,
    Set(String),
    Clear,
}

/// Explicit three-state avatar patch so callers distinguish "leave unchanged",
/// "upload new raster bytes", and "clear / reset to default".
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileAvatarUpdate {
    Keep,
    SetBytes(Vec<u8>),
    Clear,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersionInfo {
    pub version_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub total_length: u64,
    pub parent_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingOfferInfo {
    pub ceremony_hex: String,
    pub bundle_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolleePairingInfo {
    pub ceremony_hex: String,
    pub phase: EnrolleePairingPhaseKind,
    pub user_hex: String,
    pub device_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingCandidateInfo {
    pub user_hex: String,
    pub device_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApproverPairingStateInfo {
    Offered,
    Verified {
        candidate: PairingCandidateInfo,
    },
    Approved {
        candidate: PairingCandidateInfo,
    },
    Rejected {
        candidate: Option<PairingCandidateInfo>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproverPairingInfo {
    pub ceremony_hex: String,
    pub state: ApproverPairingStateInfo,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationClaimed {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub phase: InvitationPhaseKind,
    pub hint_space_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingInvitationInfo {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub hint_space_name: Option<String>,
    pub role: GrantableRoleKind,
    pub include_history: bool,
    pub phase: InvitationPhaseKind,
    pub expires_at_unix_secs: Option<NonZeroU64>,
    pub inviter_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSyncProgressInfo {
    pub domain_hex: String,
    pub phase: DomainSyncPhaseKind,
    pub meta_done: u64,
    pub meta_total: u64,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchEvent {
    pub cursor: u64,
    pub kind: WatchEventKind,
    pub domain_hex: Option<String>,
    pub space_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceEndpointKind {
    Kernel,
    Userland,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceTargetInput {
    Contract {
        contract: String,
        space_hex: Option<String>,
    },
    Instance {
        instance_id: String,
        contract: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundHandleScopeKind {
    Call,
    Connection,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceHandleAttachmentInput {
    pub path: String,
    pub writable: bool,
    pub scope: InboundHandleScopeKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceCallerIdentity {
    pub pid: u64,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub package_ref_key: String,
    pub unit_id: String,
    pub context_domain_hex: String,
    pub instance_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceInstanceInfo {
    pub instance_id: String,
    pub pid: u64,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub unit_id: String,
    pub unit_kind: UnitKindInfo,
    pub context_domain_hex: String,
    pub contracts: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceProviderCandidateInfo {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub package_ref_key: String,
    pub unit_id: String,
    pub unit_kind: UnitKindInfo,
    pub name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub is_bound: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceFrameInput {
    CallChunk {
        call_id: String,
        data_json: String,
        binary_payload: Option<Vec<u8>>,
    },
    CallReply {
        call_id: String,
        data_json: String,
        binary_payload: Option<Vec<u8>>,
        handles: Vec<ServiceHandleAttachmentInput>,
    },
    CallError {
        call_id: String,
        error_code: super::error::ClientErrorCode,
        message: String,
    },
    CallCancel {
        call_id: String,
    },
    Emit {
        event_name: String,
        data_json: String,
        binary_payload: Option<Vec<u8>>,
    },
    Ack {
        frame_count: u32,
        byte_count: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceBusDirective {
    EnsureProviderUnit {
        request_id: String,
        contract: String,
        app_id: String,
        source_space_hex: Option<String>,
        unit_id: String,
        unit_kind: UnitKindInfo,
        target_space_hex: Option<String>,
        caller_pid: u64,
        caller_is_gui: bool,
    },
    TerminateIdleWorker {
        pid: u64,
        reason: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceConnectionInfo {
    pub connection_id: String,
    pub service_id: String,
    pub endpoint_kind: ServiceEndpointKind,
    pub provider_pid: Option<u64>,
    pub provider_app_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryAttachment {
    pub key: String,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingHostApprovalPrompt {
    pub approval_id: String,
    pub contract: String,
    pub operation: String,
    pub details_json: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceCallResponse {
    pub result_json: String,
    pub binary: Option<BinaryAttachment>,
    pub pending_approval: Option<PendingHostApprovalPrompt>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceEvent {
    pub pid: u64,
    pub connection_id: String,
    pub service_id: String,
    pub event_json: String,
    pub binary_payload: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchBatch {
    pub events: Vec<WatchEvent>,
    pub service_events: Vec<ServiceEvent>,
    pub service_directives: Vec<ServiceBusDirective>,
    pub next_cursor: u64,
    pub lagged: bool,
    pub fault: Option<ClientError>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundlePreview {
    pub kind: BundleKind,
    pub id_hex: String,
    pub user_hex: Option<String>,
    pub addrs: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsNodeKind {
    File,
    Directory,
    AppendLog,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsLogReadDirectionKind {
    Forward,
    Backward,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VfsLogMutationOpInfo {
    Edit(Vec<u8>),
    Redact,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VfsLogEventContentInfo {
    Active(Vec<u8>),
    Redacted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsLogEventInfo {
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub subkey_id_hex: String,
    pub author_user_hex: String,
    pub storage_epoch: u64,
    pub latest_causal_height: u64,
    pub latest_record_hex: String,
    pub active_record_hexes: Vec<String>,
    pub content: VfsLogEventContentInfo,
}

impl VfsLogEventInfo {
    pub fn body(&self) -> Option<&[u8]> {
        match &self.content {
            VfsLogEventContentInfo::Active(bytes) => Some(bytes.as_slice()),
            VfsLogEventContentInfo::Redacted => None,
        }
    }

    pub const fn is_redacted(&self) -> bool {
        matches!(self.content, VfsLogEventContentInfo::Redacted)
    }

    pub fn has_conflict(&self) -> bool {
        !self.is_redacted() && self.active_record_hexes.len() > 1
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsLogReadPageInfo {
    pub events: Vec<VfsLogEventInfo>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsWritePolicy {
    ManagersOnly,
    AuthorOnly,
    DomainEditors,
    Group([u8; 32]),
}

impl VfsWritePolicy {
    pub fn format_group_hex(group: &[u8; 32]) -> String {
        space_vfs::VfsWritePolicy::format_group_hex(group)
    }

    pub fn parse_group_hex(hex: &str) -> Option<[u8; 32]> {
        space_vfs::VfsWritePolicy::parse_group_hex(hex)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsStatInfo {
    pub path: String,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    pub write_policy: Option<VfsWritePolicy>,
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsDirEntryInfo {
    pub name: String,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    pub write_policy: Option<VfsWritePolicy>,
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsMountInfo {
    pub mount_point: String,
    pub readonly: bool,
    pub source: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppMountSpec {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetKindInfo {
    SessionGraphical,
    SessionRescue,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchedInstanceResultInfo {
    pub launched: Option<LaunchedProcessInfo>,
    pub event_json: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchTypeKind {
    Singleton,
    Specified,
    Multiton,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainKindInfo {
    Space,
    Home,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessKindInfo {
    Gui,
    Service,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitKindInfo {
    Surface,
    Service,
    Oneshot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitActivationInfo {
    Manual,
    OnDemand,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitSummaryInfo {
    pub id: String,
    pub kind: UnitKindInfo,
    pub activation: UnitActivationInfo,
    pub launch_type: LaunchTypeKind,
    pub exported: bool,
    pub provides: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageInstallStatusKind {
    NotInstalled,
    Installed,
    UpdateAvailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileHandlerInfo {
    pub id: String,
    pub actions: Vec<String>,
    pub mime_types: Vec<String>,
    pub extensions: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpecInfo {
    pub id: String,
    pub entry: String,
    pub triggers: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PackageAvailabilityKind {
    Global,
    #[default]
    SpaceScoped,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSummaryInfo {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: BTreeMap<String, String>,
    pub version: String,
    pub entry: String,
    pub icon_data_url: Option<String>,
    pub scope: DomainKindInfo,
    pub description: Option<BTreeMap<String, String>>,
    pub ui_kit: bool,
    pub launch_type: LaunchTypeKind,
    pub availability: PackageAvailabilityKind,
    pub source_path: String,
    pub install_status: PackageInstallStatusKind,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: Option<String>,
    pub permission_set_hash_hex: Option<String>,
    pub http_hosts: Vec<String>,
    pub requested_mounts: Vec<AppMountSpec>,
    pub approved_mounts: Vec<AppMountSpec>,
    pub mount_reasons: BTreeMap<String, BTreeMap<String, String>>,
    pub requested_capabilities: Vec<String>,
    pub approved_capabilities: Vec<String>,
    pub capability_reasons: BTreeMap<String, BTreeMap<String, String>>,
    pub file_handlers: Vec<FileHandlerInfo>,
    pub services: Vec<ServiceSpecInfo>,
    pub provides: Vec<String>,
    pub units: Vec<UnitSummaryInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenTargetInfo {
    pub handle_id: String,
    pub path: String,
    pub display_path: String,
    pub name: String,
    pub mime: String,
    pub action: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppBundleFileInfo {
    pub path: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchedProcessInfo {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKindInfo,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub scope: DomainKindInfo,
    pub ui_kit: bool,
    pub launch_type: LaunchTypeKind,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub app_files: Vec<AppBundleFileInfo>,
    pub mounts: Vec<VfsMountInfo>,
    pub capabilities: Vec<String>,
    pub http_hosts: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingScopeKind {
    Global,
    Space,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingMatchKindInfo {
    Contract,
    Extension,
    MimeExact,
    MimeFamily,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SaveBindingSpec {
    pub scope: BindingScopeKind,
    pub match_kind: BindingMatchKindInfo,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenHandlerMatchTierKind {
    Exact,
    Family,
    Fallback,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenHandlerCandidateInfo {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub handler_id: String,
    pub tier: OpenHandlerMatchTierKind,
    pub match_reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HttpHostPolicyDecision {
    Allowed {
        is_explicit_loopback: bool,
    },
    RequiresApproval {
        host: String,
        port: u16,
        scheme: String,
    },
    Denied {
        reason: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageTargetInfo {
    pub app_id: String,
    pub source_space_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpenDecisionInfo {
    AutoLaunch(PackageTargetInfo),
    Choose,
    NoHandler,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveOpenPreferenceInfo {
    pub scope: BindingScopeKind,
    pub target: PackageTargetInfo,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenResolutionInfo {
    pub path: String,
    pub file_name: String,
    pub mime: String,
    pub extension: String,
    pub action: String,
    pub writable: bool,
    pub decision: OpenDecisionInfo,
    pub active_pref: Option<ActiveOpenPreferenceInfo>,
    pub candidates: Vec<OpenHandlerCandidateInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommittedOpenOutcome {
    ReusedExisting { pid: u64 },
    SpawnedNew(Box<LaunchedProcessInfo>),
}

impl CommittedOpenOutcome {
    pub fn pid(&self) -> u64 {
        match self {
            Self::ReusedExisting { pid } => *pid,
            Self::SpawnedNew(launched) => launched.pid,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedOpenInfo {
    pub outcome: CommittedOpenOutcome,
    pub target: OpenTargetInfo,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsReadChunkInfo {
    pub data: Vec<u8>,
    pub total_size: u64,
    pub eof: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsFileTipInfo {
    pub version_hex: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsWriteSessionInfo {
    pub session_id: String,
    pub max_chunk_bytes: u64,
    pub chunk_bytes_hint: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsWriteChunkAckInfo {
    pub session_id: String,
    pub received_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SaveAsStreamSessionInfo {
    pub session_id: String,
    pub max_chunk_bytes: u64,
    pub chunk_bytes_hint: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellExecInfo {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellPtyStatusInfo {
    Idle,
    Exited { exit_code: i32 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyOpenInfo {
    pub pty_id: u64,
    pub status: ShellPtyStatusInfo,
    pub output: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyPollInfo {
    pub status: ShellPtyStatusInfo,
    pub output: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellCommandRecordInfo {
    pub command: String,
    pub output: String,
    pub output_truncated: bool,
    pub exit_code: i32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientLocale {
    #[default]
    System,
    EnUs,
    ZhCn,
}

pub const MIN_UI_SCALE_PCT: u16 = 75;
pub const MAX_UI_SCALE_PCT: u16 = 160;
pub const DEFAULT_UI_SCALE_PCT: u16 = 100;

pub const MAX_SURFACE_PREF_ENTRIES: usize = 32;
pub const MAX_SURFACE_PREF_KEY_BYTES: usize = 64;
pub const MAX_SURFACE_PREF_VALUE_BYTES: usize = 128;

pub fn is_valid_surface_pref_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_SURFACE_PREF_KEY_BYTES
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_surface_prefs<I>(entries: I) -> Result<BTreeMap<String, String>, ClientError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut out = BTreeMap::new();
    for (key, value) in entries {
        if !is_valid_surface_pref_key(&key) {
            return Err(ClientError::invalid_input(format!(
                "invalid surface_prefs key '{key}'"
            )));
        }
        if value.len() > MAX_SURFACE_PREF_VALUE_BYTES {
            return Err(ClientError::invalid_input(format!(
                "surface_prefs value for '{key}' exceeds {MAX_SURFACE_PREF_VALUE_BYTES} bytes"
            )));
        }
        out.insert(key, value);
        if out.len() > MAX_SURFACE_PREF_ENTRIES {
            return Err(ClientError::invalid_input(format!(
                "surface_prefs exceeds maximum of {MAX_SURFACE_PREF_ENTRIES} entries"
            )));
        }
    }
    Ok(out)
}

/// Inclusive range-checked `u16` value (`MIN <= value <= MAX`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BoundedU16<const MIN: u16, const MAX: u16>(u16);

impl<const MIN: u16, const MAX: u16> BoundedU16<MIN, MAX> {
    pub const fn new_const(value: u16) -> Self {
        assert!(MIN <= MAX, "BoundedU16 requires MIN <= MAX");
        assert!(
            value >= MIN && value <= MAX,
            "BoundedU16 value out of range"
        );
        Self(value)
    }

    pub fn try_new(value: u16, field_name: &str) -> Result<Self, ClientError> {
        if (MIN..=MAX).contains(&value) {
            Ok(Self(value))
        } else {
            Err(ClientError::invalid_input(format!(
                "{field_name} must be between {MIN} and {MAX}"
            )))
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

pub type UiScalePct = BoundedU16<MIN_UI_SCALE_PCT, MAX_UI_SCALE_PCT>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientUiScaleMode {
    #[default]
    Auto,
    Manual,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostAssetMediaKind {
    Image,
    Video,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostAssetSourceInfo {
    pub slot: String,
    pub file_name: String,
    pub mime: String,
    pub kind: HostAssetMediaKind,
    pub size_bytes: u64,
    pub source_pin: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostAssetInfo {
    pub slot: String,
    pub revision: u64,
    pub file_name: String,
    pub mime: String,
    pub kind: HostAssetMediaKind,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientPreferences {
    pub theme_mode: ClientThemeMode,
    pub locale: ClientLocale,
    pub ui_scale_mode: ClientUiScaleMode,
    pub ui_scale_pct: UiScalePct,
    pub surface_prefs: BTreeMap<String, String>,
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            theme_mode: ClientThemeMode::default(),
            locale: ClientLocale::default(),
            ui_scale_mode: ClientUiScaleMode::Auto,
            ui_scale_pct: UiScalePct::new_const(DEFAULT_UI_SCALE_PCT),
            surface_prefs: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountIdentityInfo {
    pub user_hex: String,
    pub device_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountNodeState {
    Closed,
    Open { node_id: u64 },
    Failed { error: ClientError },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSessionInfo {
    pub account_id: String,
    pub label: Option<String>,
    pub identity: Option<AccountIdentityInfo>,
    pub node_state: AccountNodeState,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountsWorkspace {
    pub root_dir: String,
    pub active_account_id: String,
    pub accounts: Vec<AccountSessionInfo>,
    pub preferences: ClientPreferences,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafeRasterImageInfo {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub digest: String,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub frames: u32,
    pub animated: bool,
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PickedHandleInfo {
    pub handle_id: String,
    pub kind: String,
    pub path: String,
    pub display_name: String,
    pub writable: bool,
    pub persistent: bool,
    pub space_hex: Option<String>,
    pub size: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PickedHandleOutcomeInfo {
    pub handle: PickedHandleInfo,
    pub mounts: Vec<VfsMountInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PermissionTargetInput {
    Capability {
        key: String,
    },
    HttpEndpoint {
        scheme: String,
        host: String,
        port: u16,
    },
    Handle {
        handle_id: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionStateKind {
    Granted,
    Prompt,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionPersistenceKind {
    Session,
    Persistent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionDecisionKind {
    GrantSession,
    GrantPersistent,
    Prompt,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionQueryInfo {
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub handle: Option<PickedHandleInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionRequestOutcomeInfo {
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub approval_id: Option<String>,
    pub reason: Option<String>,
    pub handle: Option<PickedHandleInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionProcessUpdateInfo {
    pub pid: u64,
    pub mounts: Vec<VfsMountInfo>,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionCommitInfo {
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub handle: Option<PickedHandleInfo>,
    pub updates: Vec<PermissionProcessUpdateInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectGrantItemInfo {
    pub target: PermissionTargetInput,
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub handle: Option<PickedHandleInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectPermissionsInfo {
    pub actor_hex: String,
    pub context_domain_hex: String,
    pub package_ref_key: String,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub unit_id: String,
    pub app_name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub scope: DomainKindInfo,
    pub entries: Vec<SubjectGrantItemInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpacePickerEntryInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}
