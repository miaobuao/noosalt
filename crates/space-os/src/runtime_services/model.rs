use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

use super::error::ClientError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockState {
    Locked,
    Unlocked,
}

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
pub enum EntryKind {
    Directory,
    File,
    AppendLog,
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
pub struct PreparedRecoveryCard {
    pub user_hex: String,
    pub card_id_hex: String,
    pub card_bytes: Vec<u8>,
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

/// Security portal action groups enforced under `intent:security`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityActionGroupKind {
    SpaceLifecycle,
    AccountAndDevice,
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
pub struct InvitationCreated {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub bundle_hex: String,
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
pub enum GrantAudienceInfo {
    Targeted { user_hex: String },
    Open { max_uses: Option<NonZeroU32> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantLifecycleKind {
    Active,
    Revoked,
    Exhausted,
    Expired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceGrantInfo {
    pub grant_id_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub issuer_hex: String,
    pub role: GrantableRoleKind,
    pub include_history: bool,
    pub audience: GrantAudienceInfo,
    pub expires_at_unix_secs: Option<NonZeroU64>,
    pub uses: u32,
    pub lifecycle: GrantLifecycleKind,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceConnectionInfo {
    pub connection_id: String,
    pub service_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryAttachment {
    pub key: String,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceCallResponse {
    pub result_json: String,
    pub binary: Option<BinaryAttachment>,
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
    BuiltIn,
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
    pub built_in: bool,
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
pub struct ProcessSummaryInfo {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKindInfo,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: BTreeMap<String, String>,
    pub space_hex: String,
    pub built_in: bool,
    pub active_target: Option<OpenTargetInfo>,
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
    pub built_in: bool,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingEntryInfo {
    pub scope: BindingScopeKind,
    pub match_kind: BindingMatchKindInfo,
    pub key: String,
    pub target_package_id: String,
    pub target_source_space_hex: Option<String>,
    pub target_unit_id: Option<String>,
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
    pub built_in: bool,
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
pub struct ApprovedHttpHostInfo {
    pub actor_hex: String,
    pub context_domain_hex: String,
    pub package_ref_key: String,
    pub unit_id: String,
    pub host: String,
    pub port: u16,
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
pub struct PackageInstallOutcomeInfo {
    pub summary: PackageSummaryInfo,
    pub killed_pids: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUpdateOutcomeInfo {
    pub reapproval_required: bool,
    pub summary: PackageSummaryInfo,
    pub killed_pids: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUninstallOutcomeInfo {
    pub removed: bool,
    pub killed_pids: Vec<u64>,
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

pub const MIN_DOCK_OPACITY_PCT: u8 = 0;
pub const MAX_DOCK_OPACITY_PCT: u8 = 100;
pub const DEFAULT_DOCK_OPACITY_PCT: u8 = 84;

pub const MAX_DOCK_BLUR_PX: u8 = 40;
pub const DEFAULT_DOCK_BLUR_PX: u8 = 20;

pub const MIN_WINDOW_OPACITY_PCT: u8 = 20;
pub const MAX_WINDOW_OPACITY_PCT: u8 = 100;
pub const DEFAULT_WINDOW_OPACITY_PCT: u8 = 100;

pub const MAX_WINDOW_BLUR_PX: u8 = 40;
pub const DEFAULT_WINDOW_BLUR_PX: u8 = 20;

pub const MAX_WALLPAPER_DIM_PCT: u8 = 60;
pub const DEFAULT_WALLPAPER_DIM_PCT: u8 = 0;

/// Inclusive range-checked `u8` value (`MIN <= value <= MAX`), making out-of-range preference
/// values unrepresentable across CBOR decoding, runtime updates, and IPC conversion.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BoundedU8<const MIN: u8, const MAX: u8>(u8);

impl<const MIN: u8, const MAX: u8> BoundedU8<MIN, MAX> {
    pub const fn new_const(value: u8) -> Self {
        assert!(MIN <= MAX, "BoundedU8 requires MIN <= MAX");
        assert!(value >= MIN && value <= MAX, "BoundedU8 value out of range");
        Self(value)
    }

    pub fn try_new(value: u8, field_name: &str) -> Result<Self, ClientError> {
        if (MIN..=MAX).contains(&value) {
            Ok(Self(value))
        } else {
            Err(ClientError::invalid_input(format!(
                "{field_name} must be between {MIN} and {MAX}"
            )))
        }
    }

    pub const fn get(self) -> u8 {
        self.0
    }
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
pub type DockOpacityPct = BoundedU8<MIN_DOCK_OPACITY_PCT, MAX_DOCK_OPACITY_PCT>;
pub type DockBlurPx = BoundedU8<0, MAX_DOCK_BLUR_PX>;
pub type WindowOpacityPct = BoundedU8<MIN_WINDOW_OPACITY_PCT, MAX_WINDOW_OPACITY_PCT>;
pub type WindowBlurPx = BoundedU8<0, MAX_WINDOW_BLUR_PX>;
pub type WallpaperDimPct = BoundedU8<0, MAX_WALLPAPER_DIM_PCT>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientUiScaleMode {
    #[default]
    Auto,
    Manual,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WallpaperFit {
    #[default]
    Cover,
    Contain,
    Center,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientPreferences {
    pub theme_mode: ClientThemeMode,
    pub locale: ClientLocale,
    pub ui_scale_mode: ClientUiScaleMode,
    pub ui_scale_pct: UiScalePct,
    pub dock_opacity_pct: DockOpacityPct,
    pub dock_blur_px: DockBlurPx,
    pub window_opacity_pct: WindowOpacityPct,
    pub window_blur_px: WindowBlurPx,
    pub wallpaper_fit: WallpaperFit,
    pub wallpaper_dim_pct: WallpaperDimPct,
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            theme_mode: ClientThemeMode::default(),
            locale: ClientLocale::default(),
            ui_scale_mode: ClientUiScaleMode::Auto,
            ui_scale_pct: UiScalePct::new_const(DEFAULT_UI_SCALE_PCT),
            dock_opacity_pct: DockOpacityPct::new_const(DEFAULT_DOCK_OPACITY_PCT),
            dock_blur_px: DockBlurPx::new_const(DEFAULT_DOCK_BLUR_PX),
            window_opacity_pct: WindowOpacityPct::new_const(DEFAULT_WINDOW_OPACITY_PCT),
            window_blur_px: WindowBlurPx::new_const(DEFAULT_WINDOW_BLUR_PX),
            wallpaper_fit: WallpaperFit::default(),
            wallpaper_dim_pct: WallpaperDimPct::new_const(DEFAULT_WALLPAPER_DIM_PCT),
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafeImageBoundsInfo {
    pub max_bytes: u64,
    pub max_width: u32,
    pub max_height: u32,
    pub max_frames: u32,
    pub max_total_pixels: u64,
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
