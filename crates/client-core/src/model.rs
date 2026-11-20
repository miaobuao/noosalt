use crate::error::ClientError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockState {
    Locked,
    Locking,
    Unlocked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberRole {
    Owner,
    Manager,
    Editor,
    Viewer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    Directory,
    File,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApproverPairingPhaseKind {
    Offered,
    Challenged,
    Verified,
    Approved,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolleePairingPhaseKind {
    Initialized,
    ApproverVerified,
    Enrolled,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationPhaseKind {
    Imported,
    Admitted,
    PendingHost,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchEventKind {
    HostChanged,
    OperationUpdated,
    DomainConverged,
    SpaceChanged,
    ResourceUpdated,
    OutboxUpdated,
    PairingUpdated,
    InvitationUpdated,
    PeerSynced,
    LocalRetired,
    RealtimeDelta,
    RealtimePresence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleKind {
    Pairing,
    Invitation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedRecoveryCard {
    pub user_hex: String,
    pub card_id_hex: String,
    pub card_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeInit {
    pub store_hex: String,
    pub user_hex: String,
    pub device_hex: String,
    pub endpoint_hex: String,
    pub recovery_out: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatus {
    pub node_id: u64,
    pub store_hex: String,
    pub lock_state: LockState,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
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
    pub role: MemberRole,
    pub member_count: u64,
    pub crypto_ready: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberInfo {
    pub user_hex: String,
    pub role: MemberRole,
    pub is_owner: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntryInfo {
    pub entry_hex: String,
    pub name: String,
    pub kind: EntryKind,
    pub domain_hex: String,
    pub resource_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileSaved {
    pub domain_hex: String,
    pub resource_hex: String,
    pub version_hex: String,
    pub total_length: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileContent {
    pub domain_hex: String,
    pub resource_hex: String,
    pub version_hex: String,
    pub total_length: u64,
    pub bytes: Vec<u8>,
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
pub struct ApproverPairingInfo {
    pub ceremony_hex: String,
    pub phase: ApproverPairingPhaseKind,
    pub verified: bool,
    pub candidate_user_hex: Option<String>,
    pub candidate_device_hex: Option<String>,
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
pub struct WatchBatch {
    pub events: Vec<WatchEvent>,
    pub next_cursor: u64,
    pub lagged: bool,
    pub fault: Option<ClientError>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundlePreview {
    pub kind: BundleKind,
    pub id_hex: String,
    pub addrs: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsNodeKind {
    File,
    Directory,
    CrdtDoc,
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
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsDirEntryInfo {
    pub name: String,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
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
pub enum LaunchModeKind {
    SingleInstance,
    MultiInstance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessKindInfo {
    Gui,
    Service,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSummaryInfo {
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub entry: String,
    pub description: Option<String>,
    pub ui_kit: bool,
    pub launch_mode: LaunchModeKind,
    pub built_in: bool,
    pub overrides_built_in: bool,
    pub source_path: String,
    pub install_status: PackageInstallStatusKind,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: String,
    pub requested_mounts: Vec<AppMountSpec>,
    pub approved_mounts: Vec<AppMountSpec>,
    pub requested_capabilities: Vec<String>,
    pub approved_capabilities: Vec<String>,
    pub file_handlers: Vec<FileHandlerInfo>,
    pub services: Vec<ServiceSpecInfo>,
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
    pub name: String,
    pub space_hex: String,
    pub built_in: bool,
    pub active_target: Option<OpenTargetInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchedProcessInfo {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKindInfo,
    pub app_id: String,
    pub name: String,
    pub ui_kit: bool,
    pub launch_mode: LaunchModeKind,
    pub built_in: bool,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub mounts: Vec<VfsMountInfo>,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenPrefScopeKind {
    Global,
    Space,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenPrefMatchKindInfo {
    Extension,
    MimeExact,
    MimeFamily,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenPrefEntryInfo {
    pub scope: OpenPrefScopeKind,
    pub match_kind: OpenPrefMatchKindInfo,
    pub key: String,
    pub app_id: String,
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
    pub name: String,
    pub built_in: bool,
    pub handler_id: String,
    pub tier: OpenHandlerMatchTierKind,
    pub match_reason: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenDecisionKind {
    AutoLaunch,
    Choose,
    NoHandler,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenResolutionInfo {
    pub path: String,
    pub file_name: String,
    pub mime: String,
    pub extension: String,
    pub action: String,
    pub writable: bool,
    pub decision: OpenDecisionKind,
    pub auto_app_id: Option<String>,
    pub active_pref_scope: Option<OpenPrefScopeKind>,
    pub active_pref_app_id: Option<String>,
    pub candidates: Vec<OpenHandlerCandidateInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedOpenInfo {
    pub reused_existing: bool,
    pub launched: Option<LaunchedProcessInfo>,
    pub pid: u64,
    pub target: OpenTargetInfo,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageInstallOutcomeInfo {
    pub summary: PackageSummaryInfo,
    pub killed_pids: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUninstallOutcomeInfo {
    pub removed: bool,
    pub killed_pids: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrdtDocStateInfo {
    pub text: String,
    pub map_json: String,
    pub list_json: String,
    pub frontiers: Vec<String>,
    pub tips: Vec<String>,
    pub op_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrdtShallowExportInfo {
    pub dest_path: String,
    pub byte_len: u64,
    pub state: CrdtDocStateInfo,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellExecInfo {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: String,
}
