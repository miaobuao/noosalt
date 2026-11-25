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
    DomainSyncProgress,
    SpaceChanged,
    ResourceUpdated,
    OutboxUpdated,
    PairingUpdated,
    InvitationUpdated,
    PeerSynced,
    LocalRetired,
    RealtimeDelta,
    RealtimePresence,
    MemberChannelMessage,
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
pub enum GrantAudienceKind {
    Targeted,
    Open,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfo {
    pub device_hex: String,
    pub endpoint_hex: String,
    pub is_local: bool,
    pub is_management_host: bool,
    pub is_retired: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementActionResult {
    pub executed: bool,
    pub control_hex: Option<String>,
    pub operation_hex: Option<String>,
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
    pub is_personal: bool,
    pub icon_data_url: Option<String>,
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
    pub hint_space_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingInvitationInfo {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub hint_space_name: Option<String>,
    pub role: MemberRole,
    pub include_history: bool,
    pub phase: InvitationPhaseKind,
    pub expires_at_unix_secs: Option<u64>,
    pub inviter_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceGrantInfo {
    pub grant_id_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub issuer_hex: String,
    pub role: MemberRole,
    pub include_history: bool,
    pub audience_kind: GrantAudienceKind,
    pub target_user_hex: Option<String>,
    pub max_uses: Option<u32>,
    pub expires_at_unix_secs: Option<u64>,
    pub uses: u32,
    pub revoked: bool,
    pub expired: bool,
    pub exhausted: bool,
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
pub struct ServiceCallResponse {
    pub result_json: String,
    pub binary_payload: Option<Vec<u8>>,
    pub binary_key: Option<String>,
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
    CrdtDoc,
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
    SpaceGraphical,
    SpaceRescue,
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
pub enum UnitKindInfo {
    Surface,
    Service,
    Oneshot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitActivationInfo {
    Manual,
    OnDemand,
    Eager,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitSummaryInfo {
    pub id: String,
    pub kind: UnitKindInfo,
    pub activation: UnitActivationInfo,
    pub launch_mode: LaunchModeKind,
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
    pub name: String,
    pub version: String,
    pub entry: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
    pub description: Option<String>,
    pub ui_kit: bool,
    pub launch_mode: LaunchModeKind,
    pub built_in: bool,
    pub availability: PackageAvailabilityKind,
    pub source_path: String,
    pub install_status: PackageInstallStatusKind,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: Option<String>,
    pub requested_mounts: Vec<AppMountSpec>,
    pub approved_mounts: Vec<AppMountSpec>,
    pub requested_capabilities: Vec<String>,
    pub approved_capabilities: Vec<String>,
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
    pub name: String,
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
    pub name: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
    pub ui_kit: bool,
    pub launch_mode: LaunchModeKind,
    pub built_in: bool,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub app_files: Vec<AppBundleFileInfo>,
    pub mounts: Vec<VfsMountInfo>,
    pub capabilities: Vec<String>,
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
    pub name: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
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
    pub auto_source_space_hex: Option<String>,
    pub active_pref_scope: Option<BindingScopeKind>,
    pub active_pref_app_id: Option<String>,
    pub active_pref_source_space_hex: Option<String>,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellPtyStatusKind {
    Idle,
    Exited,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyOpenInfo {
    pub pty_id: u64,
    pub status: ShellPtyStatusKind,
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyPollInfo {
    pub status: ShellPtyStatusKind,
    pub exit_code: Option<i32>,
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientPreferences {
    pub theme_mode: ClientThemeMode,
    pub locale: ClientLocale,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSessionInfo {
    pub account_id: String,
    pub label: Option<String>,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
    pub node_id: Option<u64>,
    pub open_error_code: Option<crate::error::ClientErrorCode>,
    pub open_error: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountsWorkspace {
    pub root_dir: String,
    pub active_account_id: String,
    pub accounts: Vec<AccountSessionInfo>,
    pub preferences: ClientPreferences,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub enum ConversationKindDto {
    SpaceChannel,
    Dm,
    PrivateGroup,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ConversationDeliveryStatusDto {
    Pending,
    CustodianStored,
    Delivered,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationSummary {
    pub conversation_id: String,
    pub kind: ConversationKindDto,
    pub domain_hex: String,
    pub parent_space_hex: String,
    pub title: String,
    pub participant_user_hexes: Vec<String>,
    pub created_at_ms: u64,
    pub parent_access_blocked: bool,
    pub removed_participant_hexes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite_delivery_status: Option<ConversationDeliveryStatusDto>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationAttachmentRef {
    pub name: String,
    pub resource_hex: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationMessage {
    pub message_id: String,
    pub resource_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub body: String,
    pub sent_at_ms: u64,
    pub attachments: Vec<ConversationAttachmentRef>,
    pub delivery_status: ConversationDeliveryStatusDto,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePrivateConversationResult {
    pub conversation: ConversationSummary,
    pub invite_file_path: String,
    pub invite_delivery_status: ConversationDeliveryStatusDto,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendConversationMessageResult {
    pub message: ConversationMessage,
    pub deduplicated: bool,
}
