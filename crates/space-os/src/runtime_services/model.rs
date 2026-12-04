use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::{NonZeroU16, NonZeroU64};

use peer_fabric::{
    AccessDomainId, BlindChunkQuotaPolicy, BlindCustodianAccessPolicy, BlindCustodianPolicy,
    DropQuotaPolicy,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use super::error::ClientError;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum NodeIdentityState {
    Uninitialized,
    Locked,
    #[serde(rename_all = "camelCase")]
    Unlocked {
        user_hex: String,
        device_hex: String,
        personal_space_hex: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MemberRole {
    Owner,
    Manager,
    Editor,
    Viewer,
}

/// Non-owner role that can be granted via invitations, grants, or role changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum GrantableRoleKind {
    Manager,
    Editor,
    Viewer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum EnrolleePairingPhaseKind {
    ApproverVerified,
    Enrolled,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InvitationPhaseKind {
    Admitted,
    PendingHost,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum WatchEventKind {
    HostChanged,
    NetworkChanged,
    DomainConverged,
    SpaceChanged,
    ResourceUpdated,
    OutboxUpdated,
    PairingUpdated,
    InvitationUpdated,
    LocalRetired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DomainSyncPhaseKind {
    Idle,
    WaitingPeer,
    WaitingHost,
    Connecting,
    SyncingMetadata,
    SyncingBodies,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BundleKind {
    Pairing,
    Invitation,
    RecoveryAssist,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedRecoveryCard {
    pub user_hex: String,
    pub card_id_hex: String,
    pub card_type: String,
    pub is_encrypted: bool,
    pub hint: Option<String>,
    pub card_bytes: Vec<u8>,
    pub card_armor: String,
    pub exported_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCardPreview {
    pub card_type: String,
    pub is_encrypted: bool,
    pub user_hex: String,
    pub hint: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum KeySecurityTierKind {
    SoftwareMemory,
    FileProtected,
    BrowserSubtleCrypto,
    OsKeychain,
    HardwareBacked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceStatusKind {
    ManagementHost,
    Active,
    Retired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub device_hex: String,
    pub endpoint_hex: String,
    pub is_local: bool,
    pub status: DeviceStatusKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagementActionResult {
    pub control_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeInit {
    pub store_hex: String,
    pub user_hex: String,
    pub device_hex: String,
    pub endpoint_hex: String,
    pub personal_space_hex: String,
    pub recovery_label: Option<String>,
    pub standalone: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatus {
    pub node_id: u64,
    pub store_hex: String,
    pub identity: NodeIdentityState,
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
    pub relay_urls: Vec<String>,
    pub relay_connected: bool,
    pub connected_peers: usize,
    pub known_peers: usize,
    pub key_security_tier: KeySecurityTierKind,
    pub has_sealed_root: bool,
    pub recovery_backup_exported_at_ms: Option<u64>,
    pub can_assist_offline_sync: bool,
}

/// Category tag for an individual large file entry in the local storage overview.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StorageItemCategory {
    File,
    AppData,
}

/// Metadata-only descriptor for one of the largest items stored locally.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileInfo {
    pub space_hex: String,
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub category: StorageItemCategory,
}

/// Per-Space local storage usage summary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceStorageInfo {
    pub space_hex: String,
    pub is_personal: bool,
    pub can_remove: bool,
    pub total_bytes: u64,
    pub files_bytes: u64,
    pub app_data_bytes: u64,
    pub other_bytes: u64,
    pub largest_files: Vec<LargeFileInfo>,
}

/// Complete local device storage overview aggregated across Spaces and substrate accounting.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimResult {
    pub freed_bytes: u64,
    pub freed_chunks: u64,
    pub remaining_physical_bytes: u64,
    pub aborted_pending_deps: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceInfo {
    pub space_hex: String,
    pub domain_hex: String,
    pub root_resource_hex: String,
    pub owner_hex: String,
    pub role: Option<MemberRole>,
    pub member_count: u64,
    pub crypto_ready: bool,
    pub is_personal: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedSpaceInfo {
    pub staging_id: String,
    pub space_hex: String,
    pub domain_hex: String,
    pub root_object_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HostSpaceFsTarget {
    #[serde(rename_all = "camelCase")]
    Staging { staging_id: String },
    #[serde(rename_all = "camelCase")]
    Space { space_hex: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileVersionInfo {
    pub version_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub total_length: u64,
    pub parent_count: u64,
    pub parent_version_hexes: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingOfferInfo {
    pub ceremony_hex: String,
    pub bundle_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrolleePairingInfo {
    pub ceremony_hex: String,
    pub phase: EnrolleePairingPhaseKind,
    pub user_hex: String,
    pub device_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingCandidateInfo {
    pub user_hex: String,
    pub device_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproverPairingInfo {
    pub ceremony_hex: String,
    pub state: ApproverPairingStateInfo,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitationClaimed {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub phase: InvitationPhaseKind,
    pub hint_space_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingInvitationInfo {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub hint_space_name: Option<String>,
    pub role: GrantableRoleKind,
    pub phase: InvitationPhaseKind,
    pub expires_at_unix_secs: Option<NonZeroU64>,
    pub inviter_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchEvent {
    pub cursor: u64,
    pub kind: WatchEventKind,
    pub domain_hex: Option<String>,
    pub space_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ServiceEndpointKind {
    Kernel,
    Userland,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ServiceTargetInput {
    #[serde(rename_all = "camelCase")]
    Contract {
        contract: String,
        #[serde(default)]
        space_hex: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Instance {
        instance_id: String,
        contract: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum InboundHandleScopeKind {
    Call,
    Connection,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceHandleAttachmentInput {
    pub path: String,
    #[serde(default)]
    pub writable: bool,
    #[serde(default = "default_inbound_handle_scope")]
    pub scope: InboundHandleScopeKind,
}

const fn default_inbound_handle_scope() -> InboundHandleScopeKind {
    InboundHandleScopeKind::Call
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCallerIdentity {
    pub pid: u64,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub package_ref_key: String,
    pub unit_id: String,
    pub instance_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInstanceInfo {
    pub instance_id: String,
    pub pid: u64,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub unit_id: String,
    pub unit_kind: UnitKindInfo,
    pub contracts: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ServiceFrameInput {
    #[serde(rename_all = "camelCase")]
    CallChunk {
        call_id: String,
        #[serde(default)]
        data_json: String,
        #[serde(default)]
        binary_payload: Option<Vec<u8>>,
    },
    #[serde(rename_all = "camelCase")]
    CallReply {
        call_id: String,
        #[serde(default)]
        data_json: String,
        #[serde(default)]
        binary_payload: Option<Vec<u8>>,
        #[serde(default)]
        handles: Vec<ServiceHandleAttachmentInput>,
    },
    #[serde(rename_all = "camelCase")]
    CallError {
        call_id: String,
        error_code: super::error::ClientErrorCode,
        message: String,
    },
    #[serde(rename_all = "camelCase")]
    CallCancel { call_id: String },
    #[serde(rename_all = "camelCase")]
    Emit {
        event_name: String,
        #[serde(default)]
        data_json: String,
        #[serde(default)]
        binary_payload: Option<Vec<u8>>,
    },
    #[serde(rename_all = "camelCase")]
    Ack { frame_count: u32, byte_count: u32 },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ServiceBusDirective {
    #[serde(rename_all = "camelCase")]
    EnsureProviderUnit {
        request_id: String,
        contract: String,
        app_id: String,
        source_space_hex: Option<String>,
        unit_id: String,
        unit_kind: UnitKindInfo,
        caller_pid: u64,
        caller_is_gui: bool,
    },
    #[serde(rename_all = "camelCase")]
    TerminateIdleWorker { pid: u64, reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceConnectionInfo {
    pub connection_id: String,
    pub service_id: String,
    pub endpoint_kind: ServiceEndpointKind,
    pub provider_pid: Option<u64>,
    pub provider_app_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryAttachment {
    pub key: String,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingHostApprovalPrompt {
    pub approval_id: String,
    pub contract: String,
    pub operation: String,
    pub details_json: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCallResponse {
    pub result_json: String,
    pub binary: Option<BinaryAttachment>,
    pub pending_approval: Option<PendingHostApprovalPrompt>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceEvent {
    pub pid: u64,
    pub connection_id: String,
    pub service_id: String,
    pub event_json: String,
    pub binary_payload: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsWatchInfo {
    pub watch_id: String,
    pub path: String,
    pub recursive: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsWatchEvent {
    pub pid: u64,
    pub watch_id: String,
    pub path: String,
    pub lagged: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchBatch {
    pub events: Vec<WatchEvent>,
    pub service_events: Vec<ServiceEvent>,
    pub service_directives: Vec<ServiceBusDirective>,
    #[serde(default)]
    pub fs_watch_events: Vec<FsWatchEvent>,
    pub next_cursor: u64,
    pub lagged: bool,
    pub fault: Option<ClientError>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BundlePreview {
    pub kind: BundleKind,
    pub id_hex: String,
    pub user_hex: Option<String>,
    pub addrs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitationBundlePreview {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub role: GrantableRoleKind,
    pub inviter_hex: String,
    pub expires_at_unix_secs: Option<NonZeroU64>,
    pub hint_space_name: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FsNodeKind {
    File,
    Directory,
    AppendLog,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FsLogReadDirectionKind {
    Forward,
    Backward,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body", rename_all = "camelCase")]
pub enum FsLogMutationOpInfo {
    Edit(Vec<u8>),
    Redact,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "body", rename_all = "camelCase")]
pub enum FsLogEventContentInfo {
    Active(Vec<u8>),
    Redacted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsLogEventInfo {
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub subkey_id_hex: String,
    pub author_user_hex: String,
    pub latest_causal_height: u64,
    pub latest_record_hex: String,
    pub active_record_hexes: Vec<String>,
    pub content: FsLogEventContentInfo,
}

impl FsLogEventInfo {
    pub fn body(&self) -> Option<&[u8]> {
        match &self.content {
            FsLogEventContentInfo::Active(bytes) => Some(bytes.as_slice()),
            FsLogEventContentInfo::Redacted => None,
        }
    }

    pub const fn is_redacted(&self) -> bool {
        matches!(self.content, FsLogEventContentInfo::Redacted)
    }

    pub fn has_conflict(&self) -> bool {
        !self.is_redacted() && self.active_record_hexes.len() > 1
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsLogReadPageInfo {
    pub events: Vec<FsLogEventInfo>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsWritePolicy {
    ManagersOnly,
    AuthorOnly,
    DomainEditors,
    Group([u8; 32]),
}

impl FsWritePolicy {
    pub fn format_group_hex(group: &[u8; 32]) -> String {
        space_fs::FsWritePolicy::format_group_hex(group)
    }

    pub fn parse_group_hex(hex: &str) -> Option<[u8; 32]> {
        space_fs::FsWritePolicy::parse_group_hex(hex)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsStatInfo {
    pub path: String,
    pub kind: FsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    pub write_policy: Option<FsWritePolicy>,
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsDirEntryInfo {
    pub name: String,
    pub kind: FsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    pub write_policy: Option<FsWritePolicy>,
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsMountInfo {
    pub mount_point: String,
    pub readonly: bool,
    pub source: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TargetKindInfo {
    SessionGraphical,
    SessionRescue,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchedInstanceResultInfo {
    pub launched: Option<LaunchedProcessInfo>,
    pub event_json: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LaunchTypeKind {
    Singleton,
    Specified,
    Multiton,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProcessKindInfo {
    Gui,
    Service,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UnitKindInfo {
    Surface,
    Service,
    Oneshot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LaunchOriginKind {
    Sidebar,
    DerivedIntent,
    Launcher,
    Companion,
    SystemRestore,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OpenActionKind {
    View,
    Edit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HandleResourceKindInfo {
    File,
    Directory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpSchemeKind {
    Http,
    Https,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenTargetInfo {
    pub handle_id: String,
    pub path: String,
    pub display_path: String,
    pub name: String,
    pub mime: String,
    pub action: OpenActionKind,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppBundleFileInfo {
    pub path: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchedProcessInfo {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKindInfo,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub personal_space_hex: String,
    pub name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub ui_kit: bool,
    pub launch_type: LaunchTypeKind,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub app_files: Vec<AppBundleFileInfo>,
    pub mounts: Vec<FsMountInfo>,
    pub capabilities: Vec<String>,
    pub http_hosts: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BindingScopeKind {
    Global,
    Space,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BindingMatchKindInfo {
    Contract,
    Extension,
    MimeExact,
    MimeFamily,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveBindingSpec {
    pub scope: BindingScopeKind,
    pub match_kind: BindingMatchKindInfo,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OpenHandlerMatchTierKind {
    Exact,
    Family,
    Fallback,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenHandlerCandidateInfo {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub handler_id: String,
    pub tier: OpenHandlerMatchTierKind,
    pub match_reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HttpHostPolicyDecision {
    #[serde(rename_all = "camelCase")]
    Allowed { is_explicit_loopback: bool },
    #[serde(rename_all = "camelCase")]
    RequiresApproval {
        host: String,
        port: NonZeroU16,
        scheme: HttpSchemeKind,
    },
    #[serde(rename_all = "camelCase")]
    Denied { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageTargetInfo {
    pub app_id: String,
    pub source_space_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum OpenDecisionInfo {
    AutoLaunch(PackageTargetInfo),
    Choose,
    NoHandler,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveOpenPreferenceInfo {
    pub scope: BindingScopeKind,
    pub target: PackageTargetInfo,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenResolutionInfo {
    pub path: String,
    pub file_name: String,
    pub mime: String,
    pub extension: String,
    pub action: OpenActionKind,
    pub writable: bool,
    pub decision: OpenDecisionInfo,
    pub active_pref: Option<ActiveOpenPreferenceInfo>,
    pub candidates: Vec<OpenHandlerCandidateInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommittedOpenInfo {
    pub outcome: CommittedOpenOutcome,
    pub target: OpenTargetInfo,
    pub instance_id: String,
    pub surface_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsReadChunkInfo {
    pub data: Vec<u8>,
    pub total_size: u64,
    pub eof: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsFileTipInfo {
    pub version_hex: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsWriteSessionInfo {
    pub session_id: String,
    pub max_chunk_bytes: u64,
    pub chunk_bytes_hint: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsWriteChunkAckInfo {
    pub session_id: String,
    pub received_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellExecInfo {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ShellPtyStatusInfo {
    Idle,
    #[serde(rename_all = "camelCase")]
    Exited {
        exit_code: i32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellPtyOpenInfo {
    pub pty_id: u64,
    pub status: ShellPtyStatusInfo,
    pub output: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellPtyPollInfo {
    pub status: ShellPtyStatusInfo,
    pub output: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellCommandRecordInfo {
    pub command: String,
    pub output: String,
    pub output_truncated: bool,
    pub exit_code: i32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ClientThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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

impl<const MIN: u16, const MAX: u16> Serialize for BoundedU16<MIN, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.0)
    }
}

impl<'de, const MIN: u16, const MAX: u16> Deserialize<'de> for BoundedU16<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u16::deserialize(deserializer)?;
        Self::try_new(raw, "bounded_u16").map_err(serde::de::Error::custom)
    }
}

pub type UiScalePct = BoundedU16<MIN_UI_SCALE_PCT, MAX_UI_SCALE_PCT>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ClientUiScaleMode {
    #[default]
    Auto,
    Manual,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HostAssetMediaKind {
    Image,
    Video,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostAssetInfo {
    pub slot: String,
    pub revision: u64,
    pub file_name: String,
    pub mime: String,
    pub kind: HostAssetMediaKind,
    pub size_bytes: u64,
}

pub const MAX_CUSTOM_RELAY_URLS: usize = 16;
pub const MAX_NETWORK_URL_BYTES: usize = 512;
/// Maximum blind custodian cache capacity in MiB (`8_589_934_591` MiB ≈ 8 PiB), bounded so
/// `MAX_BLIND_CACHE_MB * 1024 * 1024 <= (1u64 << 53) - 1` (`Number.MAX_SAFE_INTEGER`) and both
/// MiB and byte-denominated JSON status fields remain lossless in JavaScript runtimes.
pub const MAX_BLIND_CACHE_MB: u64 = ((1_u64 << 53) - 1) / (1024 * 1024);
pub const MIN_OFFLINE_SYNC_CACHE_MB: u64 = 64;
pub const DEFAULT_OFFLINE_SYNC_CACHE_MB: u64 = 512;
pub const MIN_OFFLINE_SYNC_PER_MAILBOX_MB: u32 = 1;
pub const DEFAULT_OFFLINE_SYNC_PER_MAILBOX_MB: u32 = 16;
pub const DEFAULT_BLIND_FILE_CACHE_MB: u64 = 2048;
pub const MIN_PER_SOURCE_FILE_CACHE_MB: u32 = 8;
pub const DEFAULT_PER_SOURCE_FILE_CACHE_MB: u32 = 64;
pub const DEFAULT_AUTO_BLIND_FILE_MAX_MB: u32 = 64;
pub const MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT: u16 = 1;
pub const DEFAULT_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT: u16 = 128;
pub const MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT: u16 = 512;
pub const MAX_PUSH_AGENT_ALLOWED_RULES: usize = 64;
pub const MAX_PUSH_AGENT_RULE_BYTES: usize = 512;
pub const MAX_PUSH_VAPID_SUBJECT_BYTES: usize = 256;
pub const DEFAULT_PUSH_AGENT_VAPID_SUBJECT: &str = "mailto:push@spacekernel.invalid";

/// Operating mode of the local device's Blind Push Agent service.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PushAgentModeKind {
    #[default]
    Off,
    Private,
    Public,
}

impl PushAgentModeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Private => "private",
            Self::Public => "public",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "private" => Some(Self::Private),
            "public" => Some(Self::Public),
            _ => None,
        }
    }
}

/// Lifecycle state of the local Push Client registration against its active Push Agent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PushRegistrationStateKind {
    #[default]
    Unconfigured,
    Idle,
    Registered,
    Rejected,
    Error,
}

/// Redacted summary of one token-free public Push Agent discovered from the directory snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryPushAgentSummary {
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
    pub vapid_public_key_hex: String,
    pub label: Option<String>,
}

/// Non-secret public status snapshot of the local device's Blind Push Agent service.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushAgentPublicStatusInfo {
    pub mode: PushAgentModeKind,
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
    pub vapid_public_key_hex: Option<String>,
    pub public_uri: Option<String>,
    pub allowed_rules: Vec<String>,
    pub max_mailboxes_per_client: u16,
    pub allow_preview_forwarding: bool,
    pub allow_private_lan_targets: bool,
    pub active_registrations: usize,
    pub active_watched_mailboxes: usize,
    pub delivered_count: u64,
    pub vapid_auth_rejected_count: u64,
    pub platform_supported: bool,
}

/// Newly issued private Push Agent invite carrying a scoped `PushAgent` access token.
/// Issued strictly through trusted local/modal administration (`RemoteCommandPolicy::Denied`).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedPushInviteInfo {
    pub token_id_hex: String,
    pub label: String,
    pub invite_uri: String,
    pub vapid_public_key_hex: String,
    pub created_at_ms: u64,
}

impl fmt::Debug for IssuedPushInviteInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedPushInviteInfo")
            .field("token_id_hex", &self.token_id_hex)
            .field("label", &self.label)
            .field("invite_uri", &"[REDACTED]")
            .field("vapid_public_key_hex", &self.vapid_public_key_hex)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Sanitized UI summary of account-level push preferences (never exposes secret invite tokens).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushPreferencesSummary {
    pub enabled: bool,
    pub preview_enabled: bool,
    pub custom_agent_endpoint_hex: Option<String>,
    pub custom_agent_label: Option<String>,
    pub custom_agent_has_token: bool,
    pub muted_domain_ids: Vec<String>,
    pub include_personal_on_third_party: bool,
}

/// Redacted live status snapshot of the local Push Client (zero secret tokens or key material).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushClientStatusInfo {
    pub enabled: bool,
    pub preview_enabled: bool,
    pub active_agent_endpoint_hex: Option<String>,
    pub active_agent_label: Option<String>,
    pub active_agent_vapid_public_key_hex: Option<String>,
    pub is_custom_agent: bool,
    pub custom_agent_has_token: bool,
    pub has_device_subscription: bool,
    pub registration_state: PushRegistrationStateKind,
    pub accepted_mailbox_count: usize,
    pub truncated_count: u32,
    pub lease_expires_at_wall_ms: Option<u64>,
    pub last_error: Option<String>,
    pub directory_agents_count: usize,
    pub directory_agents: Vec<DirectoryPushAgentSummary>,
    pub muted_domain_ids: Vec<String>,
    pub include_personal_on_third_party: bool,
}

fn default_use_vapid() -> bool {
    true
}

/// Device-local Web Push / UnifiedPush RFC 8291 delivery target input.
#[derive(Clone, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PushDeviceTargetInput {
    pub endpoint: String,
    #[serde(alias = "p256dhHex")]
    pub p256dh: String,
    #[serde(alias = "authHex")]
    pub auth: String,
    #[serde(default = "default_use_vapid")]
    pub use_vapid: bool,
}

impl fmt::Debug for PushDeviceTargetInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushDeviceTargetInput")
            .field("endpoint_len", &self.endpoint.len())
            .field("p256dh_len", &self.p256dh.len())
            .field("auth", &"[REDACTED]")
            .field("use_vapid", &self.use_vapid)
            .finish()
    }
}

/// Account-level runtime push configuration pushed from `space-os` into `PushRuntimePort`.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct PushClientRuntimeConfig {
    pub enabled: bool,
    pub preview_enabled: bool,
    pub custom_agent_uri: Option<String>,
    pub muted_domains: BTreeSet<AccessDomainId>,
    pub include_personal_on_third_party: bool,
}

impl fmt::Debug for PushClientRuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushClientRuntimeConfig")
            .field("enabled", &self.enabled)
            .field("preview_enabled", &self.preview_enabled)
            .field("has_custom_agent_uri", &self.custom_agent_uri.is_some())
            .field("muted_domains_len", &self.muted_domains.len())
            .field(
                "include_personal_on_third_party",
                &self.include_personal_on_third_party,
            )
            .finish()
    }
}

/// Rust-only preview decryption ring entry consumed directly by native/WASM Rust bridges
/// (intentionally NO `Serialize` impl so key material can never be emitted via JSON RPC).
#[derive(Clone, Eq, PartialEq)]
pub struct PushPreviewRingEntry {
    pub domain: AccessDomainId,
    pub mailbox_id: [u8; 32],
    pub notify_aead_key: Zeroizing<[u8; 32]>,
    pub envelope_aad: [u8; 32],
}

impl fmt::Debug for PushPreviewRingEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushPreviewRingEntry")
            .field("domain", &self.domain)
            .field("mailbox_id", &hex::encode(self.mailbox_id))
            .field("notify_aead_key", &"[REDACTED]")
            .field("envelope_aad", &hex::encode(self.envelope_aad))
            .finish()
    }
}

/// Returns `true` on platforms permitted to volunteer as blind custodians (desktop & CLI).
pub const fn platform_can_assist_offline_sync() -> bool {
    cfg!(all(
        not(target_arch = "wasm32"),
        not(target_os = "android"),
        not(target_os = "ios")
    ))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPreferences {
    pub use_official_relays: bool,
    pub custom_relay_urls: Vec<String>,
    pub enable_lan_discovery: bool,
    pub assist_offline_sync: bool,
    pub offline_sync_cache_mb: u64,
    pub offline_sync_per_mailbox_mb: u32,
    pub blind_file_cache_mb: u64,
    pub per_source_file_cache_mb: u32,
    pub blind_custodian_whitelist_only: bool,
    pub auto_blind_file_max_mb: u32,
    pub blind_dedicated_only: bool,
    pub push_agent_mode: PushAgentModeKind,
    pub push_agent_allowed_rules: Vec<String>,
    pub push_agent_max_mailboxes_per_client: u16,
    pub push_agent_allow_preview_forwarding: bool,
    pub push_agent_allow_private_lan_targets: bool,
    pub push_agent_vapid_subject: String,
    pub android_foreground_sync_enabled: bool,
}

impl Default for NetworkPreferences {
    fn default() -> Self {
        Self {
            use_official_relays: true,
            custom_relay_urls: Vec::new(),
            enable_lan_discovery: true,
            assist_offline_sync: false,
            offline_sync_cache_mb: DEFAULT_OFFLINE_SYNC_CACHE_MB,
            offline_sync_per_mailbox_mb: DEFAULT_OFFLINE_SYNC_PER_MAILBOX_MB,
            blind_file_cache_mb: DEFAULT_BLIND_FILE_CACHE_MB,
            per_source_file_cache_mb: DEFAULT_PER_SOURCE_FILE_CACHE_MB,
            blind_custodian_whitelist_only: false,
            auto_blind_file_max_mb: DEFAULT_AUTO_BLIND_FILE_MAX_MB,
            blind_dedicated_only: false,
            push_agent_mode: PushAgentModeKind::Off,
            push_agent_allowed_rules: Vec::new(),
            push_agent_max_mailboxes_per_client: DEFAULT_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT,
            push_agent_allow_preview_forwarding: true,
            push_agent_allow_private_lan_targets: false,
            push_agent_vapid_subject: DEFAULT_PUSH_AGENT_VAPID_SUBJECT.to_owned(),
            android_foreground_sync_enabled: false,
        }
    }
}

impl NetworkPreferences {
    /// Returns a copy sanitized for the current platform, coercing server/custodian hosting flags
    /// off on client-only runtimes (`wasm32`, `android`, `ios`) and enforcing mode invariants.
    pub fn sanitize_for_platform(mut self) -> Self {
        if !platform_can_assist_offline_sync() {
            self.assist_offline_sync = false;
            self.blind_custodian_whitelist_only = false;
            self.push_agent_mode = PushAgentModeKind::Off;
            self.push_agent_allow_private_lan_targets = false;
        }
        if self.push_agent_mode != PushAgentModeKind::Private {
            self.push_agent_allow_private_lan_targets = false;
        }
        self.push_agent_max_mailboxes_per_client = self.push_agent_max_mailboxes_per_client.clamp(
            MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT,
            MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT,
        );
        self
    }

    /// Alias preserving existing callers of `normalized_for_current_platform`.
    pub fn normalized_for_current_platform(self) -> Self {
        self.sanitize_for_platform()
    }
}

/// Optional per-field overrides for [`NetworkPreferences`], applied before opening nodes
/// (e.g. CLI startup flags) or when merging partial preference updates.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkPreferencesPatch {
    pub use_official_relays: Option<bool>,
    pub custom_relay_urls: Option<Vec<String>>,
    pub enable_lan_discovery: Option<bool>,
    pub assist_offline_sync: Option<bool>,
    pub offline_sync_cache_mb: Option<u64>,
    pub offline_sync_per_mailbox_mb: Option<u32>,
    pub blind_file_cache_mb: Option<u64>,
    pub per_source_file_cache_mb: Option<u32>,
    pub blind_custodian_whitelist_only: Option<bool>,
    pub auto_blind_file_max_mb: Option<u32>,
    pub blind_dedicated_only: Option<bool>,
    pub push_agent_mode: Option<PushAgentModeKind>,
    pub push_agent_allowed_rules: Option<Vec<String>>,
    pub push_agent_max_mailboxes_per_client: Option<u16>,
    pub push_agent_allow_preview_forwarding: Option<bool>,
    pub push_agent_allow_private_lan_targets: Option<bool>,
    pub push_agent_vapid_subject: Option<String>,
    pub android_foreground_sync_enabled: Option<bool>,
}

impl NetworkPreferencesPatch {
    pub const fn is_empty(&self) -> bool {
        self.use_official_relays.is_none()
            && self.custom_relay_urls.is_none()
            && self.enable_lan_discovery.is_none()
            && self.assist_offline_sync.is_none()
            && self.offline_sync_cache_mb.is_none()
            && self.offline_sync_per_mailbox_mb.is_none()
            && self.blind_file_cache_mb.is_none()
            && self.per_source_file_cache_mb.is_none()
            && self.blind_custodian_whitelist_only.is_none()
            && self.auto_blind_file_max_mb.is_none()
            && self.blind_dedicated_only.is_none()
            && self.push_agent_mode.is_none()
            && self.push_agent_allowed_rules.is_none()
            && self.push_agent_max_mailboxes_per_client.is_none()
            && self.push_agent_allow_preview_forwarding.is_none()
            && self.push_agent_allow_private_lan_targets.is_none()
            && self.push_agent_vapid_subject.is_none()
            && self.android_foreground_sync_enabled.is_none()
    }

    pub fn apply_to(self, mut base: NetworkPreferences) -> NetworkPreferences {
        if let Some(v) = self.use_official_relays {
            base.use_official_relays = v;
        }
        if let Some(v) = self.custom_relay_urls {
            base.custom_relay_urls = v;
        }
        if let Some(v) = self.enable_lan_discovery {
            base.enable_lan_discovery = v;
        }
        if let Some(v) = self.assist_offline_sync {
            base.assist_offline_sync = v;
        }
        if let Some(v) = self.offline_sync_cache_mb {
            base.offline_sync_cache_mb = v;
        }
        if let Some(v) = self.offline_sync_per_mailbox_mb {
            base.offline_sync_per_mailbox_mb = v;
        }
        if let Some(v) = self.blind_file_cache_mb {
            base.blind_file_cache_mb = v;
        }
        if let Some(v) = self.per_source_file_cache_mb {
            base.per_source_file_cache_mb = v;
        }
        if let Some(v) = self.blind_custodian_whitelist_only {
            base.blind_custodian_whitelist_only = v;
        }
        if let Some(v) = self.auto_blind_file_max_mb {
            base.auto_blind_file_max_mb = v;
        }
        if let Some(v) = self.blind_dedicated_only {
            base.blind_dedicated_only = v;
        }
        if let Some(v) = self.push_agent_mode {
            base.push_agent_mode = v;
        }
        if let Some(v) = self.push_agent_allowed_rules {
            base.push_agent_allowed_rules = v;
        }
        if let Some(v) = self.push_agent_max_mailboxes_per_client {
            base.push_agent_max_mailboxes_per_client = v;
        }
        if let Some(v) = self.push_agent_allow_preview_forwarding {
            base.push_agent_allow_preview_forwarding = v;
        }
        if let Some(v) = self.push_agent_allow_private_lan_targets {
            base.push_agent_allow_private_lan_targets = v;
        }
        if let Some(v) = self.push_agent_vapid_subject {
            base.push_agent_vapid_subject = v;
        }
        if let Some(v) = self.android_foreground_sync_enabled {
            base.android_foreground_sync_enabled = v;
        }
        base
    }
}

/// Translates [`NetworkPreferences`] into the authoritative dual-pool [`BlindCustodianPolicy`]
/// enforced by `peer-fabric`, coercing custodian hosting off on client-only platforms
/// (`wasm32`, `android`, `ios`) and preventing MiB-to-byte arithmetic overflow.
pub fn build_blind_custodian_policy(prefs: &NetworkPreferences) -> BlindCustodianPolicy {
    const BYTES_PER_MIB: u64 = 1024 * 1024;
    let can_assist = platform_can_assist_offline_sync();
    let enabled = can_assist && prefs.assist_offline_sync;
    let msg_total_bytes = prefs
        .offline_sync_cache_mb
        .clamp(MIN_OFFLINE_SYNC_CACHE_MB, MAX_BLIND_CACHE_MB)
        .saturating_mul(BYTES_PER_MIB);
    let msg_per_mailbox_bytes = u64::from(
        prefs
            .offline_sync_per_mailbox_mb
            .max(MIN_OFFLINE_SYNC_PER_MAILBOX_MB),
    )
    .saturating_mul(BYTES_PER_MIB);
    let message_quota =
        DropQuotaPolicy::blind_lru_with_bytes(msg_total_bytes, msg_per_mailbox_bytes);
    let per_source_bytes = u64::from(
        prefs
            .per_source_file_cache_mb
            .max(MIN_PER_SOURCE_FILE_CACHE_MB),
    )
    .saturating_mul(BYTES_PER_MIB);
    let file_chunk_quota = if prefs.blind_file_cache_mb == 0 {
        BlindChunkQuotaPolicy::with_bytes(0, per_source_bytes)
    } else {
        let file_total_bytes = prefs
            .blind_file_cache_mb
            .min(MAX_BLIND_CACHE_MB)
            .saturating_mul(BYTES_PER_MIB);
        BlindChunkQuotaPolicy::with_bytes(file_total_bytes, per_source_bytes)
    };
    let access_policy = if can_assist && prefs.blind_custodian_whitelist_only {
        BlindCustodianAccessPolicy::WhitelistOnly
    } else {
        BlindCustodianAccessPolicy::Public
    };
    BlindCustodianPolicy {
        enabled,
        message_quota,
        file_chunk_quota,
        access_policy,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BlindCustodianModeKind {
    Off,
    Active,
    Draining,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindCustodianStatusInfo {
    pub mode: BlindCustodianModeKind,
    pub whitelist_only: bool,
    pub public_dht_active: bool,
    pub message_pool_used_bytes: u64,
    pub message_pool_cap_bytes: u64,
    pub message_pool_item_count: usize,
    pub file_pool_used_bytes: u64,
    pub file_pool_cap_bytes: u64,
    pub file_pool_chunk_count: usize,
    pub active_access_token_count: usize,
    pub self_connection_uri: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedBlindAccessTokenInfo {
    pub token_id_hex: String,
    pub label: String,
    pub quota_mb: Option<u64>,
    pub connection_uri: String,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindAccessTokenSummary {
    pub token_id_hex: String,
    pub label: String,
    pub quota_mb: Option<u64>,
    pub used_bytes: u64,
    pub revoked: bool,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DedicatedBlindNodeSummary {
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
    pub label: Option<String>,
    pub has_token: bool,
    pub token_id_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DedicatedBlindNodesView {
    pub nodes: Vec<DedicatedBlindNodeSummary>,
    pub dedicated_only: bool,
    pub auto_blind_file_max_mb: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPreferences {
    pub theme_mode: ClientThemeMode,
    pub locale: ClientLocale,
    pub ui_scale_mode: ClientUiScaleMode,
    pub ui_scale_pct: UiScalePct,
    pub surface_prefs: BTreeMap<String, String>,
    pub network: NetworkPreferences,
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            theme_mode: ClientThemeMode::default(),
            locale: ClientLocale::default(),
            ui_scale_mode: ClientUiScaleMode::Auto,
            ui_scale_pct: UiScalePct::new_const(DEFAULT_UI_SCALE_PCT),
            surface_prefs: BTreeMap::new(),
            network: NetworkPreferences::default(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountIdentityInfo {
    pub user_hex: String,
    pub device_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum AccountNodeState {
    Closed,
    #[serde(rename_all = "camelCase")]
    Open {
        node_id: u64,
    },
    Failed {
        error: ClientError,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSessionInfo {
    pub account_id: String,
    pub label: Option<String>,
    pub identity: Option<AccountIdentityInfo>,
    pub node_state: AccountNodeState,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountsWorkspace {
    pub root_dir: String,
    pub active_account_id: String,
    pub accounts: Vec<AccountSessionInfo>,
    pub preferences: ClientPreferences,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedHandleInfo {
    pub handle_id: String,
    pub kind: HandleResourceKindInfo,
    pub path: String,
    pub display_name: String,
    pub writable: bool,
    pub persistent: bool,
    pub space_hex: Option<String>,
    pub size: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedHandleOutcomeInfo {
    pub handle: PickedHandleInfo,
    pub mounts: Vec<FsMountInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PermissionTargetInput {
    Capability {
        key: String,
    },
    HttpEndpoint {
        scheme: HttpSchemeKind,
        host: String,
        port: NonZeroU16,
    },
    #[serde(rename_all = "camelCase")]
    Handle {
        handle_id: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionStateKind {
    Granted,
    Prompt,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionPersistenceKind {
    Session,
    Persistent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionDecisionKind {
    GrantSession,
    GrantPersistent,
    Prompt,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionQueryInfo {
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub handle: Option<PickedHandleInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionRequestOutcomeInfo {
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub approval_id: Option<String>,
    pub reason: Option<String>,
    pub handle: Option<PickedHandleInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionProcessUpdateInfo {
    pub pid: u64,
    pub mounts: Vec<FsMountInfo>,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionCommitInfo {
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub handle: Option<PickedHandleInfo>,
    pub updates: Vec<PermissionProcessUpdateInfo>,
}

/// User-controlled Space binding attached to a `fs:mount` capability grant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum SpaceBindingInfo {
    All,
    #[serde(rename_all = "camelCase")]
    Selected {
        space_hexes: Vec<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceMountBindingInput {
    pub capability_key: String,
    pub binding: SpaceBindingInfo,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectGrantItemInfo {
    pub target: PermissionTargetInput,
    pub state: PermissionStateKind,
    pub persistence: Option<PermissionPersistenceKind>,
    pub handle: Option<PickedHandleInfo>,
    pub space_binding: Option<SpaceBindingInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectPermissionsInfo {
    pub actor_hex: String,
    pub package_ref_key: String,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub unit_id: String,
    pub app_name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub entries: Vec<SubjectGrantItemInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpacePickerEntryInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}
