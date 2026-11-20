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
