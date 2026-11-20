use std::fmt;

use client_core::{ClientError, ClientErrorCode, model};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientErrorCodeDto {
    InvalidInput,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    KeyHostUnavailable,
    StorageBusy,
    StorageCorrupt,
    StorageError,
    MissingObject,
    NetworkError,
    DeviceRetired,
    Conflict,
    Internal,
}

impl From<ClientErrorCode> for ClientErrorCodeDto {
    fn from(v: ClientErrorCode) -> Self {
        match v {
            ClientErrorCode::InvalidInput => Self::InvalidInput,
            ClientErrorCode::NotFound => Self::NotFound,
            ClientErrorCode::AlreadyExists => Self::AlreadyExists,
            ClientErrorCode::PermissionDenied => Self::PermissionDenied,
            ClientErrorCode::KeyHostUnavailable => Self::KeyHostUnavailable,
            ClientErrorCode::StorageBusy => Self::StorageBusy,
            ClientErrorCode::StorageCorrupt => Self::StorageCorrupt,
            ClientErrorCode::StorageError => Self::StorageError,
            ClientErrorCode::MissingObject => Self::MissingObject,
            ClientErrorCode::NetworkError => Self::NetworkError,
            ClientErrorCode::DeviceRetired => Self::DeviceRetired,
            ClientErrorCode::Conflict => Self::Conflict,
            ClientErrorCode::Internal => Self::Internal,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientErrorDto {
    pub code: ClientErrorCodeDto,
    pub message: String,
}

impl fmt::Display for ClientErrorDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ClientErrorDto {}

impl From<ClientError> for ClientErrorDto {
    fn from(v: ClientError) -> Self {
        Self {
            code: v.code.into(),
            message: v.message,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockStateDto {
    Locked,
    Locking,
    Unlocked,
}

impl From<model::LockState> for LockStateDto {
    fn from(v: model::LockState) -> Self {
        match v {
            model::LockState::Locked => Self::Locked,
            model::LockState::Locking => Self::Locking,
            model::LockState::Unlocked => Self::Unlocked,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberRoleDto {
    Owner,
    Manager,
    Editor,
    Viewer,
}

impl From<model::MemberRole> for MemberRoleDto {
    fn from(v: model::MemberRole) -> Self {
        match v {
            model::MemberRole::Owner => Self::Owner,
            model::MemberRole::Manager => Self::Manager,
            model::MemberRole::Editor => Self::Editor,
            model::MemberRole::Viewer => Self::Viewer,
        }
    }
}

impl From<MemberRoleDto> for model::MemberRole {
    fn from(v: MemberRoleDto) -> Self {
        match v {
            MemberRoleDto::Owner => Self::Owner,
            MemberRoleDto::Manager => Self::Manager,
            MemberRoleDto::Editor => Self::Editor,
            MemberRoleDto::Viewer => Self::Viewer,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKindDto {
    Directory,
    File,
    Unknown,
}

impl From<model::EntryKind> for EntryKindDto {
    fn from(v: model::EntryKind) -> Self {
        match v {
            model::EntryKind::Directory => Self::Directory,
            model::EntryKind::File => Self::File,
            model::EntryKind::Unknown => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApproverPairingPhaseDto {
    Offered,
    Challenged,
    Verified,
    Approved,
    Rejected,
}

impl From<model::ApproverPairingPhaseKind> for ApproverPairingPhaseDto {
    fn from(v: model::ApproverPairingPhaseKind) -> Self {
        match v {
            model::ApproverPairingPhaseKind::Offered => Self::Offered,
            model::ApproverPairingPhaseKind::Challenged => Self::Challenged,
            model::ApproverPairingPhaseKind::Verified => Self::Verified,
            model::ApproverPairingPhaseKind::Approved => Self::Approved,
            model::ApproverPairingPhaseKind::Rejected => Self::Rejected,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolleePairingPhaseDto {
    Initialized,
    ApproverVerified,
    Enrolled,
    Rejected,
}

impl From<model::EnrolleePairingPhaseKind> for EnrolleePairingPhaseDto {
    fn from(v: model::EnrolleePairingPhaseKind) -> Self {
        match v {
            model::EnrolleePairingPhaseKind::Initialized => Self::Initialized,
            model::EnrolleePairingPhaseKind::ApproverVerified => Self::ApproverVerified,
            model::EnrolleePairingPhaseKind::Enrolled => Self::Enrolled,
            model::EnrolleePairingPhaseKind::Rejected => Self::Rejected,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationPhaseDto {
    Imported,
    Admitted,
    PendingHost,
    Rejected,
}

impl From<model::InvitationPhaseKind> for InvitationPhaseDto {
    fn from(v: model::InvitationPhaseKind) -> Self {
        match v {
            model::InvitationPhaseKind::Imported => Self::Imported,
            model::InvitationPhaseKind::Admitted => Self::Admitted,
            model::InvitationPhaseKind::PendingHost => Self::PendingHost,
            model::InvitationPhaseKind::Rejected => Self::Rejected,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchEventKindDto {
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

impl From<model::WatchEventKind> for WatchEventKindDto {
    fn from(v: model::WatchEventKind) -> Self {
        match v {
            model::WatchEventKind::HostChanged => Self::HostChanged,
            model::WatchEventKind::OperationUpdated => Self::OperationUpdated,
            model::WatchEventKind::DomainConverged => Self::DomainConverged,
            model::WatchEventKind::SpaceChanged => Self::SpaceChanged,
            model::WatchEventKind::ResourceUpdated => Self::ResourceUpdated,
            model::WatchEventKind::OutboxUpdated => Self::OutboxUpdated,
            model::WatchEventKind::PairingUpdated => Self::PairingUpdated,
            model::WatchEventKind::InvitationUpdated => Self::InvitationUpdated,
            model::WatchEventKind::PeerSynced => Self::PeerSynced,
            model::WatchEventKind::LocalRetired => Self::LocalRetired,
            model::WatchEventKind::RealtimeDelta => Self::RealtimeDelta,
            model::WatchEventKind::RealtimePresence => Self::RealtimePresence,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleKindDto {
    Pairing,
    Invitation,
}

impl From<model::BundleKind> for BundleKindDto {
    fn from(v: model::BundleKind) -> Self {
        match v {
            model::BundleKind::Pairing => Self::Pairing,
            model::BundleKind::Invitation => Self::Invitation,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedRecoveryCardDto {
    pub user_hex: String,
    pub card_id_hex: String,
    pub card_bytes: Vec<u8>,
}

impl From<model::PreparedRecoveryCard> for PreparedRecoveryCardDto {
    fn from(v: model::PreparedRecoveryCard) -> Self {
        Self {
            user_hex: v.user_hex,
            card_id_hex: v.card_id_hex,
            card_bytes: v.card_bytes,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeInitDto {
    pub store_hex: String,
    pub user_hex: String,
    pub device_hex: String,
    pub endpoint_hex: String,
    pub recovery_out: Option<String>,
}

impl From<model::NodeInit> for NodeInitDto {
    fn from(v: model::NodeInit) -> Self {
        Self {
            store_hex: v.store_hex,
            user_hex: v.user_hex,
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            recovery_out: v.recovery_out,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatusDto {
    pub node_id: u64,
    pub store_hex: String,
    pub lock_state: LockStateDto,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
}

impl From<model::NodeStatus> for NodeStatusDto {
    fn from(v: model::NodeStatus) -> Self {
        Self {
            node_id: v.node_id,
            store_hex: v.store_hex,
            lock_state: v.lock_state.into(),
            user_hex: v.user_hex,
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            addrs: v.addrs,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceSummaryDto {
    pub space_hex: String,
    pub domain_hex: String,
    pub root_resource_hex: String,
    pub name: String,
    pub owner_hex: String,
    pub role: MemberRoleDto,
    pub member_count: u64,
    pub crypto_ready: bool,
}

impl From<model::SpaceInfo> for SpaceSummaryDto {
    fn from(v: model::SpaceInfo) -> Self {
        Self {
            space_hex: v.space_hex,
            domain_hex: v.domain_hex,
            root_resource_hex: v.root_resource_hex,
            name: v.name,
            owner_hex: v.owner_hex,
            role: v.role.into(),
            member_count: v.member_count,
            crypto_ready: v.crypto_ready,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberDto {
    pub user_hex: String,
    pub role: MemberRoleDto,
    pub is_owner: bool,
}

impl From<model::MemberInfo> for MemberDto {
    fn from(v: model::MemberInfo) -> Self {
        Self {
            user_hex: v.user_hex,
            role: v.role.into(),
            is_owner: v.is_owner,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntryDto {
    pub entry_hex: String,
    pub name: String,
    pub kind: EntryKindDto,
    pub domain_hex: String,
    pub resource_hex: String,
}

impl From<model::DirectoryEntryInfo> for DirectoryEntryDto {
    fn from(v: model::DirectoryEntryInfo) -> Self {
        Self {
            entry_hex: v.entry_hex,
            name: v.name,
            kind: v.kind.into(),
            domain_hex: v.domain_hex,
            resource_hex: v.resource_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileSavedDto {
    pub domain_hex: String,
    pub resource_hex: String,
    pub version_hex: String,
    pub total_length: u64,
}

impl From<model::FileSaved> for FileSavedDto {
    fn from(v: model::FileSaved) -> Self {
        Self {
            domain_hex: v.domain_hex,
            resource_hex: v.resource_hex,
            version_hex: v.version_hex,
            total_length: v.total_length,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileContentDto {
    pub domain_hex: String,
    pub resource_hex: String,
    pub version_hex: String,
    pub total_length: u64,
    pub bytes: Vec<u8>,
}

impl From<model::FileContent> for FileContentDto {
    fn from(v: model::FileContent) -> Self {
        Self {
            domain_hex: v.domain_hex,
            resource_hex: v.resource_hex,
            version_hex: v.version_hex,
            total_length: v.total_length,
            bytes: v.bytes,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersionDto {
    pub version_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub total_length: u64,
    pub parent_count: u64,
}

impl From<model::FileVersionInfo> for FileVersionDto {
    fn from(v: model::FileVersionInfo) -> Self {
        Self {
            version_hex: v.version_hex,
            author_user_hex: v.author_user_hex,
            author_device_hex: v.author_device_hex,
            total_length: v.total_length,
            parent_count: v.parent_count,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingOfferDto {
    pub ceremony_hex: String,
    pub bundle_hex: String,
}

impl From<model::PairingOfferInfo> for PairingOfferDto {
    fn from(v: model::PairingOfferInfo) -> Self {
        Self {
            ceremony_hex: v.ceremony_hex,
            bundle_hex: v.bundle_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolleePairingDto {
    pub ceremony_hex: String,
    pub phase: EnrolleePairingPhaseDto,
    pub user_hex: String,
    pub device_hex: String,
}

impl From<model::EnrolleePairingInfo> for EnrolleePairingDto {
    fn from(v: model::EnrolleePairingInfo) -> Self {
        Self {
            ceremony_hex: v.ceremony_hex,
            phase: v.phase.into(),
            user_hex: v.user_hex,
            device_hex: v.device_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproverPairingDto {
    pub ceremony_hex: String,
    pub phase: ApproverPairingPhaseDto,
    pub verified: bool,
    pub candidate_user_hex: Option<String>,
    pub candidate_device_hex: Option<String>,
}

impl From<model::ApproverPairingInfo> for ApproverPairingDto {
    fn from(v: model::ApproverPairingInfo) -> Self {
        Self {
            ceremony_hex: v.ceremony_hex,
            phase: v.phase.into(),
            verified: v.verified,
            candidate_user_hex: v.candidate_user_hex,
            candidate_device_hex: v.candidate_device_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationCreatedDto {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub bundle_hex: String,
}

impl From<model::InvitationCreated> for InvitationCreatedDto {
    fn from(v: model::InvitationCreated) -> Self {
        Self {
            invitation_hex: v.invitation_hex,
            domain_hex: v.domain_hex,
            bundle_hex: v.bundle_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationClaimedDto {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub phase: InvitationPhaseDto,
}

impl From<model::InvitationClaimed> for InvitationClaimedDto {
    fn from(v: model::InvitationClaimed) -> Self {
        Self {
            invitation_hex: v.invitation_hex,
            domain_hex: v.domain_hex,
            phase: v.phase.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchEventDto {
    pub cursor: u64,
    pub kind: WatchEventKindDto,
    pub domain_hex: Option<String>,
    pub space_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub detail: String,
}

impl From<model::WatchEvent> for WatchEventDto {
    fn from(v: model::WatchEvent) -> Self {
        Self {
            cursor: v.cursor,
            kind: v.kind.into(),
            domain_hex: v.domain_hex,
            space_hex: v.space_hex,
            resource_hex: v.resource_hex,
            detail: v.detail,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchBatchDto {
    pub events: Vec<WatchEventDto>,
    pub next_cursor: u64,
    pub lagged: bool,
    pub fault: Option<ClientErrorDto>,
}

impl From<model::WatchBatch> for WatchBatchDto {
    fn from(v: model::WatchBatch) -> Self {
        Self {
            events: v.events.into_iter().map(Into::into).collect(),
            next_cursor: v.next_cursor,
            lagged: v.lagged,
            fault: v.fault.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedSpacePathDto {
    pub space_selector: Option<String>,
    pub segments: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundlePreviewDto {
    pub kind: BundleKindDto,
    pub id_hex: String,
    pub addrs: Vec<String>,
}

impl From<model::BundlePreview> for BundlePreviewDto {
    fn from(v: model::BundlePreview) -> Self {
        Self {
            kind: v.kind.into(),
            id_hex: v.id_hex,
            addrs: v.addrs,
        }
    }
}
