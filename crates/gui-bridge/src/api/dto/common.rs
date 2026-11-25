use std::fmt;

use client_core::{ClientError, ClientErrorCode, model};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientErrorCodeDto {
    InvalidInput,
    NotFound,
    AlreadyExists,
    DuplicateAccount,
    PermissionDenied,
    KeyHostUnavailable,
    StorageBusy,
    StorageCorrupt,
    StorageError,
    MissingObject,
    NetworkError,
    DeviceRetired,
    Conflict,
    ReadOnly,
    NotADirectory,
    IsADirectory,
    SessionInvalidated,
    Cancelled,
    Unsupported,
    WrongPassword,
    UnsupportedCardType,
    Internal,
}

impl From<ClientErrorCode> for ClientErrorCodeDto {
    fn from(v: ClientErrorCode) -> Self {
        match v {
            ClientErrorCode::InvalidInput => Self::InvalidInput,
            ClientErrorCode::NotFound => Self::NotFound,
            ClientErrorCode::AlreadyExists => Self::AlreadyExists,
            ClientErrorCode::DuplicateAccount => Self::DuplicateAccount,
            ClientErrorCode::PermissionDenied => Self::PermissionDenied,
            ClientErrorCode::KeyHostUnavailable => Self::KeyHostUnavailable,
            ClientErrorCode::StorageBusy => Self::StorageBusy,
            ClientErrorCode::StorageCorrupt => Self::StorageCorrupt,
            ClientErrorCode::StorageError => Self::StorageError,
            ClientErrorCode::MissingObject => Self::MissingObject,
            ClientErrorCode::NetworkError => Self::NetworkError,
            ClientErrorCode::DeviceRetired => Self::DeviceRetired,
            ClientErrorCode::Conflict => Self::Conflict,
            ClientErrorCode::ReadOnly => Self::ReadOnly,
            ClientErrorCode::NotADirectory => Self::NotADirectory,
            ClientErrorCode::IsADirectory => Self::IsADirectory,
            ClientErrorCode::SessionInvalidated => Self::SessionInvalidated,
            ClientErrorCode::Cancelled => Self::Cancelled,
            ClientErrorCode::Unsupported => Self::Unsupported,
            ClientErrorCode::WrongPassword => Self::WrongPassword,
            ClientErrorCode::UnsupportedCardType => Self::UnsupportedCardType,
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
pub enum WatchEventKindDto {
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

impl From<model::WatchEventKind> for WatchEventKindDto {
    fn from(v: model::WatchEventKind) -> Self {
        match v {
            model::WatchEventKind::HostChanged => Self::HostChanged,
            model::WatchEventKind::OperationUpdated => Self::OperationUpdated,
            model::WatchEventKind::DomainConverged => Self::DomainConverged,
            model::WatchEventKind::DomainSyncProgress => Self::DomainSyncProgress,
            model::WatchEventKind::SpaceChanged => Self::SpaceChanged,
            model::WatchEventKind::ResourceUpdated => Self::ResourceUpdated,
            model::WatchEventKind::OutboxUpdated => Self::OutboxUpdated,
            model::WatchEventKind::PairingUpdated => Self::PairingUpdated,
            model::WatchEventKind::InvitationUpdated => Self::InvitationUpdated,
            model::WatchEventKind::PeerSynced => Self::PeerSynced,
            model::WatchEventKind::LocalRetired => Self::LocalRetired,
            model::WatchEventKind::RealtimeDelta => Self::RealtimeDelta,
            model::WatchEventKind::RealtimePresence => Self::RealtimePresence,
            model::WatchEventKind::MemberChannelMessage => Self::MemberChannelMessage,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainSyncPhaseDto {
    Idle,
    WaitingPeer,
    WaitingHost,
    Connecting,
    SyncingMetadata,
    SyncingBodies,
}

impl From<model::DomainSyncPhaseKind> for DomainSyncPhaseDto {
    fn from(v: model::DomainSyncPhaseKind) -> Self {
        match v {
            model::DomainSyncPhaseKind::Idle => Self::Idle,
            model::DomainSyncPhaseKind::WaitingPeer => Self::WaitingPeer,
            model::DomainSyncPhaseKind::WaitingHost => Self::WaitingHost,
            model::DomainSyncPhaseKind::Connecting => Self::Connecting,
            model::DomainSyncPhaseKind::SyncingMetadata => Self::SyncingMetadata,
            model::DomainSyncPhaseKind::SyncingBodies => Self::SyncingBodies,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleKindDto {
    Pairing,
    Invitation,
    RecoveryAssist,
}

impl From<model::BundleKind> for BundleKindDto {
    fn from(v: model::BundleKind) -> Self {
        match v {
            model::BundleKind::Pairing => Self::Pairing,
            model::BundleKind::Invitation => Self::Invitation,
            model::BundleKind::RecoveryAssist => Self::RecoveryAssist,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundlePreviewDto {
    pub kind: BundleKindDto,
    pub id_hex: String,
    pub user_hex: Option<String>,
    pub addrs: Vec<String>,
}

impl From<model::BundlePreview> for BundlePreviewDto {
    fn from(v: model::BundlePreview) -> Self {
        Self {
            kind: v.kind.into(),
            id_hex: v.id_hex,
            user_hex: v.user_hex,
            addrs: v.addrs,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSyncProgressDto {
    pub domain_hex: String,
    pub phase: DomainSyncPhaseDto,
    pub meta_done: u64,
    pub meta_total: u64,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

impl From<model::DomainSyncProgressInfo> for DomainSyncProgressDto {
    fn from(v: model::DomainSyncProgressInfo) -> Self {
        Self {
            domain_hex: v.domain_hex,
            phase: v.phase.into(),
            meta_done: v.meta_done,
            meta_total: v.meta_total,
            files_done: v.files_done,
            files_total: v.files_total,
            bytes_done: v.bytes_done,
            bytes_total: v.bytes_total,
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
    pub service_events: Vec<super::ServiceEventDto>,
    pub next_cursor: u64,
    pub lagged: bool,
    pub fault: Option<ClientErrorDto>,
}

impl From<model::WatchBatch> for WatchBatchDto {
    fn from(v: model::WatchBatch) -> Self {
        Self {
            events: v.events.into_iter().map(Into::into).collect(),
            service_events: v.service_events.into_iter().map(Into::into).collect(),
            next_cursor: v.next_cursor,
            lagged: v.lagged,
            fault: v.fault.map(Into::into),
        }
    }
}
