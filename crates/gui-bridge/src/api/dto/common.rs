use std::fmt;

use space_os::runtime_services::{ClientError, ClientErrorCode, model};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientErrorCodeDto {
    InvalidInput,
    NotFound,
    AlreadyExists,
    DuplicateAccount,
    PermissionDenied,
    PermissionPromptRequired,
    ResourceExhausted,
    Timeout,
    KeyHostUnavailable,
    StorageBusy,
    StorageCorrupt,
    StorageVersionTooNew,
    DiskFull,
    QuotaExceeded,
    IndeterminateCommit,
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
            ClientErrorCode::PermissionPromptRequired => Self::PermissionPromptRequired,
            ClientErrorCode::ResourceExhausted => Self::ResourceExhausted,
            ClientErrorCode::Timeout => Self::Timeout,
            ClientErrorCode::KeyHostUnavailable => Self::KeyHostUnavailable,
            ClientErrorCode::StorageBusy => Self::StorageBusy,
            ClientErrorCode::StorageCorrupt => Self::StorageCorrupt,
            ClientErrorCode::StorageVersionTooNew => Self::StorageVersionTooNew,
            ClientErrorCode::DiskFull => Self::DiskFull,
            ClientErrorCode::QuotaExceeded => Self::QuotaExceeded,
            ClientErrorCode::IndeterminateCommit => Self::IndeterminateCommit,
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

impl From<ClientErrorCodeDto> for ClientErrorCode {
    fn from(v: ClientErrorCodeDto) -> Self {
        match v {
            ClientErrorCodeDto::InvalidInput => Self::InvalidInput,
            ClientErrorCodeDto::NotFound => Self::NotFound,
            ClientErrorCodeDto::AlreadyExists => Self::AlreadyExists,
            ClientErrorCodeDto::DuplicateAccount => Self::DuplicateAccount,
            ClientErrorCodeDto::PermissionDenied => Self::PermissionDenied,
            ClientErrorCodeDto::PermissionPromptRequired => Self::PermissionPromptRequired,
            ClientErrorCodeDto::ResourceExhausted => Self::ResourceExhausted,
            ClientErrorCodeDto::Timeout => Self::Timeout,
            ClientErrorCodeDto::KeyHostUnavailable => Self::KeyHostUnavailable,
            ClientErrorCodeDto::StorageBusy => Self::StorageBusy,
            ClientErrorCodeDto::StorageCorrupt => Self::StorageCorrupt,
            ClientErrorCodeDto::StorageVersionTooNew => Self::StorageVersionTooNew,
            ClientErrorCodeDto::DiskFull => Self::DiskFull,
            ClientErrorCodeDto::QuotaExceeded => Self::QuotaExceeded,
            ClientErrorCodeDto::IndeterminateCommit => Self::IndeterminateCommit,
            ClientErrorCodeDto::StorageError => Self::StorageError,
            ClientErrorCodeDto::MissingObject => Self::MissingObject,
            ClientErrorCodeDto::NetworkError => Self::NetworkError,
            ClientErrorCodeDto::DeviceRetired => Self::DeviceRetired,
            ClientErrorCodeDto::Conflict => Self::Conflict,
            ClientErrorCodeDto::ReadOnly => Self::ReadOnly,
            ClientErrorCodeDto::NotADirectory => Self::NotADirectory,
            ClientErrorCodeDto::IsADirectory => Self::IsADirectory,
            ClientErrorCodeDto::SessionInvalidated => Self::SessionInvalidated,
            ClientErrorCodeDto::Cancelled => Self::Cancelled,
            ClientErrorCodeDto::Unsupported => Self::Unsupported,
            ClientErrorCodeDto::WrongPassword => Self::WrongPassword,
            ClientErrorCodeDto::UnsupportedCardType => Self::UnsupportedCardType,
            ClientErrorCodeDto::Internal => Self::Internal,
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
pub enum NodeIdentityStateDto {
    Uninitialized,
    Locked,
    Unlocked,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantableRoleDto {
    Manager,
    Editor,
    Viewer,
}

impl From<model::GrantableRoleKind> for GrantableRoleDto {
    fn from(v: model::GrantableRoleKind) -> Self {
        match v {
            model::GrantableRoleKind::Manager => Self::Manager,
            model::GrantableRoleKind::Editor => Self::Editor,
            model::GrantableRoleKind::Viewer => Self::Viewer,
        }
    }
}

impl From<GrantableRoleDto> for model::GrantableRoleKind {
    fn from(v: GrantableRoleDto) -> Self {
        match v {
            GrantableRoleDto::Manager => Self::Manager,
            GrantableRoleDto::Editor => Self::Editor,
            GrantableRoleDto::Viewer => Self::Viewer,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchEventKindDto {
    HostChanged,
    DomainConverged,
    SpaceChanged,
    ResourceUpdated,
    OutboxUpdated,
    PairingUpdated,
    InvitationUpdated,
    LocalRetired,
}

impl From<model::WatchEventKind> for WatchEventKindDto {
    fn from(v: model::WatchEventKind) -> Self {
        match v {
            model::WatchEventKind::HostChanged => Self::HostChanged,
            model::WatchEventKind::DomainConverged => Self::DomainConverged,
            model::WatchEventKind::SpaceChanged => Self::SpaceChanged,
            model::WatchEventKind::ResourceUpdated => Self::ResourceUpdated,
            model::WatchEventKind::OutboxUpdated => Self::OutboxUpdated,
            model::WatchEventKind::PairingUpdated => Self::PairingUpdated,
            model::WatchEventKind::InvitationUpdated => Self::InvitationUpdated,
            model::WatchEventKind::LocalRetired => Self::LocalRetired,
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
    pub service_directives: Vec<super::ServiceBusDirectiveDto>,
    pub next_cursor: u64,
    pub lagged: bool,
    pub fault: Option<ClientErrorDto>,
}

impl From<model::WatchBatch> for WatchBatchDto {
    fn from(v: model::WatchBatch) -> Self {
        Self {
            events: v.events.into_iter().map(Into::into).collect(),
            service_events: v.service_events.into_iter().map(Into::into).collect(),
            service_directives: v.service_directives.into_iter().map(Into::into).collect(),
            next_cursor: v.next_cursor,
            lagged: v.lagged,
            fault: v.fault.map(Into::into),
        }
    }
}
