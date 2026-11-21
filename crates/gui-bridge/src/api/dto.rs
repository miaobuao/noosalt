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
pub enum GrantAudienceDto {
    Targeted,
    Open,
}

impl From<model::GrantAudienceKind> for GrantAudienceDto {
    fn from(v: model::GrantAudienceKind) -> Self {
        match v {
            model::GrantAudienceKind::Targeted => Self::Targeted,
            model::GrantAudienceKind::Open => Self::Open,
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
pub struct PreparedEncryptedRecoveryCardDto {
    pub preparation_id: String,
    pub user_hex: String,
    pub card_id_hex: String,
    pub card_type: String,
    pub hint: Option<String>,
    pub card_bytes: Vec<u8>,
    pub card_armor: String,
}

impl From<model::PreparedEncryptedRecoveryCard> for PreparedEncryptedRecoveryCardDto {
    fn from(v: model::PreparedEncryptedRecoveryCard) -> Self {
        Self {
            preparation_id: v.preparation_id,
            user_hex: v.user_hex,
            card_id_hex: v.card_id_hex,
            card_type: v.card_type,
            hint: v.hint,
            card_bytes: v.card_bytes,
            card_armor: v.card_armor,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCardPreviewDto {
    pub card_type: String,
    pub user_hex: String,
    pub hint: Option<String>,
}

impl From<model::RecoveryCardPreview> for RecoveryCardPreviewDto {
    fn from(v: model::RecoveryCardPreview) -> Self {
        Self {
            card_type: v.card_type,
            user_hex: v.user_hex,
            hint: v.hint,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfoDto {
    pub device_hex: String,
    pub endpoint_hex: String,
    pub is_local: bool,
    pub is_management_host: bool,
    pub is_retired: bool,
}

impl From<model::DeviceInfo> for DeviceInfoDto {
    fn from(v: model::DeviceInfo) -> Self {
        Self {
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            is_local: v.is_local,
            is_management_host: v.is_management_host,
            is_retired: v.is_retired,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementActionResultDto {
    pub executed: bool,
    pub control_hex: Option<String>,
    pub operation_hex: Option<String>,
}

impl From<model::ManagementActionResult> for ManagementActionResultDto {
    fn from(v: model::ManagementActionResult) -> Self {
        Self {
            executed: v.executed,
            control_hex: v.control_hex,
            operation_hex: v.operation_hex,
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
    pub icon_data_url: Option<String>,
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
            icon_data_url: v.icon_data_url,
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
    pub hint_space_name: Option<String>,
}

impl From<model::InvitationClaimed> for InvitationClaimedDto {
    fn from(v: model::InvitationClaimed) -> Self {
        Self {
            invitation_hex: v.invitation_hex,
            domain_hex: v.domain_hex,
            phase: v.phase.into(),
            hint_space_name: v.hint_space_name,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingInvitationDto {
    pub invitation_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub hint_space_name: Option<String>,
    pub role: MemberRoleDto,
    pub include_history: bool,
    pub phase: InvitationPhaseDto,
    pub expires_at_unix_secs: Option<u64>,
    pub inviter_hex: String,
}

impl From<model::PendingInvitationInfo> for PendingInvitationDto {
    fn from(v: model::PendingInvitationInfo) -> Self {
        Self {
            invitation_hex: v.invitation_hex,
            domain_hex: v.domain_hex,
            space_hex: v.space_hex,
            hint_space_name: v.hint_space_name,
            role: v.role.into(),
            include_history: v.include_history,
            phase: v.phase.into(),
            expires_at_unix_secs: v.expires_at_unix_secs,
            inviter_hex: v.inviter_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceGrantDto {
    pub grant_id_hex: String,
    pub domain_hex: String,
    pub space_hex: Option<String>,
    pub issuer_hex: String,
    pub role: MemberRoleDto,
    pub include_history: bool,
    pub audience_kind: GrantAudienceDto,
    pub target_user_hex: Option<String>,
    pub max_uses: Option<u32>,
    pub expires_at_unix_secs: Option<u64>,
    pub uses: u32,
    pub revoked: bool,
    pub expired: bool,
    pub exhausted: bool,
}

impl From<model::SpaceGrantInfo> for SpaceGrantDto {
    fn from(v: model::SpaceGrantInfo) -> Self {
        Self {
            grant_id_hex: v.grant_id_hex,
            domain_hex: v.domain_hex,
            space_hex: v.space_hex,
            issuer_hex: v.issuer_hex,
            role: v.role.into(),
            include_history: v.include_history,
            audience_kind: v.audience_kind.into(),
            target_user_hex: v.target_user_hex,
            max_uses: v.max_uses,
            expires_at_unix_secs: v.expires_at_unix_secs,
            uses: v.uses,
            revoked: v.revoked,
            expired: v.expired,
            exhausted: v.exhausted,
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
pub struct AccountSessionDto {
    pub account_id: String,
    pub label: Option<String>,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
    pub node_id: Option<u64>,
    pub open_error_code: Option<ClientErrorCodeDto>,
    pub open_error: Option<String>,
    pub created_at_ms: u64,
}

impl From<model::AccountSessionInfo> for AccountSessionDto {
    fn from(v: model::AccountSessionInfo) -> Self {
        Self {
            account_id: v.account_id,
            label: v.label,
            user_hex: v.user_hex,
            device_hex: v.device_hex,
            node_id: v.node_id,
            open_error_code: v.open_error_code.map(Into::into),
            open_error: v.open_error,
            created_at_ms: v.created_at_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientThemeModeDto {
    #[default]
    System,
    Light,
    Dark,
}

impl From<model::ClientThemeMode> for ClientThemeModeDto {
    fn from(v: model::ClientThemeMode) -> Self {
        match v {
            model::ClientThemeMode::System => Self::System,
            model::ClientThemeMode::Light => Self::Light,
            model::ClientThemeMode::Dark => Self::Dark,
        }
    }
}

impl From<ClientThemeModeDto> for model::ClientThemeMode {
    fn from(v: ClientThemeModeDto) -> Self {
        match v {
            ClientThemeModeDto::System => Self::System,
            ClientThemeModeDto::Light => Self::Light,
            ClientThemeModeDto::Dark => Self::Dark,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientLocaleDto {
    #[default]
    System,
    EnUs,
    ZhCn,
}

impl From<model::ClientLocale> for ClientLocaleDto {
    fn from(v: model::ClientLocale) -> Self {
        match v {
            model::ClientLocale::System => Self::System,
            model::ClientLocale::EnUs => Self::EnUs,
            model::ClientLocale::ZhCn => Self::ZhCn,
        }
    }
}

impl From<ClientLocaleDto> for model::ClientLocale {
    fn from(v: ClientLocaleDto) -> Self {
        match v {
            ClientLocaleDto::System => Self::System,
            ClientLocaleDto::EnUs => Self::EnUs,
            ClientLocaleDto::ZhCn => Self::ZhCn,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientPreferencesDto {
    pub theme_mode: ClientThemeModeDto,
    pub locale: ClientLocaleDto,
}

impl From<model::ClientPreferences> for ClientPreferencesDto {
    fn from(v: model::ClientPreferences) -> Self {
        Self {
            theme_mode: v.theme_mode.into(),
            locale: v.locale.into(),
        }
    }
}

impl From<ClientPreferencesDto> for model::ClientPreferences {
    fn from(v: ClientPreferencesDto) -> Self {
        Self {
            theme_mode: v.theme_mode.into(),
            locale: v.locale.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountsWorkspaceDto {
    pub root_dir: String,
    pub active_account_id: String,
    pub accounts: Vec<AccountSessionDto>,
    pub preferences: ClientPreferencesDto,
}

impl From<model::AccountsWorkspace> for AccountsWorkspaceDto {
    fn from(v: model::AccountsWorkspace) -> Self {
        Self {
            root_dir: v.root_dir,
            active_account_id: v.active_account_id,
            accounts: v.accounts.into_iter().map(Into::into).collect(),
            preferences: v.preferences.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsNodeKindDto {
    File,
    Directory,
    CrdtDoc,
}

impl From<model::VfsNodeKind> for VfsNodeKindDto {
    fn from(v: model::VfsNodeKind) -> Self {
        match v {
            model::VfsNodeKind::File => Self::File,
            model::VfsNodeKind::Directory => Self::Directory,
            model::VfsNodeKind::CrdtDoc => Self::CrdtDoc,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsStatDto {
    pub path: String,
    pub kind: VfsNodeKindDto,
    pub size: u64,
    pub readonly: bool,
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
}

impl From<model::VfsStatInfo> for VfsStatDto {
    fn from(v: model::VfsStatInfo) -> Self {
        Self {
            path: v.path,
            kind: v.kind.into(),
            size: v.size,
            readonly: v.readonly,
            version_hex: v.version_hex,
            resource_hex: v.resource_hex,
            entry_hex: v.entry_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsDirEntryDto {
    pub name: String,
    pub kind: VfsNodeKindDto,
    pub size: u64,
    pub readonly: bool,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
}

impl From<model::VfsDirEntryInfo> for VfsDirEntryDto {
    fn from(v: model::VfsDirEntryInfo) -> Self {
        Self {
            name: v.name,
            kind: v.kind.into(),
            size: v.size,
            readonly: v.readonly,
            resource_hex: v.resource_hex,
            entry_hex: v.entry_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsMountDto {
    pub mount_point: String,
    pub readonly: bool,
    pub source: String,
}

impl From<model::VfsMountInfo> for VfsMountDto {
    fn from(v: model::VfsMountInfo) -> Self {
        Self {
            mount_point: v.mount_point,
            readonly: v.readonly,
            source: v.source,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppMountSpecDto {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

impl From<model::AppMountSpec> for AppMountSpecDto {
    fn from(v: model::AppMountSpec) -> Self {
        Self {
            mount_point: v.mount_point,
            space_subpath: v.space_subpath,
            writable: v.writable,
        }
    }
}

impl From<AppMountSpecDto> for model::AppMountSpec {
    fn from(v: AppMountSpecDto) -> Self {
        Self {
            mount_point: v.mount_point,
            space_subpath: v.space_subpath,
            writable: v.writable,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchModeDto {
    SingleInstance,
    MultiInstance,
}

impl From<model::LaunchModeKind> for LaunchModeDto {
    fn from(v: model::LaunchModeKind) -> Self {
        match v {
            model::LaunchModeKind::SingleInstance => Self::SingleInstance,
            model::LaunchModeKind::MultiInstance => Self::MultiInstance,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessKindDto {
    Gui,
    Service,
}

impl From<model::ProcessKindInfo> for ProcessKindDto {
    fn from(v: model::ProcessKindInfo) -> Self {
        match v {
            model::ProcessKindInfo::Gui => Self::Gui,
            model::ProcessKindInfo::Service => Self::Service,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageInstallStatusDto {
    BuiltIn,
    NotInstalled,
    Installed,
    UpdateAvailable,
}

impl From<model::PackageInstallStatusKind> for PackageInstallStatusDto {
    fn from(v: model::PackageInstallStatusKind) -> Self {
        match v {
            model::PackageInstallStatusKind::BuiltIn => Self::BuiltIn,
            model::PackageInstallStatusKind::NotInstalled => Self::NotInstalled,
            model::PackageInstallStatusKind::Installed => Self::Installed,
            model::PackageInstallStatusKind::UpdateAvailable => Self::UpdateAvailable,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileHandlerDto {
    pub id: String,
    pub actions: Vec<String>,
    pub mime_types: Vec<String>,
    pub extensions: Vec<String>,
}

impl From<model::FileHandlerInfo> for FileHandlerDto {
    fn from(v: model::FileHandlerInfo) -> Self {
        Self {
            id: v.id,
            actions: v.actions,
            mime_types: v.mime_types,
            extensions: v.extensions,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpecDto {
    pub id: String,
    pub entry: String,
    pub triggers: Vec<String>,
}

impl From<model::ServiceSpecInfo> for ServiceSpecDto {
    fn from(v: model::ServiceSpecInfo) -> Self {
        Self {
            id: v.id,
            entry: v.entry,
            triggers: v.triggers,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetKindDto {
    SpaceGraphical,
    SpaceRescue,
}

impl From<TargetKindDto> for model::TargetKindInfo {
    fn from(v: TargetKindDto) -> Self {
        match v {
            TargetKindDto::SpaceGraphical => Self::SpaceGraphical,
            TargetKindDto::SpaceRescue => Self::SpaceRescue,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitKindDto {
    Surface,
    Service,
    Oneshot,
}

impl From<model::UnitKindInfo> for UnitKindDto {
    fn from(v: model::UnitKindInfo) -> Self {
        match v {
            model::UnitKindInfo::Surface => Self::Surface,
            model::UnitKindInfo::Service => Self::Service,
            model::UnitKindInfo::Oneshot => Self::Oneshot,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitActivationDto {
    Manual,
    OnDemand,
    Eager,
}

impl From<model::UnitActivationInfo> for UnitActivationDto {
    fn from(v: model::UnitActivationInfo) -> Self {
        match v {
            model::UnitActivationInfo::Manual => Self::Manual,
            model::UnitActivationInfo::OnDemand => Self::OnDemand,
            model::UnitActivationInfo::Eager => Self::Eager,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitSummaryDto {
    pub id: String,
    pub kind: UnitKindDto,
    pub activation: UnitActivationDto,
    pub launch_mode: LaunchModeDto,
    pub provides: Vec<String>,
}

impl From<model::UnitSummaryInfo> for UnitSummaryDto {
    fn from(v: model::UnitSummaryInfo) -> Self {
        Self {
            id: v.id,
            kind: v.kind.into(),
            activation: v.activation.into(),
            launch_mode: v.launch_mode.into(),
            provides: v.provides,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSummaryDto {
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub entry: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
    pub description: Option<String>,
    pub ui_kit: bool,
    pub launch_mode: LaunchModeDto,
    pub built_in: bool,
    pub source_path: String,
    pub install_status: PackageInstallStatusDto,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: String,
    pub requested_mounts: Vec<AppMountSpecDto>,
    pub approved_mounts: Vec<AppMountSpecDto>,
    pub requested_capabilities: Vec<String>,
    pub approved_capabilities: Vec<String>,
    pub file_handlers: Vec<FileHandlerDto>,
    pub services: Vec<ServiceSpecDto>,
    pub provides: Vec<String>,
    pub units: Vec<UnitSummaryDto>,
}

impl From<model::PackageSummaryInfo> for PackageSummaryDto {
    fn from(v: model::PackageSummaryInfo) -> Self {
        Self {
            app_id: v.app_id,
            name: v.name,
            version: v.version,
            entry: v.entry,
            icon_data_url: v.icon_data_url,
            accent: v.accent,
            description: v.description,
            ui_kit: v.ui_kit,
            launch_mode: v.launch_mode.into(),
            built_in: v.built_in,
            source_path: v.source_path,
            install_status: v.install_status.into(),
            installed_hash_hex: v.installed_hash_hex,
            source_hash_hex: v.source_hash_hex,
            requested_mounts: v.requested_mounts.into_iter().map(Into::into).collect(),
            approved_mounts: v.approved_mounts.into_iter().map(Into::into).collect(),
            requested_capabilities: v.requested_capabilities,
            approved_capabilities: v.approved_capabilities,
            file_handlers: v.file_handlers.into_iter().map(Into::into).collect(),
            services: v.services.into_iter().map(Into::into).collect(),
            provides: v.provides,
            units: v.units.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenTargetDto {
    pub handle_id: String,
    pub path: String,
    pub display_path: String,
    pub name: String,
    pub mime: String,
    pub action: String,
    pub writable: bool,
}

impl From<model::OpenTargetInfo> for OpenTargetDto {
    fn from(v: model::OpenTargetInfo) -> Self {
        Self {
            handle_id: v.handle_id,
            path: v.path,
            display_path: v.display_path,
            name: v.name,
            mime: v.mime,
            action: v.action,
            writable: v.writable,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessSummaryDto {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKindDto,
    pub app_id: String,
    pub name: String,
    pub space_hex: String,
    pub built_in: bool,
    pub active_target: Option<OpenTargetDto>,
}

impl From<model::ProcessSummaryInfo> for ProcessSummaryDto {
    fn from(v: model::ProcessSummaryInfo) -> Self {
        Self {
            pid: v.pid,
            ppid: v.ppid,
            kind: v.kind.into(),
            app_id: v.app_id,
            name: v.name,
            space_hex: v.space_hex,
            built_in: v.built_in,
            active_target: v.active_target.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppBundleFileDto {
    pub path: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

impl From<model::AppBundleFileInfo> for AppBundleFileDto {
    fn from(v: model::AppBundleFileInfo) -> Self {
        Self {
            path: v.path,
            mime: v.mime,
            bytes: v.bytes,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchedProcessDto {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKindDto,
    pub app_id: String,
    pub name: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
    pub ui_kit: bool,
    pub launch_mode: LaunchModeDto,
    pub built_in: bool,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub app_files: Vec<AppBundleFileDto>,
    pub mounts: Vec<VfsMountDto>,
    pub capabilities: Vec<String>,
}

impl From<model::LaunchedProcessInfo> for LaunchedProcessDto {
    fn from(v: model::LaunchedProcessInfo) -> Self {
        Self {
            pid: v.pid,
            ppid: v.ppid,
            kind: v.kind.into(),
            app_id: v.app_id,
            name: v.name,
            icon_data_url: v.icon_data_url,
            accent: v.accent,
            ui_kit: v.ui_kit,
            launch_mode: v.launch_mode.into(),
            built_in: v.built_in,
            tree_hash_hex: v.tree_hash_hex,
            entry_path: v.entry_path,
            entry_html: v.entry_html,
            app_files: v.app_files.into_iter().map(Into::into).collect(),
            mounts: v.mounts.into_iter().map(Into::into).collect(),
            capabilities: v.capabilities,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingScopeDto {
    Global,
    Space,
}

impl From<model::BindingScopeKind> for BindingScopeDto {
    fn from(v: model::BindingScopeKind) -> Self {
        match v {
            model::BindingScopeKind::Global => Self::Global,
            model::BindingScopeKind::Space => Self::Space,
        }
    }
}

impl From<BindingScopeDto> for model::BindingScopeKind {
    fn from(v: BindingScopeDto) -> Self {
        match v {
            BindingScopeDto::Global => Self::Global,
            BindingScopeDto::Space => Self::Space,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingMatchKindDto {
    Contract,
    Extension,
    MimeExact,
    MimeFamily,
}

impl From<model::BindingMatchKindInfo> for BindingMatchKindDto {
    fn from(v: model::BindingMatchKindInfo) -> Self {
        match v {
            model::BindingMatchKindInfo::Contract => Self::Contract,
            model::BindingMatchKindInfo::Extension => Self::Extension,
            model::BindingMatchKindInfo::MimeExact => Self::MimeExact,
            model::BindingMatchKindInfo::MimeFamily => Self::MimeFamily,
        }
    }
}

impl From<BindingMatchKindDto> for model::BindingMatchKindInfo {
    fn from(v: BindingMatchKindDto) -> Self {
        match v {
            BindingMatchKindDto::Contract => Self::Contract,
            BindingMatchKindDto::Extension => Self::Extension,
            BindingMatchKindDto::MimeExact => Self::MimeExact,
            BindingMatchKindDto::MimeFamily => Self::MimeFamily,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingEntryDto {
    pub scope: BindingScopeDto,
    pub match_kind: BindingMatchKindDto,
    pub key: String,
    pub target_package_id: String,
    pub target_unit_id: Option<String>,
}

impl From<model::BindingEntryInfo> for BindingEntryDto {
    fn from(v: model::BindingEntryInfo) -> Self {
        Self {
            scope: v.scope.into(),
            match_kind: v.match_kind.into(),
            key: v.key,
            target_package_id: v.target_package_id,
            target_unit_id: v.target_unit_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenHandlerMatchTierDto {
    Exact,
    Family,
    Fallback,
}

impl From<model::OpenHandlerMatchTierKind> for OpenHandlerMatchTierDto {
    fn from(v: model::OpenHandlerMatchTierKind) -> Self {
        match v {
            model::OpenHandlerMatchTierKind::Exact => Self::Exact,
            model::OpenHandlerMatchTierKind::Family => Self::Family,
            model::OpenHandlerMatchTierKind::Fallback => Self::Fallback,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenHandlerCandidateDto {
    pub app_id: String,
    pub name: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
    pub built_in: bool,
    pub handler_id: String,
    pub tier: OpenHandlerMatchTierDto,
    pub match_reason: String,
}

impl From<model::OpenHandlerCandidateInfo> for OpenHandlerCandidateDto {
    fn from(v: model::OpenHandlerCandidateInfo) -> Self {
        Self {
            app_id: v.app_id,
            name: v.name,
            icon_data_url: v.icon_data_url,
            accent: v.accent,
            built_in: v.built_in,
            handler_id: v.handler_id,
            tier: v.tier.into(),
            match_reason: v.match_reason,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenDecisionDto {
    AutoLaunch,
    Choose,
    NoHandler,
}

impl From<model::OpenDecisionKind> for OpenDecisionDto {
    fn from(v: model::OpenDecisionKind) -> Self {
        match v {
            model::OpenDecisionKind::AutoLaunch => Self::AutoLaunch,
            model::OpenDecisionKind::Choose => Self::Choose,
            model::OpenDecisionKind::NoHandler => Self::NoHandler,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenResolutionDto {
    pub path: String,
    pub file_name: String,
    pub mime: String,
    pub extension: String,
    pub action: String,
    pub writable: bool,
    pub decision: OpenDecisionDto,
    pub auto_app_id: Option<String>,
    pub active_pref_scope: Option<BindingScopeDto>,
    pub active_pref_app_id: Option<String>,
    pub candidates: Vec<OpenHandlerCandidateDto>,
}

impl From<model::OpenResolutionInfo> for OpenResolutionDto {
    fn from(v: model::OpenResolutionInfo) -> Self {
        Self {
            path: v.path,
            file_name: v.file_name,
            mime: v.mime,
            extension: v.extension,
            action: v.action,
            writable: v.writable,
            decision: v.decision.into(),
            auto_app_id: v.auto_app_id,
            active_pref_scope: v.active_pref_scope.map(Into::into),
            active_pref_app_id: v.active_pref_app_id,
            candidates: v.candidates.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedOpenDto {
    pub reused_existing: bool,
    pub launched: Option<LaunchedProcessDto>,
    pub pid: u64,
    pub target: OpenTargetDto,
}

impl From<model::CommittedOpenInfo> for CommittedOpenDto {
    fn from(v: model::CommittedOpenInfo) -> Self {
        Self {
            reused_existing: v.reused_existing,
            launched: v.launched.map(Into::into),
            pid: v.pid,
            target: v.target.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageInstallOutcomeDto {
    pub summary: PackageSummaryDto,
    pub killed_pids: Vec<u64>,
}

impl From<model::PackageInstallOutcomeInfo> for PackageInstallOutcomeDto {
    fn from(v: model::PackageInstallOutcomeInfo) -> Self {
        Self {
            summary: v.summary.into(),
            killed_pids: v.killed_pids,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUninstallOutcomeDto {
    pub removed: bool,
    pub killed_pids: Vec<u64>,
}

impl From<model::PackageUninstallOutcomeInfo> for PackageUninstallOutcomeDto {
    fn from(v: model::PackageUninstallOutcomeInfo) -> Self {
        Self {
            removed: v.removed,
            killed_pids: v.killed_pids,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrdtDocStateDto {
    pub text: String,
    pub map_json: String,
    pub list_json: String,
    pub frontiers: Vec<String>,
    pub tips: Vec<String>,
    pub op_count: u64,
}

impl From<model::CrdtDocStateInfo> for CrdtDocStateDto {
    fn from(v: model::CrdtDocStateInfo) -> Self {
        Self {
            text: v.text,
            map_json: v.map_json,
            list_json: v.list_json,
            frontiers: v.frontiers,
            tips: v.tips,
            op_count: v.op_count,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrdtShallowExportDto {
    pub dest_path: String,
    pub byte_len: u64,
    pub state: CrdtDocStateDto,
}

impl From<model::CrdtShallowExportInfo> for CrdtShallowExportDto {
    fn from(v: model::CrdtShallowExportInfo) -> Self {
        Self {
            dest_path: v.dest_path,
            byte_len: v.byte_len,
            state: v.state.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsReadChunkDto {
    pub data: Vec<u8>,
    pub total_size: u64,
    pub eof: bool,
}

impl From<model::VfsReadChunkInfo> for VfsReadChunkDto {
    fn from(v: model::VfsReadChunkInfo) -> Self {
        Self {
            data: v.data,
            total_size: v.total_size,
            eof: v.eof,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsFileTipDto {
    pub version_hex: String,
    pub size: u64,
}

impl From<model::VfsFileTipInfo> for VfsFileTipDto {
    fn from(v: model::VfsFileTipInfo) -> Self {
        Self {
            version_hex: v.version_hex,
            size: v.size,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellExecDto {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: String,
}

impl From<model::ShellExecInfo> for ShellExecDto {
    fn from(v: model::ShellExecInfo) -> Self {
        Self {
            stdout: v.stdout,
            stderr: v.stderr,
            exit_code: v.exit_code,
            cwd: v.cwd,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellPtyStatusDto {
    Idle,
    Exited,
}

impl From<model::ShellPtyStatusKind> for ShellPtyStatusDto {
    fn from(v: model::ShellPtyStatusKind) -> Self {
        match v {
            model::ShellPtyStatusKind::Idle => Self::Idle,
            model::ShellPtyStatusKind::Exited => Self::Exited,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyOpenDto {
    pub pty_id: u64,
    pub status: ShellPtyStatusDto,
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
}

impl From<model::ShellPtyOpenInfo> for ShellPtyOpenDto {
    fn from(v: model::ShellPtyOpenInfo) -> Self {
        Self {
            pty_id: v.pty_id,
            status: v.status.into(),
            exit_code: v.exit_code,
            output: v.output,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyPollDto {
    pub status: ShellPtyStatusDto,
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
}

impl From<model::ShellPtyPollInfo> for ShellPtyPollDto {
    fn from(v: model::ShellPtyPollInfo) -> Self {
        Self {
            status: v.status.into(),
            exit_code: v.exit_code,
            output: v.output,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellCommandRecordDto {
    pub command: String,
    pub output: String,
    pub output_truncated: bool,
    pub exit_code: i32,
}

impl From<model::ShellCommandRecordInfo> for ShellCommandRecordDto {
    fn from(v: model::ShellCommandRecordInfo) -> Self {
        Self {
            command: v.command,
            output: v.output,
            output_truncated: v.output_truncated,
            exit_code: v.exit_code,
        }
    }
}
