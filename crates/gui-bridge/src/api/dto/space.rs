use space_os::runtime_services::model;

use super::common::MemberRoleDto;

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
    pub is_personal: bool,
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
            is_personal: v.is_personal,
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
