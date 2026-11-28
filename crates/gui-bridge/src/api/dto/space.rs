use std::num::NonZeroU32;

use space_os::runtime_services::model;

use super::common::{ClientErrorCodeDto, ClientErrorDto, GrantableRoleDto, MemberRoleDto};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApproverPairingPhaseDto {
    Offered,
    Verified,
    Approved,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolleePairingPhaseDto {
    ApproverVerified,
    Enrolled,
    Rejected,
}

impl From<model::EnrolleePairingPhaseKind> for EnrolleePairingPhaseDto {
    fn from(v: model::EnrolleePairingPhaseKind) -> Self {
        match v {
            model::EnrolleePairingPhaseKind::ApproverVerified => Self::ApproverVerified,
            model::EnrolleePairingPhaseKind::Enrolled => Self::Enrolled,
            model::EnrolleePairingPhaseKind::Rejected => Self::Rejected,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationPhaseDto {
    Admitted,
    PendingHost,
    Rejected,
}

impl From<model::InvitationPhaseKind> for InvitationPhaseDto {
    fn from(v: model::InvitationPhaseKind) -> Self {
        match v {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantLifecycleDto {
    Active,
    Revoked,
    Exhausted,
    Expired,
}

impl From<model::GrantLifecycleKind> for GrantLifecycleDto {
    fn from(v: model::GrantLifecycleKind) -> Self {
        match v {
            model::GrantLifecycleKind::Active => Self::Active,
            model::GrantLifecycleKind::Revoked => Self::Revoked,
            model::GrantLifecycleKind::Exhausted => Self::Exhausted,
            model::GrantLifecycleKind::Expired => Self::Expired,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantAudienceSpecDto {
    pub kind: GrantAudienceDto,
    pub target_user_hex: Option<String>,
    pub max_uses: Option<u32>,
}

impl TryFrom<GrantAudienceSpecDto> for model::GrantAudienceInfo {
    type Error = ClientErrorDto;

    fn try_from(v: GrantAudienceSpecDto) -> Result<Self, Self::Error> {
        let invalid = |message: &str| ClientErrorDto {
            code: ClientErrorCodeDto::InvalidInput,
            message: message.to_owned(),
        };
        match (v.kind, v.target_user_hex, v.max_uses) {
            (GrantAudienceDto::Targeted, Some(user_hex), None) => {
                let trimmed = user_hex.trim();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "target_user_hex is required for Targeted grant audience",
                    ));
                }
                Ok(Self::Targeted {
                    user_hex: trimmed.to_owned(),
                })
            }
            (GrantAudienceDto::Targeted, None, _) => Err(invalid(
                "target_user_hex is required for Targeted grant audience",
            )),
            (GrantAudienceDto::Targeted, Some(_), Some(_)) => Err(invalid(
                "max_uses is not allowed for Targeted grant audience",
            )),
            (GrantAudienceDto::Open, Some(_), _) => Err(invalid(
                "target_user_hex is not allowed for Open grant audience",
            )),
            (GrantAudienceDto::Open, None, max_uses) => {
                let validated_max_uses = match max_uses {
                    Some(raw) => Some(
                        NonZeroU32::new(raw)
                            .ok_or_else(|| invalid("max_uses must be at least 1"))?,
                    ),
                    None => None,
                };
                Ok(Self::Open {
                    max_uses: validated_max_uses,
                })
            }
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
    pub role: Option<MemberRoleDto>,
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
            role: v.role.map(Into::into),
            member_count: v.member_count,
            crypto_ready: v.crypto_ready,
            is_personal: v.is_personal,
            icon_data_url: v.icon_data_url,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberAvatarDto {
    pub digest: String,
    pub file_name: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub animated: bool,
}

impl From<model::MemberAvatarInfo> for MemberAvatarDto {
    fn from(v: model::MemberAvatarInfo) -> Self {
        Self {
            digest: v.digest,
            file_name: v.file_name,
            mime: v.mime,
            width: v.width,
            height: v.height,
            size_bytes: v.size_bytes,
            animated: v.animated,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileTextUpdateKindDto {
    Keep,
    Set,
    Clear,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileTextUpdateDto {
    pub kind: ProfileTextUpdateKindDto,
    pub value: Option<String>,
}

impl TryFrom<ProfileTextUpdateDto> for model::ProfileTextUpdate {
    type Error = ClientErrorDto;

    fn try_from(v: ProfileTextUpdateDto) -> Result<Self, Self::Error> {
        let invalid = |message: &str| ClientErrorDto {
            code: ClientErrorCodeDto::InvalidInput,
            message: message.to_owned(),
        };
        match (v.kind, v.value) {
            (ProfileTextUpdateKindDto::Keep, None) => Ok(Self::Keep),
            (ProfileTextUpdateKindDto::Clear, None) => Ok(Self::Clear),
            (ProfileTextUpdateKindDto::Set, Some(text)) => Ok(Self::Set(text)),
            (ProfileTextUpdateKindDto::Set, None) => {
                Err(invalid("value is required for Set profile text update"))
            }
            (ProfileTextUpdateKindDto::Keep | ProfileTextUpdateKindDto::Clear, Some(_)) => Err(
                invalid("value is not allowed for Keep/Clear profile text update"),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileAvatarUpdateKindDto {
    Keep,
    SetBytes,
    Clear,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileAvatarUpdateDto {
    pub kind: ProfileAvatarUpdateKindDto,
    pub bytes: Option<Vec<u8>>,
}

impl TryFrom<ProfileAvatarUpdateDto> for model::ProfileAvatarUpdate {
    type Error = ClientErrorDto;

    fn try_from(v: ProfileAvatarUpdateDto) -> Result<Self, Self::Error> {
        let invalid = |message: &str| ClientErrorDto {
            code: ClientErrorCodeDto::InvalidInput,
            message: message.to_owned(),
        };
        match (v.kind, v.bytes) {
            (ProfileAvatarUpdateKindDto::Keep, None) => Ok(Self::Keep),
            (ProfileAvatarUpdateKindDto::Clear, None) => Ok(Self::Clear),
            (ProfileAvatarUpdateKindDto::SetBytes, Some(bytes)) => Ok(Self::SetBytes(bytes)),
            (ProfileAvatarUpdateKindDto::SetBytes, None) => Err(invalid(
                "bytes is required for SetBytes profile avatar update",
            )),
            (ProfileAvatarUpdateKindDto::Keep | ProfileAvatarUpdateKindDto::Clear, Some(_)) => Err(
                invalid("bytes is not allowed for Keep/Clear profile avatar update"),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityActionGroupDto {
    SpaceLifecycle,
    AccountAndDevice,
}

impl From<SecurityActionGroupDto> for model::SecurityActionGroupKind {
    fn from(v: SecurityActionGroupDto) -> Self {
        match v {
            SecurityActionGroupDto::SpaceLifecycle => Self::SpaceLifecycle,
            SecurityActionGroupDto::AccountAndDevice => Self::AccountAndDevice,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberDto {
    pub user_hex: String,
    pub role: MemberRoleDto,
    pub display_name: Option<String>,
    pub profile_name: Option<String>,
    pub local_alias: Option<String>,
    pub avatar: Option<MemberAvatarDto>,
    pub has_space_name_override: bool,
    pub has_space_avatar_override: bool,
}

impl From<model::MemberInfo> for MemberDto {
    fn from(v: model::MemberInfo) -> Self {
        Self {
            user_hex: v.user_hex,
            role: v.role.into(),
            display_name: v.display_name,
            profile_name: v.profile_name,
            local_alias: v.local_alias,
            avatar: v.avatar.map(Into::into),
            has_space_name_override: v.has_space_name_override,
            has_space_avatar_override: v.has_space_avatar_override,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelfProfileDto {
    pub default_display_name: Option<String>,
    pub default_avatar: Option<MemberAvatarDto>,
    pub space_display_name: Option<String>,
    pub space_avatar: Option<MemberAvatarDto>,
    pub has_space_name_override: bool,
    pub has_space_avatar_override: bool,
}

impl From<model::SelfProfileInfo> for SelfProfileDto {
    fn from(v: model::SelfProfileInfo) -> Self {
        Self {
            default_display_name: v.default_display_name,
            default_avatar: v.default_avatar.map(Into::into),
            space_display_name: v.space_display_name,
            space_avatar: v.space_avatar.map(Into::into),
            has_space_name_override: v.has_space_name_override,
            has_space_avatar_override: v.has_space_avatar_override,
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
pub struct PairingCandidateDto {
    pub user_hex: String,
    pub device_hex: String,
}

impl From<model::PairingCandidateInfo> for PairingCandidateDto {
    fn from(v: model::PairingCandidateInfo) -> Self {
        Self {
            user_hex: v.user_hex,
            device_hex: v.device_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproverPairingDto {
    pub ceremony_hex: String,
    pub phase: ApproverPairingPhaseDto,
    pub candidate: Option<PairingCandidateDto>,
}

impl From<model::ApproverPairingInfo> for ApproverPairingDto {
    fn from(v: model::ApproverPairingInfo) -> Self {
        let (phase, candidate) = match v.state {
            model::ApproverPairingStateInfo::Offered => (ApproverPairingPhaseDto::Offered, None),
            model::ApproverPairingStateInfo::Verified { candidate } => {
                (ApproverPairingPhaseDto::Verified, Some(candidate.into()))
            }
            model::ApproverPairingStateInfo::Approved { candidate } => {
                (ApproverPairingPhaseDto::Approved, Some(candidate.into()))
            }
            model::ApproverPairingStateInfo::Rejected { candidate } => {
                (ApproverPairingPhaseDto::Rejected, candidate.map(Into::into))
            }
        };
        Self {
            ceremony_hex: v.ceremony_hex,
            phase,
            candidate,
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
    pub role: GrantableRoleDto,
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
            expires_at_unix_secs: v.expires_at_unix_secs.map(std::num::NonZeroU64::get),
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
    pub role: GrantableRoleDto,
    pub include_history: bool,
    pub audience_kind: GrantAudienceDto,
    pub target_user_hex: Option<String>,
    pub max_uses: Option<u32>,
    pub expires_at_unix_secs: Option<u64>,
    pub uses: u32,
    pub lifecycle: GrantLifecycleDto,
}

impl From<model::SpaceGrantInfo> for SpaceGrantDto {
    fn from(v: model::SpaceGrantInfo) -> Self {
        let (audience_kind, target_user_hex, max_uses) = match v.audience {
            model::GrantAudienceInfo::Targeted { user_hex } => {
                (GrantAudienceDto::Targeted, Some(user_hex), None)
            }
            model::GrantAudienceInfo::Open { max_uses } => (
                GrantAudienceDto::Open,
                None,
                max_uses.map(std::num::NonZeroU32::get),
            ),
        };
        Self {
            grant_id_hex: v.grant_id_hex,
            domain_hex: v.domain_hex,
            space_hex: v.space_hex,
            issuer_hex: v.issuer_hex,
            role: v.role.into(),
            include_history: v.include_history,
            audience_kind,
            target_user_hex,
            max_uses,
            expires_at_unix_secs: v.expires_at_unix_secs.map(std::num::NonZeroU64::get),
            uses: v.uses,
            lifecycle: v.lifecycle.into(),
        }
    }
}
