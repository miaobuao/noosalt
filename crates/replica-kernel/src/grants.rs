use protocol_crypto::{
    DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_public_key,
    verify_ed25519_signature,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{
    AccessDomainId, DeviceRef, DomainControlId, Ed25519Signature, InvitationId, ProtocolProfileId,
    SpaceId, UserId,
};

use crate::RuleError;
use crate::authority::Role;

/// Target restriction on an invitation/admission capability token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantAudience {
    /// Only the specified user may claim this grant (single-use).
    Targeted(UserId),
    /// Any user may claim this grant, optionally capped at `max_uses` total admissions.
    Open { max_uses: Option<u32> },
}

impl GrantAudience {
    pub fn expected_user(&self) -> Option<UserId> {
        match self {
            Self::Targeted(user) => Some(*user),
            Self::Open { .. } => None,
        }
    }

    pub fn max_uses(&self) -> Option<u32> {
        match self {
            Self::Targeted(_) => Some(1),
            Self::Open { max_uses } => *max_uses,
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self, Self::Open { .. })
    }
}

impl WireValue for GrantAudience {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Targeted(user) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                user.encode(encoder);
            }
            Self::Open { max_uses } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                match max_uses {
                    Some(n) => encoder.unsigned(u64::from(*n)),
                    None => encoder.null(),
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Targeted(UserId::decode(decoder)?)),
            1 => {
                let raw = decoder.optional_unsigned()?;
                let max_uses = match raw {
                    None => None,
                    Some(0) => return Err(DecodeError::InvalidValue),
                    Some(n) => Some(u32::try_from(n).map_err(|_| DecodeError::InvalidValue)?),
                };
                Ok(Self::Open { max_uses })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Strongly-typed capability action authorized by `SignedGrantV1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GrantAction {
    AdmitMember {
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        space: Option<SpaceId>,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
    },
    /// Scoped write delegation for one specific `resource` in `domain`.
    WriteResource {
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        resource: protocol_types::ResourceId,
        grantee: UserId,
    },
}

impl GrantAction {
    pub(crate) fn validate_structure(&self) -> Result<(), RuleError> {
        match self {
            Self::AdmitMember {
                domain,
                space,
                role,
                audience,
                ..
            } => {
                if *role == Role::Owner {
                    return Err(RuleError::InvalidChange);
                }
                if space.is_some_and(|s| s.default_domain() != *domain) {
                    return Err(RuleError::WrongScope);
                }
                if let GrantAudience::Open { max_uses: Some(0) } = audience {
                    return Err(RuleError::InvalidChange);
                }
                Ok(())
            }
            Self::WriteResource { .. } => Ok(()),
        }
    }
}

impl WireValue for GrantAction {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AdmitMember {
                domain,
                domain_genesis,
                space,
                role,
                include_history,
                audience,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                match space {
                    Some(space) => space.encode(encoder),
                    None => encoder.null(),
                }
                role.encode(encoder);
                encoder.boolean(*include_history);
                audience.encode(encoder);
            }
            Self::WriteResource {
                domain,
                domain_genesis,
                resource,
                grantee,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                resource.encode(encoder);
                grantee.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (8, 0) => {
                let domain = AccessDomainId::decode(decoder)?;
                let domain_genesis = DomainControlId::decode(decoder)?;
                let space: Option<SpaceId> = decoder.optional()?;
                if space.is_some_and(|s| s.default_domain() != domain) {
                    return Err(DecodeError::InvalidValue);
                }
                let role = Role::decode(decoder)?;
                if role == Role::Owner {
                    return Err(DecodeError::InvalidValue);
                }
                let include_history = decoder.boolean()?;
                let audience = GrantAudience::decode(decoder)?;
                Ok(Self::AdmitMember {
                    domain,
                    domain_genesis,
                    space,
                    role,
                    include_history,
                    audience,
                })
            }
            (6, 1) => Ok(Self::WriteResource {
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                resource: protocol_types::ResourceId::decode(decoder)?,
                grantee: UserId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Borrowed view of `GrantAction::AdmitMember` fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmitMemberAction<'a> {
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub space: Option<SpaceId>,
    pub role: Role,
    pub include_history: bool,
    pub audience: &'a GrantAudience,
}

/// Value view of `GrantAction::WriteResource` fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriteResourceAction {
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub resource: protocol_types::ResourceId,
    pub grantee: UserId,
}

/// Delegated, self-authenticating capability token signed by an authorized issuer device.
///
/// The issuer signs `ticket_public_key` (derived from an out-of-band `CeremonySecret`),
/// allowing any active `Owner` or `Manager` in the domain to verify ticket proof-of-possession
/// and redeem or sponsor admission without needing pre-shared invitation state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedGrantV1 {
    pub grant_id: InvitationId,
    pub protocol_profile: ProtocolProfileId,
    pub issuer: DeviceRef,
    pub ticket_public_key: [u8; 32],
    pub expires_at_unix_secs: Option<u64>,
    pub action: GrantAction,
    pub signature: Ed25519Signature,
}

impl SignedGrantV1 {
    pub fn sign(
        grant_id: InvitationId,
        protocol_profile: ProtocolProfileId,
        issuer: DeviceRef,
        ticket_public_key: [u8; 32],
        expires_at_unix_secs: Option<u64>,
        action: GrantAction,
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        if signer.device_id() != issuer.subject.device {
            return Err(RuleError::WrongSubject);
        }
        verify_ed25519_public_key(&ticket_public_key)?;
        action.validate_structure()?;
        let mut grant = Self {
            grant_id,
            protocol_profile,
            issuer,
            ticket_public_key,
            expires_at_unix_secs,
            action,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        grant.signature =
            signer.sign_device(DeviceSigningPurpose::SignedGrant, &grant.body_bytes())?;
        Ok(grant)
    }

    pub fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(7);
        SchemaVersion.encode(&mut encoder);
        self.grant_id.encode(&mut encoder);
        self.protocol_profile.encode(&mut encoder);
        self.issuer.encode(&mut encoder);
        encoder.bytes(&self.ticket_public_key);
        match self.expires_at_unix_secs {
            Some(ts) => encoder.unsigned(ts),
            None => encoder.null(),
        }
        self.action.encode(&mut encoder);
        encoder.into_bytes()
    }

    /// Verify structural invariants, ticket verification key validity, and issuer signature.
    pub fn verify_signature(&self) -> Result<(), RuleError> {
        verify_ed25519_public_key(&self.ticket_public_key)?;
        self.action.validate_structure()?;
        verify_ed25519_signature(
            self.issuer.subject.device.as_bytes(),
            SigningDomain::SignedGrant,
            &self.body_bytes(),
            &self.signature,
        )?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn sign_write_resource(
        grant_id: InvitationId,
        protocol_profile: ProtocolProfileId,
        issuer: DeviceRef,
        ticket_public_key: [u8; 32],
        expires_at_unix_secs: Option<u64>,
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        resource: protocol_types::ResourceId,
        grantee: UserId,
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        Self::sign(
            grant_id,
            protocol_profile,
            issuer,
            ticket_public_key,
            expires_at_unix_secs,
            GrantAction::WriteResource {
                domain,
                domain_genesis,
                resource,
                grantee,
            },
            signer,
        )
    }

    pub fn admit_member(&self) -> Option<AdmitMemberAction<'_>> {
        match &self.action {
            GrantAction::AdmitMember {
                domain,
                domain_genesis,
                space,
                role,
                include_history,
                audience,
            } => Some(AdmitMemberAction {
                domain: *domain,
                domain_genesis: *domain_genesis,
                space: *space,
                role: *role,
                include_history: *include_history,
                audience,
            }),
            GrantAction::WriteResource { .. } => None,
        }
    }

    pub fn write_resource(&self) -> Option<WriteResourceAction> {
        match &self.action {
            GrantAction::WriteResource {
                domain,
                domain_genesis,
                resource,
                grantee,
            } => Some(WriteResourceAction {
                domain: *domain,
                domain_genesis: *domain_genesis,
                resource: *resource,
                grantee: *grantee,
            }),
            GrantAction::AdmitMember { .. } => None,
        }
    }
}

impl WireValue for SignedGrantV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.grant_id.encode(encoder);
        self.protocol_profile.encode(encoder);
        self.issuer.encode(encoder);
        encoder.bytes(&self.ticket_public_key);
        match self.expires_at_unix_secs {
            Some(ts) => encoder.unsigned(ts),
            None => encoder.null(),
        }
        self.action.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let grant_id = InvitationId::decode(decoder)?;
        let protocol_profile = ProtocolProfileId::decode(decoder)?;
        let issuer = DeviceRef::decode(decoder)?;
        let ticket_public_key: [u8; 32] = decoder.fixed_bytes()?;
        verify_ed25519_public_key(&ticket_public_key).map_err(|_| DecodeError::InvalidValue)?;
        let expires_at_unix_secs = decoder.optional_unsigned()?;
        let action = GrantAction::decode(decoder)?;
        let signature = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            grant_id,
            protocol_profile,
            issuer,
            ticket_public_key,
            expires_at_unix_secs,
            action,
            signature,
        })
    }
}
