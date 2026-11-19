use protocol_crypto::{
    CeremonySecret, DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_signature,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::replication::SessionRole;
use protocol_types::{
    AccessDomainId, DeviceRef, DomainControlId, Ed25519Signature, EndpointId, IdentityProfileId,
    InvitationId, ProtocolProfileId, SpaceId, Subject, UserId,
};

use super::{AuthenticatedConnection, decode_user_evidences, encode_evidences};
use crate::ControlStatus;
use crate::RuleError;
use crate::authority::Role;
use crate::control_evidence::{ControlEvidence, replay_user_identity};
use crate::identity::Identity;

/// Out-of-band signed capability token authorizing a user (or an expected user)
/// to claim membership in a `Domain` (and optional `Space`) with explicit
/// `Role` and history boundary.
#[derive(Debug, Eq, PartialEq)]
pub struct DomainInvitationV1 {
    pub invitation: InvitationId,
    pub secret: CeremonySecret,
    pub protocol_profile: ProtocolProfileId,
    pub inviter: DeviceRef,
    pub inviter_endpoint: EndpointId,
    pub inviter_controls: Vec<ControlEvidence>,
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub space: Option<SpaceId>,
    pub role: Role,
    pub include_history: bool,
    pub expected_user: Option<UserId>,
    pub signature: Ed25519Signature,
}

impl DomainInvitationV1 {
    #[expect(clippy::too_many_arguments)]
    pub fn sign(
        secret: CeremonySecret,
        protocol_profile: ProtocolProfileId,
        inviter: DeviceRef,
        inviter_endpoint: EndpointId,
        inviter_controls: Vec<ControlEvidence>,
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        space: Option<SpaceId>,
        role: Role,
        include_history: bool,
        expected_user: Option<UserId>,
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        if role == Role::Owner {
            return Err(RuleError::InvalidChange);
        }
        if let Some(space) = space
            && space.default_domain() != domain
        {
            return Err(RuleError::WrongScope);
        }
        if signer.device_id() != inviter.subject.device {
            return Err(RuleError::WrongSubject);
        }
        let mut invitation = Self {
            invitation: secret.invitation_id(),
            secret,
            protocol_profile,
            inviter,
            inviter_endpoint,
            inviter_controls,
            domain,
            domain_genesis,
            space,
            role,
            include_history,
            expected_user,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        invitation.signature = signer.sign_device(
            DeviceSigningPurpose::DomainInvitation,
            &invitation.signed_body_bytes(),
        )?;
        Ok(invitation)
    }

    pub fn signed_body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(10);
        SchemaVersion.encode(&mut encoder);
        self.invitation.encode(&mut encoder);
        self.protocol_profile.encode(&mut encoder);
        self.inviter.encode(&mut encoder);
        self.inviter_endpoint.encode(&mut encoder);
        self.domain.encode(&mut encoder);
        self.domain_genesis.encode(&mut encoder);
        match self.space {
            Some(space) => space.encode(&mut encoder),
            None => encoder.null(),
        }
        self.role.encode(&mut encoder);
        encoder.array(2);
        encoder.boolean(self.include_history);
        match self.expected_user {
            Some(user) => user.encode(&mut encoder),
            None => encoder.null(),
        }
        encoder.into_bytes()
    }

    /// Reconstruct the inviter's verified `Identity` from `inviter_controls`
    /// and check both structural invariants and the inviter's device signature.
    pub fn verify(
        &self,
        expected_identity_profile: IdentityProfileId,
    ) -> Result<Identity, RuleError> {
        if self.invitation != self.secret.invitation_id() || self.role == Role::Owner {
            return Err(RuleError::InvalidChange);
        }
        if self
            .space
            .is_some_and(|space| space.default_domain() != self.domain)
        {
            return Err(RuleError::WrongScope);
        }
        let identity = replay_user_identity(
            &self.inviter_controls,
            self.inviter.subject.user,
            expected_identity_profile,
        )?;
        if identity.status() == ControlStatus::Fork {
            return Err(RuleError::ControlFork);
        }
        identity.historical_device(self.inviter)?;
        identity.current_device(self.inviter.subject.device)?;
        verify_ed25519_signature(
            self.inviter.subject.device.as_bytes(),
            SigningDomain::DomainInvitation,
            &self.signed_body_bytes(),
            &self.signature,
        )?;
        Ok(identity)
    }
}

impl WireValue for DomainInvitationV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(14);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.bytes(self.secret.expose_secret());
        self.protocol_profile.encode(encoder);
        self.inviter.encode(encoder);
        self.inviter_endpoint.encode(encoder);
        encode_evidences(encoder, &self.inviter_controls);
        self.domain.encode(encoder);
        self.domain_genesis.encode(encoder);
        match self.space {
            Some(space) => space.encode(encoder),
            None => encoder.null(),
        }
        self.role.encode(encoder);
        encoder.boolean(self.include_history);
        match self.expected_user {
            Some(user) => user.encode(encoder),
            None => encoder.null(),
        }
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(14)?;
        SchemaVersion::decode(decoder)?;
        let invitation = InvitationId::decode(decoder)?;
        let secret = CeremonySecret::from_bytes(decoder.fixed_bytes()?);
        if secret.invitation_id() != invitation {
            return Err(DecodeError::InvalidValue);
        }
        let protocol_profile = ProtocolProfileId::decode(decoder)?;
        let inviter = DeviceRef::decode(decoder)?;
        let inviter_endpoint = EndpointId::decode(decoder)?;
        let inviter_controls = decode_user_evidences(decoder)?;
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
        Ok(Self {
            invitation,
            secret,
            protocol_profile,
            inviter,
            inviter_endpoint,
            inviter_controls,
            domain,
            domain_genesis,
            space,
            role,
            include_history: decoder.boolean()?,
            expected_user: decoder.optional()?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationHello {
    pub invitation: InvitationId,
    pub claimer_endpoint: EndpointId,
    pub claimer_challenge: [u8; 32],
}

impl InvitationHello {
    pub const ENCODED_LEN: usize = 104;
}

impl WireValue for InvitationHello {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        self.claimer_endpoint.encode(encoder);
        encoder.bytes(&self.claimer_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            invitation: InvitationId::decode(decoder)?,
            claimer_endpoint: EndpointId::decode(decoder)?,
            claimer_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationChallenge {
    pub invitation: InvitationId,
    pub inviter_endpoint: EndpointId,
    pub inviter_challenge: [u8; 32],
}

impl InvitationChallenge {
    pub const ENCODED_LEN: usize = 104;
}

impl WireValue for InvitationChallenge {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        self.inviter_endpoint.encode(encoder);
        encoder.bytes(&self.inviter_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            invitation: InvitationId::decode(decoder)?,
            inviter_endpoint: EndpointId::decode(decoder)?,
            inviter_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationTranscript {
    pub invitation: InvitationId,
    pub inviter_endpoint: EndpointId,
    pub inviter_challenge: [u8; 32],
    pub claimer_endpoint: EndpointId,
    pub claimer_challenge: [u8; 32],
    pub claimer: DeviceRef,
}

impl WireValue for InvitationTranscript {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        self.inviter_endpoint.encode(encoder);
        encoder.bytes(&self.inviter_challenge);
        self.claimer_endpoint.encode(encoder);
        encoder.bytes(&self.claimer_challenge);
        self.claimer.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            invitation: InvitationId::decode(decoder)?,
            inviter_endpoint: EndpointId::decode(decoder)?,
            inviter_challenge: decoder.fixed_bytes()?,
            claimer_endpoint: EndpointId::decode(decoder)?,
            claimer_challenge: decoder.fixed_bytes()?,
            claimer: DeviceRef::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationClaimRequest {
    pub transcript: InvitationTranscript,
    pub claimer_controls: Vec<ControlEvidence>,
    pub device_signature: Ed25519Signature,
    pub invitation_mac: [u8; 32],
}

impl InvitationClaimRequest {
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for InvitationClaimRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.transcript.encode(encoder);
        encode_evidences(encoder, &self.claimer_controls);
        self.device_signature.encode(encoder);
        encoder.bytes(&self.invitation_mac);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            transcript: InvitationTranscript::decode(decoder)?,
            claimer_controls: decode_user_evidences(decoder)?,
            device_signature: Ed25519Signature::decode(decoder)?,
            invitation_mac: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvitationClaimResponse {
    Admitted {
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        head: DomainControlId,
    },
    PendingManagementHost {
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        host: Subject,
    },
    Rejected,
}

impl InvitationClaimResponse {
    pub const MAX_ENCODED_LEN: usize = 1024;
}

impl WireValue for InvitationClaimResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Admitted {
                domain,
                domain_genesis,
                head,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                head.encode(encoder);
            }
            Self::PendingManagementHost {
                domain,
                domain_genesis,
                host,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                host.encode(encoder);
            }
            Self::Rejected => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (5, 0) => Ok(Self::Admitted {
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                head: DomainControlId::decode(decoder)?,
            }),
            (5, 1) => Ok(Self::PendingManagementHost {
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                host: Subject::decode(decoder)?,
            }),
            (2, 2) => Ok(Self::Rejected),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Prove claimer possession of both `DomainInvitationV1.secret` and its own
/// enrolled device key over the live QUIC connection.
pub fn prove_invitation_claim(
    connection: &AuthenticatedConnection,
    invitation: &DomainInvitationV1,
    hello: &InvitationHello,
    challenge: &InvitationChallenge,
    claimer: DeviceRef,
    claimer_controls: Vec<ControlEvidence>,
    signer: &impl DeviceSigner,
) -> Result<InvitationClaimRequest, RuleError> {
    let binding = connection
        .binding
        .as_ref()
        .filter(|b| b.is_open())
        .ok_or(RuleError::StaleGeneration)?;
    if binding.role != SessionRole::Initiator || binding.local == binding.peer {
        return Err(RuleError::WrongScope);
    }
    if signer.device_id() != claimer.subject.device
        || invitation
            .expected_user
            .is_some_and(|expected| expected != claimer.subject.user)
    {
        return Err(RuleError::WrongSubject);
    }
    if hello.invitation != invitation.invitation
        || hello.claimer_endpoint != binding.local
        || challenge.invitation != invitation.invitation
        || challenge.inviter_endpoint != invitation.inviter_endpoint
        || challenge.inviter_endpoint != binding.peer
    {
        return Err(RuleError::WrongScope);
    }
    let transcript = InvitationTranscript {
        invitation: invitation.invitation,
        inviter_endpoint: invitation.inviter_endpoint,
        inviter_challenge: challenge.inviter_challenge,
        claimer_endpoint: hello.claimer_endpoint,
        claimer_challenge: hello.claimer_challenge,
        claimer,
    };
    let canonical = transcript.to_canonical_bytes();
    let device_signature = signer.sign_device(DeviceSigningPurpose::InvitationClaim, &canonical)?;
    let invitation_mac = invitation.secret.sign_invitation_mac(&canonical);
    if !binding.is_open() {
        return Err(RuleError::StaleGeneration);
    }
    Ok(InvitationClaimRequest {
        transcript,
        claimer_controls,
        device_signature,
        invitation_mac,
    })
}

/// Verify an incoming claimer's transcript, capability MAC, identity closure,
/// and device signature on the inviter's open QUIC responder connection.
pub fn verify_invitation_claim(
    connection: &AuthenticatedConnection,
    secret: &CeremonySecret,
    expected_inviter_challenge: [u8; 32],
    expected_user: Option<UserId>,
    expected_identity_profile: IdentityProfileId,
    request: &InvitationClaimRequest,
) -> Result<(Identity, DeviceRef), RuleError> {
    let binding = connection
        .binding
        .as_ref()
        .filter(|b| b.is_open())
        .ok_or(RuleError::StaleGeneration)?;
    if binding.role != SessionRole::Responder || binding.local == binding.peer {
        return Err(RuleError::WrongScope);
    }
    let t = &request.transcript;
    if t.invitation != secret.invitation_id()
        || t.inviter_endpoint != binding.local
        || t.claimer_endpoint != binding.peer
        || t.inviter_challenge != expected_inviter_challenge
    {
        return Err(RuleError::WrongScope);
    }
    if expected_user.is_some_and(|user| user != t.claimer.subject.user) {
        return Err(RuleError::WrongSubject);
    }
    let identity = replay_user_identity(
        &request.claimer_controls,
        t.claimer.subject.user,
        expected_identity_profile,
    )?;
    if identity.status() == ControlStatus::Fork {
        return Err(RuleError::ControlFork);
    }
    identity.historical_device(t.claimer)?;
    let current = identity.current_device(t.claimer.subject.device)?;
    if current.registration().endpoint != t.claimer_endpoint {
        return Err(RuleError::WrongScope);
    }
    let canonical = t.to_canonical_bytes();
    secret.verify_invitation_mac(&canonical, &request.invitation_mac)?;
    verify_ed25519_signature(
        t.claimer.subject.device.as_bytes(),
        SigningDomain::InvitationClaim,
        &canonical,
        &request.device_signature,
    )?;
    if !binding.is_open() {
        return Err(RuleError::StaleGeneration);
    }
    Ok((identity, t.claimer))
}
