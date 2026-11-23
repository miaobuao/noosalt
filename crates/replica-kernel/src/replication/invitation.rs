use protocol_crypto::{
    CeremonySecret, DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_signature,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::replication::SessionRole;
use protocol_types::{
    AccessDomainId, DeviceRef, DomainControlId, Ed25519Signature, EndpointId, IdentityProfileId,
    InvitationId, ProtocolProfileId, Subject,
};

use super::{AuthenticatedConnection, decode_user_evidences, encode_evidences};
use crate::ControlStatus;
use crate::RuleError;
use crate::control_evidence::{ControlEvidence, replay_user_identity};
use crate::grants::{GrantAction, GrantAudience, SignedGrantV1};
use crate::identity::Identity;

/// Out-of-band invitation bundle carrying a signed capability token (`SignedGrantV1`)
/// paired with its private `CeremonySecret` and issuer identity proof closure.
///
/// The raw `secret` stays strictly out-of-band (never sent in `/noosalt/invite/1` wire
/// messages); claimers prove possession of `secret` using Ed25519 signatures verified
/// against `grant.ticket_public_key`.
#[derive(Debug, Eq, PartialEq)]
pub struct DomainInvitationV1 {
    pub grant: SignedGrantV1,
    pub secret: CeremonySecret,
    pub issuer_endpoint: EndpointId,
    pub issuer_controls: Vec<ControlEvidence>,
}

impl DomainInvitationV1 {
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn sign(
        secret: CeremonySecret,
        protocol_profile: ProtocolProfileId,
        issuer: DeviceRef,
        issuer_endpoint: EndpointId,
        issuer_controls: Vec<ControlEvidence>,
        expires_at_unix_secs: Option<u64>,
        action: GrantAction,
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        let grant = SignedGrantV1::sign(
            secret.invitation_id(),
            protocol_profile,
            issuer,
            secret.ticket_public_key(),
            expires_at_unix_secs,
            action,
            signer,
        )?;
        Ok(Self {
            grant,
            secret,
            issuer_endpoint,
            issuer_controls,
        })
    }

    pub fn invitation_id(&self) -> InvitationId {
        self.grant.grant_id
    }

    /// Reconstruct the issuer's verified `Identity` from `issuer_controls`
    /// and check both out-of-band ticket binding and the issuer's grant signature.
    pub fn verify(
        &self,
        expected_identity_profile: IdentityProfileId,
    ) -> Result<Identity, RuleError> {
        if self.grant.grant_id != self.secret.invitation_id()
            || self.grant.ticket_public_key != self.secret.ticket_public_key()
        {
            return Err(RuleError::InvalidChange);
        }
        self.grant.verify_signature()?;
        let identity = replay_user_identity(
            &self.issuer_controls,
            self.grant.issuer.subject.user,
            expected_identity_profile,
        )?;
        if identity.status() == ControlStatus::Fork {
            return Err(RuleError::ControlFork);
        }
        identity.historical_device(self.grant.issuer)?;
        let current = identity.current_device(self.grant.issuer.subject.device)?;
        if current.registration().endpoint != self.issuer_endpoint {
            return Err(RuleError::WrongScope);
        }
        Ok(identity)
    }
}

impl WireValue for DomainInvitationV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.grant.encode(encoder);
        encoder.bytes(self.secret.expose_secret());
        self.issuer_endpoint.encode(encoder);
        encode_evidences(encoder, &self.issuer_controls);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let grant = SignedGrantV1::decode(decoder)?;
        let secret = CeremonySecret::from_bytes(decoder.fixed_bytes()?);
        if secret.invitation_id() != grant.grant_id
            || secret.ticket_public_key() != grant.ticket_public_key
        {
            return Err(DecodeError::InvalidValue);
        }
        let issuer_endpoint = EndpointId::decode(decoder)?;
        let issuer_controls = decode_user_evidences(decoder)?;
        Ok(Self {
            grant,
            secret,
            issuer_endpoint,
            issuer_controls,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationHello {
    pub grant: SignedGrantV1,
    pub issuer_controls: Vec<ControlEvidence>,
    pub claimer_endpoint: EndpointId,
    pub claimer_challenge: [u8; 32],
}

impl InvitationHello {
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for InvitationHello {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.grant.encode(encoder);
        encode_evidences(encoder, &self.issuer_controls);
        self.claimer_endpoint.encode(encoder);
        encoder.bytes(&self.claimer_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            grant: SignedGrantV1::decode(decoder)?,
            issuer_controls: decode_user_evidences(decoder)?,
            claimer_endpoint: EndpointId::decode(decoder)?,
            claimer_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationChallenge {
    pub invitation: InvitationId,
    pub responder_endpoint: EndpointId,
    pub responder_challenge: [u8; 32],
}

impl InvitationChallenge {
    pub const ENCODED_LEN: usize = 104;
}

impl WireValue for InvitationChallenge {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        self.responder_endpoint.encode(encoder);
        encoder.bytes(&self.responder_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            invitation: InvitationId::decode(decoder)?,
            responder_endpoint: EndpointId::decode(decoder)?,
            responder_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationTranscript {
    pub invitation: InvitationId,
    pub responder_endpoint: EndpointId,
    pub responder_challenge: [u8; 32],
    pub claimer_endpoint: EndpointId,
    pub claimer_challenge: [u8; 32],
    pub claimer: DeviceRef,
}

impl WireValue for InvitationTranscript {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        self.responder_endpoint.encode(encoder);
        encoder.bytes(&self.responder_challenge);
        self.claimer_endpoint.encode(encoder);
        encoder.bytes(&self.claimer_challenge);
        self.claimer.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            invitation: InvitationId::decode(decoder)?,
            responder_endpoint: EndpointId::decode(decoder)?,
            responder_challenge: decoder.fixed_bytes()?,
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
    pub ticket_signature: Ed25519Signature,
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
        self.ticket_signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            transcript: InvitationTranscript::decode(decoder)?,
            claimer_controls: decode_user_evidences(decoder)?,
            device_signature: Ed25519Signature::decode(decoder)?,
            ticket_signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvitationClaimResponse {
    Admitted {
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        head: DomainControlId,
        responder: DeviceRef,
        responder_controls: Vec<ControlEvidence>,
    },
    PendingManagementHost {
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        host: Subject,
        responder: DeviceRef,
        responder_controls: Vec<ControlEvidence>,
    },
    Rejected,
}

impl InvitationClaimResponse {
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for InvitationClaimResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Admitted {
                domain,
                domain_genesis,
                head,
                responder,
                responder_controls,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                head.encode(encoder);
                responder.encode(encoder);
                encode_evidences(encoder, responder_controls);
            }
            Self::PendingManagementHost {
                domain,
                domain_genesis,
                host,
                responder,
                responder_controls,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                host.encode(encoder);
                responder.encode(encoder);
                encode_evidences(encoder, responder_controls);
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
            (7, 0) => Ok(Self::Admitted {
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                head: DomainControlId::decode(decoder)?,
                responder: DeviceRef::decode(decoder)?,
                responder_controls: decode_user_evidences(decoder)?,
            }),
            (7, 1) => Ok(Self::PendingManagementHost {
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                host: Subject::decode(decoder)?,
                responder: DeviceRef::decode(decoder)?,
                responder_controls: decode_user_evidences(decoder)?,
            }),
            (2, 2) => Ok(Self::Rejected),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Prove claimer possession of both `DomainInvitationV1.secret` (via its derived
/// Ed25519 ticket signing key) and its own enrolled device key over the live QUIC connection.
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
    let expected_user = invitation
        .grant
        .admit_member()
        .and_then(|admit| admit.audience.expected_user());
    if signer.device_id() != claimer.subject.device
        || expected_user.is_some_and(|expected| expected != claimer.subject.user)
    {
        return Err(RuleError::WrongSubject);
    }
    if hello.grant.grant_id != invitation.grant.grant_id
        || hello.claimer_endpoint != binding.local
        || challenge.invitation != invitation.grant.grant_id
        || challenge.responder_endpoint != binding.peer
    {
        return Err(RuleError::WrongScope);
    }
    let transcript = InvitationTranscript {
        invitation: invitation.grant.grant_id,
        responder_endpoint: challenge.responder_endpoint,
        responder_challenge: challenge.responder_challenge,
        claimer_endpoint: hello.claimer_endpoint,
        claimer_challenge: hello.claimer_challenge,
        claimer,
    };
    let canonical = transcript.to_canonical_bytes();
    let device_signature = signer.sign_device(DeviceSigningPurpose::InvitationClaim, &canonical)?;
    let ticket_signature = invitation.secret.sign_grant_ticket_claim(&canonical);
    if !binding.is_open() {
        return Err(RuleError::StaleGeneration);
    }
    Ok(InvitationClaimRequest {
        transcript,
        claimer_controls,
        device_signature,
        ticket_signature,
    })
}

/// Verify an incoming claimer's transcript, asymmetric ticket proof-of-possession against
/// `grant.ticket_public_key`, identity closure, and device signature on any authorized
/// responder's open QUIC connection without needing `CeremonySecret`.
pub fn verify_invitation_claim(
    connection: &AuthenticatedConnection,
    grant: &SignedGrantV1,
    expected_responder_challenge: [u8; 32],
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
    grant.verify_signature()?;
    let Some(admit) = grant.admit_member() else {
        return Err(RuleError::InvalidChange);
    };
    let t = &request.transcript;
    if t.invitation != grant.grant_id
        || t.responder_endpoint != binding.local
        || t.claimer_endpoint != binding.peer
        || t.responder_challenge != expected_responder_challenge
    {
        return Err(RuleError::WrongScope);
    }
    if let GrantAudience::Targeted(expected) = admit.audience
        && *expected != t.claimer.subject.user
    {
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
    CeremonySecret::verify_grant_ticket_claim(
        &grant.ticket_public_key,
        &canonical,
        &request.ticket_signature,
    )?;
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
