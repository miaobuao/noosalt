use protocol_crypto::{
    CeremonySecret, DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_signature,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::replication::SessionRole;
use protocol_types::{
    DeviceRef, Ed25519Signature, EndpointId, IdentityProfileId, PairingCeremonyId,
    ProtocolProfileId, Subject, UserId,
};

use super::{AuthenticatedConnection, decode_user_evidences, encode_evidences};
use crate::identity::DeviceRegistration;
use crate::{ControlEvidence, RuleError};

/// Out-of-band pairing carrier produced by an existing device (`Approver`) and
/// scanned/imported by a blank installation (`Enrollee`). Never sent over QUIC.
#[derive(Debug, Eq, PartialEq)]
pub struct PairingOfferV1 {
    pub ceremony: PairingCeremonyId,
    pub secret: CeremonySecret,
    pub protocol_profile: ProtocolProfileId,
    pub identity_profile: IdentityProfileId,
    pub user: UserId,
    pub approver: DeviceRef,
    pub approver_endpoint: EndpointId,
    pub signature: Ed25519Signature,
}

impl PairingOfferV1 {
    pub fn sign(
        secret: CeremonySecret,
        protocol_profile: ProtocolProfileId,
        identity_profile: IdentityProfileId,
        user: UserId,
        approver: DeviceRef,
        approver_endpoint: EndpointId,
        signer: &impl DeviceSigner,
    ) -> Result<Self, RuleError> {
        if signer.device_id() != approver.subject.device || approver.subject.user != user {
            return Err(RuleError::WrongSubject);
        }
        let mut offer = Self {
            ceremony: secret.pairing_ceremony_id(),
            secret,
            protocol_profile,
            identity_profile,
            user,
            approver,
            approver_endpoint,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        offer.signature = signer.sign_device(
            DeviceSigningPurpose::PairingOffer,
            &offer.signed_body_bytes(),
        )?;
        Ok(offer)
    }

    pub fn signed_body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(7);
        SchemaVersion.encode(&mut encoder);
        self.ceremony.encode(&mut encoder);
        self.protocol_profile.encode(&mut encoder);
        self.identity_profile.encode(&mut encoder);
        self.user.encode(&mut encoder);
        self.approver.encode(&mut encoder);
        self.approver_endpoint.encode(&mut encoder);
        encoder.into_bytes()
    }

    pub fn verify_self_consistent(&self) -> Result<(), RuleError> {
        if self.ceremony != self.secret.pairing_ceremony_id() {
            return Err(RuleError::WrongScope);
        }
        if self.approver.subject.user != self.user {
            return Err(RuleError::WrongSubject);
        }
        verify_ed25519_signature(
            self.approver.subject.device.as_bytes(),
            SigningDomain::PairingOffer,
            &self.signed_body_bytes(),
            &self.signature,
        )?;
        Ok(())
    }
}

impl WireValue for PairingOfferV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(9);
        SchemaVersion.encode(encoder);
        self.ceremony.encode(encoder);
        encoder.bytes(self.secret.expose_secret());
        self.protocol_profile.encode(encoder);
        self.identity_profile.encode(encoder);
        self.user.encode(encoder);
        self.approver.encode(encoder);
        self.approver_endpoint.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        let ceremony = PairingCeremonyId::decode(decoder)?;
        let secret = CeremonySecret::from_bytes(decoder.fixed_bytes()?);
        if secret.pairing_ceremony_id() != ceremony {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            ceremony,
            secret,
            protocol_profile: ProtocolProfileId::decode(decoder)?,
            identity_profile: IdentityProfileId::decode(decoder)?,
            user: UserId::decode(decoder)?,
            approver: DeviceRef::decode(decoder)?,
            approver_endpoint: EndpointId::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingEnrolleeHello {
    pub ceremony: PairingCeremonyId,
    pub protocol_profile: ProtocolProfileId,
    pub identity_profile: IdentityProfileId,
    pub user: UserId,
    pub approver: DeviceRef,
    pub registration: DeviceRegistration,
    pub enrollee_challenge: [u8; 32],
}

impl PairingEnrolleeHello {
    pub const MAX_ENCODED_LEN: usize = 4096;
}

impl WireValue for PairingEnrolleeHello {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.ceremony.encode(encoder);
        self.protocol_profile.encode(encoder);
        self.identity_profile.encode(encoder);
        self.user.encode(encoder);
        self.approver.encode(encoder);
        self.registration.encode(encoder);
        encoder.bytes(&self.enrollee_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            ceremony: PairingCeremonyId::decode(decoder)?,
            protocol_profile: ProtocolProfileId::decode(decoder)?,
            identity_profile: IdentityProfileId::decode(decoder)?,
            user: UserId::decode(decoder)?,
            approver: DeviceRef::decode(decoder)?,
            registration: DeviceRegistration::decode(decoder)?,
            enrollee_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingApproverChallenge {
    pub ceremony: PairingCeremonyId,
    pub approver_endpoint: EndpointId,
    pub approver_challenge: [u8; 32],
}

impl PairingApproverChallenge {
    pub const ENCODED_LEN: usize = 104;
}

impl WireValue for PairingApproverChallenge {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.ceremony.encode(encoder);
        self.approver_endpoint.encode(encoder);
        encoder.bytes(&self.approver_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            ceremony: PairingCeremonyId::decode(decoder)?,
            approver_endpoint: EndpointId::decode(decoder)?,
            approver_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingTranscript {
    pub ceremony: PairingCeremonyId,
    pub protocol_profile: ProtocolProfileId,
    pub identity_profile: IdentityProfileId,
    pub user: UserId,
    pub approver: DeviceRef,
    pub approver_endpoint: EndpointId,
    pub approver_challenge: [u8; 32],
    pub registration: DeviceRegistration,
    pub enrollee_challenge: [u8; 32],
}

impl WireValue for PairingTranscript {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(10);
        SchemaVersion.encode(encoder);
        self.ceremony.encode(encoder);
        self.protocol_profile.encode(encoder);
        self.identity_profile.encode(encoder);
        self.user.encode(encoder);
        self.approver.encode(encoder);
        self.approver_endpoint.encode(encoder);
        encoder.bytes(&self.approver_challenge);
        self.registration.encode(encoder);
        encoder.bytes(&self.enrollee_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(10)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            ceremony: PairingCeremonyId::decode(decoder)?,
            protocol_profile: ProtocolProfileId::decode(decoder)?,
            identity_profile: IdentityProfileId::decode(decoder)?,
            user: UserId::decode(decoder)?,
            approver: DeviceRef::decode(decoder)?,
            approver_endpoint: EndpointId::decode(decoder)?,
            approver_challenge: decoder.fixed_bytes()?,
            registration: DeviceRegistration::decode(decoder)?,
            enrollee_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingEnrolleeProof {
    pub transcript: PairingTranscript,
    pub device_signature: Ed25519Signature,
    pub ceremony_mac: [u8; 32],
}

impl PairingEnrolleeProof {
    pub const MAX_ENCODED_LEN: usize = 8192;
}

impl WireValue for PairingEnrolleeProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.transcript.encode(encoder);
        self.device_signature.encode(encoder);
        encoder.bytes(&self.ceremony_mac);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            transcript: PairingTranscript::decode(decoder)?,
            device_signature: Ed25519Signature::decode(decoder)?,
            ceremony_mac: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingApproverProof {
    pub transcript: PairingTranscript,
    pub approver_signature: Ed25519Signature,
}

impl PairingApproverProof {
    pub const MAX_ENCODED_LEN: usize = 8192;
}

impl WireValue for PairingApproverProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.transcript.encode(encoder);
        self.approver_signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            transcript: PairingTranscript::decode(decoder)?,
            approver_signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingPollRequest {
    Poll,
}

impl PairingPollRequest {
    pub const ENCODED_LEN: usize = 3;
}

impl WireValue for PairingPollRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.unsigned(0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Poll),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairingPollResponse {
    PendingApproval,
    PendingManagementHost { host: Subject },
    Enrolled { controls: Vec<ControlEvidence> },
    Rejected,
}

impl PairingPollResponse {
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for PairingPollResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::PendingApproval => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::PendingManagementHost { host } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                host.encode(encoder);
            }
            Self::Enrolled { controls } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encode_evidences(encoder, controls);
            }
            Self::Rejected => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (2, 0) => Ok(Self::PendingApproval),
            (3, 1) => Ok(Self::PendingManagementHost {
                host: Subject::decode(decoder)?,
            }),
            (3, 2) => {
                let controls = decode_user_evidences(decoder)?;
                if controls.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Enrolled { controls })
            }
            (2, 3) => Ok(Self::Rejected),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Bind the `Enrollee`'s proof to its live QUIC connection, `PairingOfferV1`
/// capability secret, and local `DeviceRegistration`.
pub fn prove_pairing_enrollee(
    connection: &AuthenticatedConnection,
    offer: &PairingOfferV1,
    hello: &PairingEnrolleeHello,
    challenge: &PairingApproverChallenge,
    signer: &impl DeviceSigner,
) -> Result<PairingEnrolleeProof, RuleError> {
    let binding = connection
        .binding
        .as_ref()
        .filter(|b| b.is_open())
        .ok_or(RuleError::StaleGeneration)?;
    if binding.role != SessionRole::Initiator {
        return Err(RuleError::WrongScope);
    }
    if binding.local == binding.peer {
        return Err(RuleError::WrongSubject);
    }
    offer.verify_self_consistent()?;
    if hello.ceremony != offer.ceremony
        || hello.protocol_profile != offer.protocol_profile
        || hello.identity_profile != offer.identity_profile
        || hello.user != offer.user
        || hello.approver != offer.approver
        || hello.registration.subject.user != offer.user
        || hello.registration.subject.device != signer.device_id()
        || hello.registration.endpoint != binding.local
    {
        return Err(RuleError::WrongScope);
    }
    if challenge.ceremony != offer.ceremony
        || challenge.approver_endpoint != offer.approver_endpoint
        || challenge.approver_endpoint != binding.peer
    {
        return Err(RuleError::WrongScope);
    }
    hello.registration.verify(offer.user)?;
    let transcript = PairingTranscript {
        ceremony: offer.ceremony,
        protocol_profile: offer.protocol_profile,
        identity_profile: offer.identity_profile,
        user: offer.user,
        approver: offer.approver,
        approver_endpoint: offer.approver_endpoint,
        approver_challenge: challenge.approver_challenge,
        registration: hello.registration.clone(),
        enrollee_challenge: hello.enrollee_challenge,
    };
    let canonical = transcript.to_canonical_bytes();
    let device_signature =
        signer.sign_device(DeviceSigningPurpose::PairingAuthentication, &canonical)?;
    let ceremony_mac = offer.secret.sign_pairing_mac(&canonical);
    if !binding.is_open() {
        return Err(RuleError::StaleGeneration);
    }
    Ok(PairingEnrolleeProof {
        transcript,
        device_signature,
        ceremony_mac,
    })
}

/// Verify the `Approver`'s signature over the exact mutual pairing transcript.
pub fn verify_pairing_approver_proof(
    connection: &AuthenticatedConnection,
    expected: &PairingTranscript,
    proof: &PairingApproverProof,
) -> Result<(), RuleError> {
    let binding = connection
        .binding
        .as_ref()
        .filter(|b| b.is_open())
        .ok_or(RuleError::StaleGeneration)?;
    if binding.role != SessionRole::Initiator
        || proof.transcript != *expected
        || proof.transcript.approver_endpoint != binding.peer
        || proof.transcript.registration.endpoint != binding.local
    {
        return Err(RuleError::WrongScope);
    }
    verify_ed25519_signature(
        expected.approver.subject.device.as_bytes(),
        SigningDomain::PairingAuthentication,
        &expected.to_canonical_bytes(),
        &proof.approver_signature,
    )?;
    if !binding.is_open() {
        return Err(RuleError::StaleGeneration);
    }
    Ok(())
}
