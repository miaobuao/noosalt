use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{Ed25519Signature, EndpointId, ProtocolProfileId, UserId};

use super::SessionRole;

/// Public challenge from the verifier's encrypted connection. The role is the
/// verifier's transport role; neither endpoint asserts device registration.
/// Before signing, the prover must match the profile, user, endpoints and role
/// against its trusted local connection context, rather than trusting decoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoverySessionChallenge {
    pub profile: ProtocolProfileId,
    pub user: UserId,
    pub verifier: EndpointId,
    pub prover: EndpointId,
    pub verifier_role: SessionRole,
    pub challenge: [u8; 32],
}

impl WireValue for RecoverySessionChallenge {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.profile.encode(encoder);
        self.user.encode(encoder);
        self.verifier.encode(encoder);
        self.prover.encode(encoder);
        self.verifier_role.encode(encoder);
        encoder.bytes(&self.challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            profile: ProtocolProfileId::decode(decoder)?,
            user: UserId::decode(decoder)?,
            verifier: EndpointId::decode(decoder)?,
            prover: EndpointId::decode(decoder)?,
            verifier_role: SessionRole::decode(decoder)?,
            challenge: decoder.fixed_bytes()?,
        })
    }
}

/// A root signature claim, never a device session or resource credential.
/// Possession is verified only against the original runtime challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoverySessionProof {
    pub challenge: RecoverySessionChallenge,
    pub signature: Ed25519Signature,
}

impl RecoverySessionProof {
    pub fn body_bytes(&self) -> Vec<u8> {
        self.challenge.to_canonical_bytes()
    }
}

impl WireValue for RecoverySessionProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            challenge: RecoverySessionChallenge::from_canonical_bytes(decoder.bytes()?)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}
