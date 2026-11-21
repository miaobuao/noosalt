use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{Ed25519Signature, EndpointId, ProtocolProfileId, UserControlId, UserId};

use super::SessionRole;

/// Public initial hello sent by a cold prover over `noosalt/recovery/1`
/// identifying which user's recovery challenge it is requesting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryHelloV1 {
    pub user: UserId,
}

impl RecoveryHelloV1 {
    pub const ENCODED_LEN: usize = 36;
}

impl WireValue for RecoveryHelloV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        self.user.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
        })
    }
}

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

impl RecoverySessionChallenge {
    pub const ENCODED_LEN: usize = 173;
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
    pub const ENCODED_LEN: usize = 242;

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

/// Commands scoped to the root-authenticated user's own control history, never
/// a caller-supplied user or domain. Decoding does not authenticate a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryUserControlRequest {
    Heads,
    Original(UserControlId),
}

impl RecoveryUserControlRequest {
    pub const MAX_ENCODED_LEN: usize = 37;
}

impl WireValue for RecoveryUserControlRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Heads => {
                encoder.unsigned(0);
                encoder.null();
            }
            Self::Original(id) => {
                encoder.unsigned(1);
                id.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => {
                decoder.null()?;
                Ok(Self::Heads)
            }
            1 => Ok(Self::Original(UserControlId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// All recovery-session streams share one dispatch header and one accepting
/// path. The stream scope grants no user or resource access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryStreamScope {
    UserControl,
    Custody,
    PublishUserRecovery,
}

impl RecoveryStreamScope {
    pub const MAX_ENCODED_LEN: usize = 5;
}

impl WireValue for RecoveryStreamScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        match self {
            Self::UserControl => {
                encoder.unsigned(0);
                encoder.null();
                encoder.null();
            }
            Self::Custody => {
                encoder.unsigned(1);
                encoder.null();
                encoder.null();
            }
            Self::PublishUserRecovery => {
                encoder.unsigned(2);
                encoder.null();
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => {
                decoder.null()?;
                decoder.null()?;
                Ok(Self::UserControl)
            }
            1 => {
                decoder.null()?;
                decoder.null()?;
                Ok(Self::Custody)
            }
            2 => {
                decoder.null()?;
                decoder.null()?;
                Ok(Self::PublishUserRecovery)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryPublishResponse {
    Accepted,
    Rejected,
}

impl RecoveryPublishResponse {
    pub const MAX_ENCODED_LEN: usize = 3;
}

impl WireValue for RecoveryPublishResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.unsigned(match self {
            Self::Accepted => 0,
            Self::Rejected => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Accepted),
            1 => Ok(Self::Rejected),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
