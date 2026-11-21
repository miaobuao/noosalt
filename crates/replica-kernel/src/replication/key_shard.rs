use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::envelope::KeyShardProofV1;
use protocol_types::replication::ReplicaKeyShardRequest;

use super::{decode_control_envelope_tag, encode_control_envelope};

/// Unverified sharded key-distribution inclusion proof response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaKeyShardResponse {
    Proof(Box<KeyShardProofV1>),
    Unavailable,
}

impl ReplicaKeyShardResponse {
    pub fn matches_request(&self, request: ReplicaKeyShardRequest) -> bool {
        match self {
            Self::Proof(proof) => {
                proof.shard.covers_user(request.user)
                    && proof.shard.identities.contains_key(&request.user)
            }
            Self::Unavailable => true,
        }
    }
}

impl WireValue for ReplicaKeyShardResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Proof(proof) => encode_control_envelope(encoder, 0, |e| proof.encode(e)),
            Self::Unavailable => encode_control_envelope(encoder, 1, |e| e.null()),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decode_control_envelope_tag(decoder)? {
            0 => Ok(Self::Proof(Box::new(KeyShardProofV1::decode(decoder)?))),
            1 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
