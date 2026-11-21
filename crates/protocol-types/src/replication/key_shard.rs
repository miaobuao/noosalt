use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{ObjectId, UserId};

/// Untrusted query for one user's key-distribution shard proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplicaKeyShardRequest {
    pub distribution: ObjectId,
    pub user: UserId,
}

impl ReplicaKeyShardRequest {
    pub const MAX_ENCODED_LEN: usize = 70;
}

impl WireValue for ReplicaKeyShardRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.distribution.encode(encoder);
        self.user.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            distribution: ObjectId::decode(decoder)?,
            user: UserId::decode(decoder)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AccessDomainId;
    use crate::replication::ReplicaStreamScope;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn key_shard_request_and_scope_round_trip_within_bounds() {
        let req = ReplicaKeyShardRequest {
            distribution: ObjectId::from_bytes([0x11; 32]),
            user: UserId::from_bytes([0x22; 32]),
        };
        let bytes = req.to_canonical_bytes();
        assert_eq!(bytes.len(), ReplicaKeyShardRequest::MAX_ENCODED_LEN);
        assert_eq!(
            ReplicaKeyShardRequest::from_canonical_bytes(&bytes),
            Ok(req)
        );

        let scope = ReplicaStreamScope::KeyShard(AccessDomainId::from_bytes([0x33; 32]));
        let scope_bytes = scope.to_canonical_bytes();
        assert!(scope_bytes.len() <= ReplicaStreamScope::MAX_ENCODED_LEN);
        assert_eq!(
            ReplicaStreamScope::from_canonical_bytes(&scope_bytes),
            Ok(scope)
        );
    }
}
