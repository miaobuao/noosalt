use protocol_crypto::{ChunkFingerprint, ObjectBinding, ObjectKey};
use protocol_types::cipher::CipherKind;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{AccessDomainId, ObjectId};

use super::{
    MAX_CHUNK_BYTES, MAX_MANIFEST_PLAINTEXT_BYTES, MIN_MANIFEST_ENTRIES, ManifestPosition,
    ObjectError,
};

/// Secret-bearing, immutable expected context. Never log or persist in clear.
pub struct ChunkDescriptor {
    binding: ObjectBinding,
    key: ObjectKey,
    fingerprint: ChunkFingerprint,
}

impl ChunkDescriptor {
    pub fn new(
        binding: ObjectBinding,
        key: ObjectKey,
        fingerprint: ChunkFingerprint,
    ) -> Result<Self, ObjectError> {
        if binding.kind != CipherKind::DataChunk
            || binding.plaintext_length == 0
            || binding.plaintext_length > MAX_CHUNK_BYTES
        {
            return Err(ObjectError::InvalidDescriptor);
        }
        Ok(Self {
            binding,
            key,
            fingerprint,
        })
    }

    pub fn binding(&self) -> ObjectBinding {
        self.binding
    }

    pub fn key(&self) -> &ObjectKey {
        &self.key
    }

    pub fn fingerprint(&self) -> ChunkFingerprint {
        self.fingerprint
    }
}

impl WireValue for ChunkDescriptor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.binding.object_id.encode(encoder);
        self.binding.domain_id.encode(encoder);
        encoder.unsigned(self.binding.plaintext_length);
        encoder.bytes(self.key.expose_secret());
        self.fingerprint.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let object_id = ObjectId::decode(decoder)?;
        let domain_id = AccessDomainId::decode(decoder)?;
        let plaintext_length = decoder.unsigned()?;
        let key = ObjectKey::from_bytes(decoder.fixed_bytes()?);
        let fingerprint = ChunkFingerprint::decode(decoder)?;
        Self::new(
            ObjectBinding {
                object_id,
                domain_id,
                kind: CipherKind::DataChunk,
                plaintext_length,
            },
            key,
            fingerprint,
        )
        .map_err(|_| DecodeError::InvalidValue)
    }
}

/// Separates encrypted node-byte length from the subtree's file-byte length.
pub struct ManifestDescriptor {
    binding: ObjectBinding,
    key: ObjectKey,
    height: u64,
    content_length: u64,
}

impl ManifestDescriptor {
    pub fn new(
        binding: ObjectBinding,
        key: ObjectKey,
        height: u64,
        content_length: u64,
    ) -> Result<Self, ObjectError> {
        if binding.kind != CipherKind::ManifestBranch
            || binding.plaintext_length < 3
            || binding.plaintext_length > MAX_MANIFEST_PLAINTEXT_BYTES as u64
        {
            return Err(ObjectError::InvalidDescriptor);
        }
        Ok(Self {
            binding,
            key,
            height,
            content_length,
        })
    }

    pub fn binding(&self) -> ObjectBinding {
        self.binding
    }

    pub fn key(&self) -> &ObjectKey {
        &self.key
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn content_length(&self) -> u64 {
        self.content_length
    }

    /// Expected shape only, not authentication or evidence of available nodes.
    pub fn validate_position(&self, position: ManifestPosition) -> Result<(), ObjectError> {
        if position == ManifestPosition::Root && self.height == 0 {
            return Ok(());
        }
        // Minimum occupancy and positive chunk lengths imply a minimum span.
        // Reject impossible heights arithmetically, not with a depth limit.
        let exponent = self
            .height
            .checked_add(u64::from(position == ManifestPosition::Child))
            .and_then(|height| u32::try_from(height).ok())
            .ok_or(ObjectError::InvalidDescriptor)?;
        let minimum = (MIN_MANIFEST_ENTRIES as u64)
            .checked_pow(exponent)
            .and_then(|length| {
                length.checked_mul(if position == ManifestPosition::Root {
                    2
                } else {
                    1
                })
            })
            .ok_or(ObjectError::InvalidDescriptor)?;
        if self.content_length < minimum {
            return Err(ObjectError::InvalidDescriptor);
        }
        Ok(())
    }
}

impl WireValue for ManifestDescriptor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.binding.object_id.encode(encoder);
        self.binding.domain_id.encode(encoder);
        encoder.unsigned(self.binding.plaintext_length);
        encoder.bytes(self.key.expose_secret());
        encoder.unsigned(self.height);
        encoder.unsigned(self.content_length);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let object_id = ObjectId::decode(decoder)?;
        let domain_id = AccessDomainId::decode(decoder)?;
        let plaintext_length = decoder.unsigned()?;
        let key = ObjectKey::from_bytes(decoder.fixed_bytes()?);
        let height = decoder.unsigned()?;
        let content_length = decoder.unsigned()?;
        Self::new(
            ObjectBinding {
                object_id,
                domain_id,
                kind: CipherKind::ManifestBranch,
                plaintext_length,
            },
            key,
            height,
            content_length,
        )
        .map_err(|_| DecodeError::InvalidValue)
    }
}
