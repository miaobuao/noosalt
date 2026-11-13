//! Public, authenticated object metadata. No body keys or plaintext fingerprints.

use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{AccessDomainId, CanonicalSet, ObjectId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherKind {
    DataChunk,
    ManifestBranch,
}

impl WireValue for CipherKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::DataChunk => 0,
            Self::ManifestBranch => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::DataChunk),
            1 => Ok(Self::ManifestBranch),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Closed wire suite selector, not a complete protocol-manifest digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherProfile {
    Blake3Ed25519XChaCha20Poly1305,
}

impl WireValue for CipherProfile {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Blake3Ed25519XChaCha20Poly1305 => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            1 => Ok(Self::Blake3Ed25519XChaCha20Poly1305),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectNonce([u8; 24]);

impl ObjectNonce {
    pub const fn from_bytes(bytes: [u8; 24]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 24] {
        &self.0
    }
}

impl WireValue for ObjectNonce {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CipherHeaderV1 {
    pub kind: CipherKind,
    pub domain_id: AccessDomainId,
    pub cipher_profile: CipherProfile,
    pub plaintext_length: u64,
    pub storage_children: CanonicalSet<ObjectId>,
    pub nonce: ObjectNonce,
}

impl WireValue for CipherHeaderV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.kind.encode(encoder);
        self.domain_id.encode(encoder);
        self.cipher_profile.encode(encoder);
        encoder.unsigned(self.plaintext_length);
        self.storage_children.encode(encoder);
        self.nonce.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            kind: CipherKind::decode(decoder)?,
            domain_id: AccessDomainId::decode(decoder)?,
            cipher_profile: CipherProfile::decode(decoder)?,
            plaintext_length: decoder.unsigned()?,
            storage_children: CanonicalSet::decode(decoder)?,
            nonce: ObjectNonce::decode(decoder)?,
        })
    }
}

impl CipherHeaderV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.plaintext_length.checked_add(16).is_none()
            || (self.kind == CipherKind::DataChunk && !self.storage_children.as_slice().is_empty())
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }

    fn validate_ciphertext_length(&self, length: usize) -> Result<(), DecodeError> {
        self.validate()?;
        if self.plaintext_length.checked_add(16) != Some(length as u64) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CipherObjectV1 {
    pub header: CipherHeaderV1,
    /// Ciphertext followed by the 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl CipherObjectV1 {
    /// Public structure only, not AEAD or private manifest verification.
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.header
            .validate_ciphertext_length(self.ciphertext.len())
    }

    pub fn id(&self) -> ObjectId {
        ObjectId::for_stored_object(&self.to_canonical_bytes())
    }
}

impl WireValue for CipherObjectV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.header.encode(encoder);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let header = CipherHeaderV1::decode(decoder)?;
        let ciphertext = decoder.bytes()?;
        header.validate_ciphertext_length(ciphertext.len())?;
        Ok(Self {
            header,
            ciphertext: ciphertext.to_vec(),
        })
    }
}
