//! Public encryption context, not an authenticated author or legal resource fact.

use crate::cipher::{CipherProfile, ObjectNonce};
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{
    AccessDomainId, CanonicalSet, DeviceRef, DomainControlId, Ed25519Signature, FactId, ObjectId,
    ProtocolProfileId, ResourceId, ResourceKind,
};

/// Determined before encryption; neither a plaintext ID nor a final fact ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FactContextV1 {
    pub domain: AccessDomainId,
    pub resource: ResourceId,
    pub profile: ProtocolProfileId,
    pub author: DeviceRef,
    pub policy: DomainControlId,
    pub parents: CanonicalSet<FactId>,
    pub kind: ResourceKind,
}

impl WireValue for FactContextV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.resource.encode(encoder);
        self.profile.encode(encoder);
        self.author.encode(encoder);
        self.policy.encode(encoder);
        self.parents.encode(encoder);
        self.kind.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            resource: ResourceId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
            author: DeviceRef::decode(decoder)?,
            policy: DomainControlId::decode(decoder)?,
            parents: CanonicalSet::decode(decoder)?,
            kind: ResourceKind::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FactCipherHeaderV1 {
    pub context: FactContextV1,
    pub cipher_profile: CipherProfile,
    pub plaintext_length: u64,
    pub nonce: ObjectNonce,
}

impl FactCipherHeaderV1 {
    fn validate_ciphertext_length(&self, length: usize) -> Result<(), DecodeError> {
        if self.plaintext_length.checked_add(16) != Some(length as u64) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for FactCipherHeaderV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        self.context.encode(encoder);
        self.cipher_profile.encode(encoder);
        encoder.unsigned(self.plaintext_length);
        self.nonce.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        Ok(Self {
            context: FactContextV1::decode(decoder)?,
            cipher_profile: CipherProfile::decode(decoder)?,
            plaintext_length: decoder.unsigned()?,
            nonce: ObjectNonce::decode(decoder)?,
        })
    }
}

/// Ciphertext and AEAD context only. No signature, content address, decoded
/// metadata or claim that the supplied phase material came from signed control.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedFactMetadataV1 {
    pub header: FactCipherHeaderV1,
    /// Ciphertext followed by the 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl EncryptedFactMetadataV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.header
            .validate_ciphertext_length(self.ciphertext.len())
    }
}

impl WireValue for EncryptedFactMetadataV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.header.encode(encoder);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let header = FactCipherHeaderV1::decode(decoder)?;
        let ciphertext = decoder.bytes()?;
        header.validate_ciphertext_length(ciphertext.len())?;
        Ok(Self {
            header,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

/// Original author envelope. Canonical decoding verifies only structure, not
/// signature, phase material, private metadata or resource qualification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFactEnvelopeV1 {
    pub encrypted: EncryptedFactMetadataV1,
    pub signature: Ed25519Signature,
}

impl SignedFactEnvelopeV1 {
    pub fn id(&self) -> FactId {
        FactId::from_object_id(ObjectId::for_stored_object(&self.to_canonical_bytes()))
    }
}

impl WireValue for SignedFactEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.encrypted.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            encrypted: EncryptedFactMetadataV1::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}
