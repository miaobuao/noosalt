use crate::ObjectId;
use crate::cipher::{CipherProfile, ObjectNonce};
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use super::{RecoveryEnvelopeContextV1, RecoveryKeyEnvelopeV1};

/// Opaque recovery payload and its wrapped key. Decoding grants no authority
/// and establishes neither authorship, closure completeness nor durability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedRecoveryBundleV1 {
    pub context: RecoveryEnvelopeContextV1,
    pub cipher_profile: CipherProfile,
    pub nonce: ObjectNonce,
    pub envelope: RecoveryKeyEnvelopeV1,
    /// Ciphertext followed by the 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl EncryptedRecoveryBundleV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.ciphertext.len() < 16 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }

    /// Exact stored bytes, distinct from the caller-selected backup ID.
    pub fn id(&self) -> ObjectId {
        ObjectId::for_stored_value(self)
    }
}

impl WireValue for EncryptedRecoveryBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        encoder.bytes(b"resource-recovery-bundle-v1");
        self.context.encode(encoder);
        self.cipher_profile.encode(encoder);
        self.nonce.encode(encoder);
        self.envelope.encode(encoder);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != b"resource-recovery-bundle-v1" {
            return Err(DecodeError::UnsupportedProfile);
        }
        let context = RecoveryEnvelopeContextV1::decode(decoder)?;
        let cipher_profile = CipherProfile::decode(decoder)?;
        let nonce = ObjectNonce::decode(decoder)?;
        let envelope = RecoveryKeyEnvelopeV1::decode(decoder)?;
        let ciphertext = decoder.bytes()?;
        if ciphertext.len() < 16 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            context,
            cipher_profile,
            nonce,
            envelope,
            ciphertext: ciphertext.to_vec(),
        })
    }
}
