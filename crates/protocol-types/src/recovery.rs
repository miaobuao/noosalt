use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{BackupId, ProtocolProfileId, UserId};

mod bundle;
mod custody;
pub use bundle::EncryptedRecoveryBundleV1;
pub use custody::{CustodyActor, CustodyDurability, CustodyReceiptClaimV1, SignedCustodyReceiptV1};

/// Recovery-only HPKE public bytes. Decoding does not establish their identity
/// binding or suitability; neither a signing key nor a device receiving key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryPublicKey([u8; 32]);

impl RecoveryPublicKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl WireValue for RecoveryPublicKey {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

/// Expected from verified identity and bundle metadata, never from an untrusted
/// envelope alone. The fixed purpose is recovery-bundle DEK wrapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryEnvelopeContextV1 {
    pub user: UserId,
    pub backup: BackupId,
    pub profile: ProtocolProfileId,
}

impl WireValue for RecoveryEnvelopeContextV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        encoder.unsigned(0);
        self.user.encode(encoder);
        self.backup.encode(encoder);
        self.profile.encode(encoder);
        encoder.array(3);
        encoder.unsigned(0x0020);
        encoder.unsigned(0x0001);
        encoder.unsigned(0x0003);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        if decoder.unsigned()? != 0 {
            return Err(DecodeError::UnsupportedProfile);
        }
        let context = Self {
            user: UserId::decode(decoder)?,
            backup: BackupId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
        };
        decoder.array(3)?;
        if decoder.unsigned()? != 0x0020
            || decoder.unsigned()? != 0x0001
            || decoder.unsigned()? != 0x0003
        {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(context)
    }
}

/// One recovery-bundle DEK and tag. Base-mode HPKE does not authenticate its
/// author, prove the bundle complete, or grant current resource access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryKeyEnvelopeV1 {
    pub recipient: RecoveryPublicKey,
    pub encapsulated_key: [u8; 32],
    pub ciphertext: [u8; 48],
}

impl WireValue for RecoveryKeyEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.recipient.encode(encoder);
        encoder.bytes(&self.encapsulated_key);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            recipient: RecoveryPublicKey::decode(decoder)?,
            encapsulated_key: decoder.fixed_bytes()?,
            ciphertext: decoder.fixed_bytes()?,
        })
    }
}
