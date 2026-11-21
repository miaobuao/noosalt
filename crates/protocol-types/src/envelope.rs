use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{AccessDomainId, DeviceId, KeyContextId, ProtocolProfileId, ReceivingKeyId, UserId};

mod shards;
pub use shards::{
    KEY_SHARD_MERKLE_FANOUT, KEY_SHARD_TARGET_RECIPIENTS, KeyEnvelopeShardV1, KeyShardNodeRefV1,
    KeyShardProofLevelV1, KeyShardProofV1, KeyShardTreeManifestV1,
};

/// Commitment to a high-entropy phase secret in its exact envelope context.
/// This is public data, not the secret, a password verifier or access authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhaseSecretCommitment([u8; 32]);

impl PhaseSecretCommitment {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl WireValue for PhaseSecretCommitment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

/// Immutable domain K_index commitment, fixed by the owner's signed genesis.
/// It neither hides low-entropy keys nor grants current access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainIndexCommitment([u8; 32]);

impl DomainIndexCommitment {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl WireValue for DomainIndexCommitment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretPurpose {
    DomainPhase,
    DomainIndex,
    DomainHistory,
}

impl WireValue for SecretPurpose {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::DomainPhase => 0,
            Self::DomainIndex => 2,
            Self::DomainHistory => 3,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::DomainPhase),
            2 => Ok(Self::DomainIndex),
            3 => Ok(Self::DomainHistory),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Independent of the final signed control ID: no ciphertext/hash cycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopeContextV1 {
    pub profile: ProtocolProfileId,
    pub domain: AccessDomainId,
    pub phase: u64,
    pub plan: KeyContextId,
    pub purpose: SecretPurpose,
}

impl WireValue for EnvelopeContextV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.profile.encode(encoder);
        self.domain.encode(encoder);
        encoder.unsigned(self.phase);
        self.plan.encode(encoder);
        self.purpose.encode(encoder);
        encoder.array(3);
        encoder.unsigned(0x0020); // DHKEM(X25519, HKDF-SHA256).
        encoder.unsigned(0x0001); // HKDF-SHA256.
        encoder.unsigned(0x0003); // ChaCha20Poly1305.
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let context = Self {
            profile: ProtocolProfileId::decode(decoder)?,
            domain: AccessDomainId::decode(decoder)?,
            phase: decoder.unsigned()?,
            plan: KeyContextId::decode(decoder)?,
            purpose: SecretPurpose::decode(decoder)?,
        };
        decoder.array(3)?;
        if decoder.unsigned()? != 0x0020
            || decoder.unsigned()? != 0x0001
            || decoder.unsigned()? != 0x0003
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(context)
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EnvelopeRecipientV1 {
    pub user: UserId,
    pub device: DeviceId,
    pub key_id: ReceivingKeyId,
    pub public_key: [u8; 32],
}

impl WireValue for EnvelopeRecipientV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        self.user.encode(encoder);
        self.device.encode(encoder);
        self.key_id.encode(encoder);
        encoder.bytes(&self.public_key);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
            device: DeviceId::decode(decoder)?,
            key_id: ReceivingKeyId::decode(decoder)?,
            public_key: decoder.fixed_bytes()?,
        })
    }
}

/// A single 32-byte secret and its 16-byte AEAD tag, not arbitrary file data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyEnvelopeV1 {
    pub recipient: EnvelopeRecipientV1,
    pub encapsulated_key: [u8; 32],
    pub ciphertext: [u8; 48],
}

impl WireValue for KeyEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        self.recipient.encode(encoder);
        encoder.bytes(&self.encapsulated_key);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        Ok(Self {
            recipient: EnvelopeRecipientV1::decode(decoder)?,
            encapsulated_key: decoder.fixed_bytes()?,
            ciphertext: decoder.fixed_bytes()?,
        })
    }
}
