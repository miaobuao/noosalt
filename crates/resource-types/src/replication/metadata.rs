use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::fact::SignedFactEnvelopeV1;
use crate::inventory::{InventoryCommitment, InventoryPrefix, InventoryProof};
use crate::{FactId, ResourceKind, ResourceRef};

/// An untrusted stream selection, never a view or a source-disclosure grant.
/// Exact originals do not require disclosure of the whole resource inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaMetadataScope {
    Inventory {
        target: ResourceRef,
        kind: ResourceKind,
    },
    Facts {
        target: ResourceRef,
    },
}

impl ReplicaMetadataScope {
    /// All fields in the current schema have fixed canonical widths.
    pub const ENCODED_LEN: usize = 73;

    pub fn target(self) -> ResourceRef {
        match self {
            Self::Inventory { target, .. } | Self::Facts { target } => target,
        }
    }
}

impl WireValue for ReplicaMetadataScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        match self {
            Self::Inventory { target, kind } => {
                encoder.unsigned(0);
                target.encode(encoder);
                kind.encode(encoder);
            }
            Self::Facts { target } => {
                encoder.unsigned(1);
                target.encode(encoder);
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        let target = ResourceRef::decode(decoder)?;
        match tag {
            0 => Ok(Self::Inventory {
                target,
                kind: ResourceKind::decode(decoder)?,
            }),
            1 => {
                decoder.null()?;
                Ok(Self::Facts { target })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Data commands for one stream already bound to a qualified, fixed resource
/// inventory. Neither a fact ID nor a decoded command selects another source
/// or grants permission. The transport correlates each single-flight reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaMetadataRequest {
    Commitment,
    Probe(InventoryPrefix),
    Fact(FactId),
}

impl ReplicaMetadataRequest {
    /// A full-depth inventory prefix is the largest command in this schema.
    pub const MAX_ENCODED_LEN: usize = 41;
}

impl WireValue for ReplicaMetadataRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Commitment => {
                encoder.unsigned(0);
                encoder.null();
            }
            Self::Probe(prefix) => {
                encoder.unsigned(1);
                prefix.encode(encoder);
            }
            Self::Fact(id) => {
                encoder.unsigned(2);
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
                Ok(Self::Commitment)
            }
            1 => Ok(Self::Probe(InventoryPrefix::decode(decoder)?)),
            2 => Ok(Self::Fact(FactId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Public claims and original signed ciphertext only. Decoding does not verify
/// a proof, accept metadata, acknowledge durability or reconstitute a source.
/// Unavailable deliberately gives no object-specific rejection details.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaMetadataResponse {
    Commitment(InventoryCommitment),
    Probe(InventoryProof),
    Fact(Box<SignedFactEnvelopeV1>),
    Unavailable,
}

impl WireValue for ReplicaMetadataResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Commitment(commitment) => {
                encoder.unsigned(0);
                commitment.encode(encoder);
            }
            Self::Probe(proof) => {
                encoder.unsigned(1);
                proof.encode(encoder);
            }
            Self::Fact(original) => {
                encoder.unsigned(2);
                original.encode(encoder);
            }
            Self::Unavailable => {
                encoder.unsigned(3);
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Commitment(InventoryCommitment::decode(decoder)?)),
            1 => Ok(Self::Probe(InventoryProof::decode(decoder)?)),
            2 => Ok(Self::Fact(Box::new(SignedFactEnvelopeV1::decode(decoder)?))),
            3 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
