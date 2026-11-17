use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{DomainControlId, FactId};

/// Untrusted queries for the complete seal or one of its original facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaDomainSealRequest {
    Index(DomainControlId),
    Fact {
        control: DomainControlId,
        fact: FactId,
    },
}

impl ReplicaDomainSealRequest {
    pub const MAX_ENCODED_LEN: usize = 71;

    pub fn control(self) -> DomainControlId {
        match self {
            Self::Index(control) | Self::Fact { control, .. } => control,
        }
    }
}

impl WireValue for ReplicaDomainSealRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        match self {
            Self::Index(control) => {
                encoder.unsigned(0);
                control.encode(encoder);
                encoder.null();
            }
            Self::Fact { control, fact } => {
                encoder.unsigned(1);
                control.encode(encoder);
                fact.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => {
                let control = DomainControlId::decode(decoder)?;
                decoder.null()?;
                Ok(Self::Index(control))
            }
            1 => Ok(Self::Fact {
                control: DomainControlId::decode(decoder)?,
                fact: FactId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
