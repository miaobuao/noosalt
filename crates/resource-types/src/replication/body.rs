use std::ops::Range;

use crate::cipher::CipherObjectV1;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

/// Untrusted scheduling input, never a capability or body-availability proof.
/// An empty range needs no objects; Full still authenticates an empty root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaBodySelection {
    Full,
    Range(Range<u64>),
}

impl WireValue for ReplicaBodySelection {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Full => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Range(range) => {
                encoder.array(3);
                encoder.unsigned(1);
                encoder.unsigned(range.start);
                encoder.unsigned(range.end);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (1, 0) => Ok(Self::Full),
            (3, 1) => {
                let start = decoder.unsigned()?;
                let end = decoder.unsigned()?;
                if start > end {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Range(start..end))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Pull one object from the already selected, ordered file traversal. There
/// is deliberately no bare object ID or random-address download command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaBodyRequest {
    Next,
}

impl ReplicaBodyRequest {
    pub const ENCODED_LEN: usize = 3;
}

impl WireValue for ReplicaBodyRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.unsigned(0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Next),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Original authenticated ciphertext, or the end of this sender's selected
/// traversal. Neither decoding nor Complete accepts objects, acknowledges
/// durability, proves other ranges available, saves a file or protects a copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaBodyResponse {
    Object(Box<CipherObjectV1>),
    Complete,
}

impl WireValue for ReplicaBodyResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Object(object) => {
                encoder.unsigned(0);
                object.encode(encoder);
            }
            Self::Complete => {
                encoder.unsigned(1);
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Object(Box::new(CipherObjectV1::decode(decoder)?))),
            1 => {
                decoder.null()?;
                Ok(Self::Complete)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
