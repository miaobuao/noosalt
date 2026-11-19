use std::ops::Range;

use protocol_types::FileVersionId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};

/// Fixed private input provenance, never permission to fetch the base. A range
/// import constructs only replacement bytes, not the edited file's final tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileImportOrigin {
    Whole {
        base: Option<FileVersionId>,
    },
    ByteRange {
        base: FileVersionId,
        start: u64,
        end: u64,
    },
}

impl FileImportOrigin {
    pub fn base(self) -> Option<FileVersionId> {
        match self {
            Self::Whole { base } => base,
            Self::ByteRange { base, .. } => Some(base),
        }
    }

    pub fn range(self) -> Option<Range<u64>> {
        match self {
            Self::Whole { .. } => None,
            Self::ByteRange { start, end, .. } => Some(start..end),
        }
    }

    pub(crate) fn consistent(self) -> bool {
        match self {
            Self::Whole { .. } => true,
            Self::ByteRange { start, end, .. } => start <= end,
        }
    }
}

impl WireValue for FileImportOrigin {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Whole { base } => {
                encoder.array(2);
                encoder.unsigned(0);
                if let Some(base) = base {
                    base.encode(encoder);
                } else {
                    encoder.null();
                }
            }
            Self::ByteRange { base, start, end } => {
                encoder.array(4);
                encoder.unsigned(1);
                base.encode(encoder);
                encoder.unsigned(*start);
                encoder.unsigned(*end);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        let origin = match (fields, decoder.unsigned()?) {
            (2, 0) => Self::Whole {
                base: decoder.optional()?,
            },
            (4, 1) => Self::ByteRange {
                base: FileVersionId::decode(decoder)?,
                start: decoder.unsigned()?,
                end: decoder.unsigned()?,
            },
            _ => return Err(DecodeError::UnsupportedProfile),
        };
        if !origin.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(origin)
    }
}
