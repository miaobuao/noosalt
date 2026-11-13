use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{FileVersionId, IntentDigest, ObjectId, ProtocolProfileId, ResourceRef};

/// Opaque metadata, not evidence that the body or its decryption keys exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileContentRef {
    pub root: ObjectId,
    pub length: u64,
}

impl WireValue for FileContentRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.root.encode(encoder);
        encoder.unsigned(self.length);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            root: ObjectId::decode(decoder)?,
            length: decoder.unsigned()?,
        })
    }
}

/// Immutable user intent. Ordinary saves retain their editing base; restoration
/// selects its current parent once, when the operation is first prepared.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileWriteIntent {
    Create {
        target: ResourceRef,
        profile: ProtocolProfileId,
        content: FileContentRef,
    },
    Save {
        target: ResourceRef,
        base: FileVersionId,
        content: FileContentRef,
    },
    Restore {
        target: ResourceRef,
        source: FileVersionId,
    },
}

impl FileWriteIntent {
    pub fn target(&self) -> ResourceRef {
        match self {
            Self::Create { target, .. }
            | Self::Save { target, .. }
            | Self::Restore { target, .. } => *target,
        }
    }

    /// The operation's authenticated subject is bound separately by its host.
    /// An operation ID or this digest alone never authorizes an action.
    pub fn digest(&self) -> IntentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-intent-v1");
        hasher.update(&self.to_canonical_bytes());
        IntentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

impl WireValue for FileWriteIntent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(match self {
            Self::Create { .. } | Self::Save { .. } => 5,
            Self::Restore { .. } => 4,
        });
        SchemaVersion.encode(encoder);
        match self {
            Self::Create {
                target,
                profile,
                content,
            } => {
                encoder.unsigned(0);
                target.encode(encoder);
                profile.encode(encoder);
                content.encode(encoder);
            }
            Self::Save {
                target,
                base,
                content,
            } => {
                encoder.unsigned(1);
                target.encode(encoder);
                base.encode(encoder);
                content.encode(encoder);
            }
            Self::Restore { target, source } => {
                encoder.unsigned(2);
                target.encode(encoder);
                source.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (fields, decoder.unsigned()?) {
            (5, 0) => Ok(Self::Create {
                target: ResourceRef::decode(decoder)?,
                profile: ProtocolProfileId::decode(decoder)?,
                content: FileContentRef::decode(decoder)?,
            }),
            (5, 1) => Ok(Self::Save {
                target: ResourceRef::decode(decoder)?,
                base: FileVersionId::decode(decoder)?,
                content: FileContentRef::decode(decoder)?,
            }),
            (4, 2) => Ok(Self::Restore {
                target: ResourceRef::decode(decoder)?,
                source: FileVersionId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
