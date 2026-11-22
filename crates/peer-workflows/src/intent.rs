use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{
    CanonicalSet, FileVersionId, IntentDigest, ProtocolProfileId, ResourceRef, ResourceWritePolicy,
};
use replica_kernel::files::FileContentRef;
use zeroize::Zeroizing;

/// Immutable user intent. Ordinary saves retain their editing base; restoration
/// selects its current parent once, when the operation is first prepared.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileWriteIntent {
    Create {
        target: ResourceRef,
        profile: ProtocolProfileId,
        content: FileContentRef,
        write_policy: ResourceWritePolicy,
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
    Merge {
        target: ResourceRef,
        parents: CanonicalSet<FileVersionId>,
        content: FileContentRef,
    },
}

impl FileWriteIntent {
    pub(crate) fn valid_binding(&self) -> bool {
        match self {
            Self::Create {
                target, content, ..
            }
            | Self::Save {
                target, content, ..
            } => target.domain == content.domain(),
            Self::Restore { .. } => true,
            Self::Merge {
                target,
                parents,
                content,
            } => !parents.as_slice().is_empty() && target.domain == content.domain(),
        }
    }

    pub fn target(&self) -> ResourceRef {
        match self {
            Self::Create { target, .. }
            | Self::Save { target, .. }
            | Self::Restore { target, .. }
            | Self::Merge { target, .. } => *target,
        }
    }

    /// The operation's authenticated subject is bound separately by its host.
    /// An operation ID or this digest alone never authorizes an action.
    pub fn digest(&self) -> IntentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-intent-v1");
        let bytes = Zeroizing::new(self.to_canonical_bytes());
        hasher.update(&bytes);
        IntentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

impl WireValue for FileWriteIntent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(match self {
            Self::Create { .. } => 6,
            Self::Save { .. } | Self::Merge { .. } => 5,
            Self::Restore { .. } => 4,
        });
        SchemaVersion.encode(encoder);
        match self {
            Self::Create {
                target,
                profile,
                content,
                write_policy,
            } => {
                encoder.unsigned(0);
                target.encode(encoder);
                profile.encode(encoder);
                content.encode(encoder);
                write_policy.encode(encoder);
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
            Self::Merge {
                target,
                parents,
                content,
            } => {
                encoder.unsigned(3);
                target.encode(encoder);
                parents.encode(encoder);
                content.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        let intent = match (fields, decoder.unsigned()?) {
            (6, 0) => Self::Create {
                target: ResourceRef::decode(decoder)?,
                profile: ProtocolProfileId::decode(decoder)?,
                content: FileContentRef::decode(decoder)?,
                write_policy: ResourceWritePolicy::decode(decoder)?,
            },
            (5, 1) => Self::Save {
                target: ResourceRef::decode(decoder)?,
                base: FileVersionId::decode(decoder)?,
                content: FileContentRef::decode(decoder)?,
            },
            (4, 2) => Self::Restore {
                target: ResourceRef::decode(decoder)?,
                source: FileVersionId::decode(decoder)?,
            },
            (5, 3) => Self::Merge {
                target: ResourceRef::decode(decoder)?,
                parents: CanonicalSet::decode(decoder)?,
                content: FileContentRef::decode(decoder)?,
            },
            _ => return Err(DecodeError::UnsupportedProfile),
        };
        if !intent.valid_binding() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(intent)
    }
}
