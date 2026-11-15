use super::ReplicaBodySelection;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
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
    pub const ENCODED_LEN: usize = 73;

    pub fn target(self) -> ResourceRef {
        match self {
            Self::Inventory { target, .. } | Self::Facts { target } => target,
        }
    }
}

/// Fix one resource, exact version and explicit object selection. A decoded
/// scope contains no root descriptor, key, caller or qualification credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaBodyScope {
    pub target: ResourceRef,
    pub version: FactId,
    pub selection: ReplicaBodySelection,
}

/// All resource streams share one dispatch header and one accepting path.
/// Metadata keeps its original schema-one bytes; body uses the next mode tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaResourceScope {
    Metadata(ReplicaMetadataScope),
    Body(ReplicaBodyScope),
}

impl ReplicaResourceScope {
    /// The largest header contains two full-width unsigned range endpoints.
    pub const MAX_ENCODED_LEN: usize = 127;
}

impl WireValue for ReplicaResourceScope {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Metadata(scope) => scope.encode(encoder),
            Self::Body(scope) => scope.encode(encoder),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        let target = ResourceRef::decode(decoder)?;
        match tag {
            0 => Ok(Self::Metadata(ReplicaMetadataScope::Inventory {
                target,
                kind: ResourceKind::decode(decoder)?,
            })),
            1 => {
                decoder.null()?;
                Ok(Self::Metadata(ReplicaMetadataScope::Facts { target }))
            }
            2 => {
                decoder.array(2)?;
                Ok(Self::Body(ReplicaBodyScope {
                    target,
                    version: FactId::decode(decoder)?,
                    selection: ReplicaBodySelection::decode(decoder)?,
                }))
            }
            _ => Err(DecodeError::UnsupportedProfile),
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
        match ReplicaResourceScope::decode(decoder)? {
            ReplicaResourceScope::Metadata(scope) => Ok(scope),
            ReplicaResourceScope::Body(_) => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ReplicaBodyScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(2);
        self.target.encode(encoder);
        encoder.array(2);
        self.version.encode(encoder);
        self.selection.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match ReplicaResourceScope::decode(decoder)? {
            ReplicaResourceScope::Body(scope) => Ok(scope),
            ReplicaResourceScope::Metadata(_) => Err(DecodeError::UnsupportedProfile),
        }
    }
}
