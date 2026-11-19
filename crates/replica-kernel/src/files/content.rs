use std::fmt;
use std::sync::Arc;

use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::{AccessDomainId, ObjectId};

use crate::objects::{ManifestDescriptor, ManifestPosition, ObjectError};

/// Private expected context, not body availability, authority or durability.
/// Clones share one zeroizing key allocation; Debug never discloses its fields.
#[derive(Clone)]
pub struct FileContentRef(Arc<ManifestDescriptor>);

impl FileContentRef {
    pub fn new(root: impl Into<Arc<ManifestDescriptor>>) -> Result<Self, ObjectError> {
        let root = root.into();
        root.validate_position(ManifestPosition::Root)?;
        Ok(Self(root))
    }

    pub fn root(&self) -> &ManifestDescriptor {
        &self.0
    }

    pub fn root_id(&self) -> ObjectId {
        self.0.binding().object_id
    }

    pub fn domain(&self) -> AccessDomainId {
        self.0.binding().domain_id
    }

    pub fn length(&self) -> u64 {
        self.0.content_length()
    }

    /// Transfer shared ownership without duplicating the root DEK.
    pub fn into_root(self) -> Arc<ManifestDescriptor> {
        self.0
    }
}

impl fmt::Debug for FileContentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileContentRef(<private>)")
    }
}

impl PartialEq for FileContentRef {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.0.binding() == other.0.binding()
                && self.0.height() == other.0.height()
                && self.0.content_length() == other.0.content_length()
                && self.0.key().expose_secret() == other.0.key().expose_secret())
    }
}

impl Eq for FileContentRef {}

impl WireValue for FileContentRef {
    fn encode(&self, encoder: &mut Encoder) {
        self.0.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Self::new(ManifestDescriptor::decode(decoder)?).map_err(|_| DecodeError::InvalidValue)
    }
}
