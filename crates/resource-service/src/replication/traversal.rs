use std::ops::Range;

use resource_core::files::FileContentRef;
use resource_core::objects::{FileBodyTraversal, FileRangeReader, ObjectError};
use resource_crypto::{DomainIndexKey, ObjectBinding};
use resource_types::cipher::CipherObjectV1;

/// Local scheduling input, not a capability or proof of body availability.
/// An empty Range requests no objects; Full still authenticates an empty
/// file's root. Neither kind establishes durable saving or protection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaBodySelection {
    Full,
    Range(Range<u64>),
}

pub(super) enum ReplicaBodyTraversal<'a> {
    Full(FileBodyTraversal<'a>),
    Range(FileRangeReader<'a>),
}

impl<'a> ReplicaBodyTraversal<'a> {
    pub fn new(
        content: FileContentRef,
        index: &'a DomainIndexKey,
        selection: ReplicaBodySelection,
    ) -> Result<Self, ObjectError> {
        Ok(match selection {
            ReplicaBodySelection::Full => {
                Self::Full(FileBodyTraversal::new(content.into_root(), index)?)
            }
            ReplicaBodySelection::Range(range) => {
                Self::Range(FileRangeReader::new(content.into_root(), index, range)?)
            }
        })
    }

    pub fn selection(&self) -> ReplicaBodySelection {
        match self {
            Self::Full(_) => ReplicaBodySelection::Full,
            Self::Range(reader) => ReplicaBodySelection::Range(reader.range()),
        }
    }

    pub fn requires_lease(&self) -> bool {
        match self {
            Self::Full(_) => true,
            Self::Range(reader) => !reader.range().is_empty(),
        }
    }

    pub fn next_object(&mut self) -> Option<ObjectBinding> {
        match self {
            Self::Full(traversal) => traversal.next_object(),
            Self::Range(reader) => reader.next_object(),
        }
    }

    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        match self {
            Self::Full(traversal) => traversal.supply(object),
            // Only raw ciphertext leaves the replication service. The local
            // range reader's authenticated plaintext is immediately zeroized.
            Self::Range(reader) => reader.supply(object).map(drop),
        }
    }

    pub fn finish(self) -> Result<(), ObjectError> {
        match self {
            Self::Full(traversal) => traversal.finish().map(drop),
            Self::Range(reader) => reader.finish(),
        }
    }
}
