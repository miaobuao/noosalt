use protocol_crypto::{DomainIndexKey, ObjectBinding};
use protocol_types::cipher::CipherObjectV1;
use replica_kernel::files::FileContentRef;
use replica_kernel::objects::{FileBodyTraversal, FileRangeReader, ObjectError};

pub use protocol_types::replication::ReplicaBodySelection;

enum Traversal<'a> {
    Full(FileBodyTraversal<'a>),
    Range(FileRangeReader<'a>),
}

pub(super) struct ReplicaBodyTraversal<'a> {
    traversal: Traversal<'a>,
    ordinal: u64,
}

impl<'a> ReplicaBodyTraversal<'a> {
    pub fn new(
        content: FileContentRef,
        index: &'a DomainIndexKey,
        selection: ReplicaBodySelection,
    ) -> Result<Self, ObjectError> {
        let traversal = match selection {
            ReplicaBodySelection::Full => {
                Traversal::Full(FileBodyTraversal::new(content.into_root(), index)?)
            }
            ReplicaBodySelection::Range(range) => {
                Traversal::Range(FileRangeReader::new(content.into_root(), index, range)?)
            }
        };
        Ok(Self {
            traversal,
            ordinal: 0,
        })
    }

    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }

    pub fn selection(&self) -> ReplicaBodySelection {
        match &self.traversal {
            Traversal::Full(_) => ReplicaBodySelection::Full,
            Traversal::Range(reader) => ReplicaBodySelection::Range(reader.range()),
        }
    }

    pub fn requires_lease(&self) -> bool {
        match &self.traversal {
            Traversal::Full(_) => true,
            Traversal::Range(reader) => !reader.range().is_empty(),
        }
    }

    pub fn next_object(&mut self) -> Option<ObjectBinding> {
        match &mut self.traversal {
            Traversal::Full(traversal) => traversal.next_object(),
            Traversal::Range(reader) => reader.next_object(),
        }
    }

    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        let next = self
            .ordinal
            .checked_add(1)
            .ok_or(ObjectError::LengthOverflow)?;
        match &mut self.traversal {
            Traversal::Full(traversal) => traversal.supply(object),
            // Only raw ciphertext leaves the replication service. The local
            // range reader's authenticated plaintext is immediately zeroized.
            Traversal::Range(reader) => reader.supply(object).map(drop),
        }?;
        self.ordinal = next;
        Ok(())
    }

    pub fn finish(self) -> Result<(), ObjectError> {
        match self.traversal {
            Traversal::Full(traversal) => traversal.finish().map(drop),
            Traversal::Range(reader) => reader.finish(),
        }
    }
}
