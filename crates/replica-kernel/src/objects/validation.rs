use std::collections::BTreeSet;
use std::sync::Arc;

use protocol_crypto::{ChunkFingerprint, DomainIndexKey, ObjectBinding};
use protocol_types::ObjectId;
use protocol_types::cipher::CipherObjectV1;

use super::request::ObjectRequest;
use super::{
    ManifestDescriptor, ManifestNode, ManifestPosition, ObjectError, open_chunk, open_manifest,
};

mod checkpoint;
mod closure;
pub use closure::{FileBodyClosureValidation, ValidatedFileBodyClosure};

/// Private traversal data, never a body proof. Decoding cannot establish that
/// its frontier came from the root or that claimed contexts were authenticated.
/// A host must authenticate recovery data before trusting previous work.
pub struct BodyValidationCheckpoint {
    source: Arc<ManifestDescriptor>,
    index: ChunkFingerprint,
    opened: bool,
    pending: Vec<ObjectRequest>,
    verified: BTreeSet<[u8; 32]>,
}

/// The single body walker. Resumed state is construction/workflow data; even
/// completion cannot manufacture a ValidatedFileBody from serialized claims.
/// Service hosts authenticate saved progress and enforce their own barriers.
///
/// ```compile_fail
/// use replica_kernel::objects::{FileBodyTraversal, ValidatedFileBody};
/// fn revive(work: FileBodyTraversal<'_>) -> ValidatedFileBody {
///     work.finish().unwrap()
/// }
/// ```
pub struct FileBodyTraversal<'a> {
    index: &'a DomainIndexKey,
    state: BodyValidationCheckpoint,
}

impl<'a> FileBodyTraversal<'a> {
    pub fn new(
        root: impl Into<Arc<ManifestDescriptor>>,
        index: &'a DomainIndexKey,
    ) -> Result<Self, ObjectError> {
        let root = root.into();
        if root.binding().domain_id != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        root.validate_position(ManifestPosition::Root)?;
        Ok(Self {
            index,
            state: BodyValidationCheckpoint {
                source: Arc::clone(&root),
                index: index.fingerprint(&[]),
                opened: false,
                pending: vec![ObjectRequest::Root(root)],
                verified: BTreeSet::new(),
            },
        })
    }

    pub fn resume(
        state: BodyValidationCheckpoint,
        index: &'a DomainIndexKey,
    ) -> Result<Self, ObjectError> {
        if state.source.binding().domain_id != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        if !index.verify(&[], state.index) {
            return Err(ObjectError::FingerprintMismatch);
        }
        Ok(Self { index, state })
    }

    pub fn checkpoint(&self) -> &BodyValidationCheckpoint {
        &self.state
    }

    pub fn into_checkpoint(self) -> BodyValidationCheckpoint {
        self.state
    }

    pub fn next_object(&mut self) -> Option<ObjectBinding> {
        self.skip_verified();
        self.state.pending.last().map(ObjectRequest::binding)
    }

    /// An invalid supply changes no validation state and exposes no bytes.
    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        self.supply_object(object).map(drop)
    }

    fn supply_object(&mut self, object: &CipherObjectV1) -> Result<ObjectId, ObjectError> {
        self.skip_verified();
        let pending = self
            .state
            .pending
            .last()
            .ok_or(ObjectError::ValidationComplete)?;
        let node = match pending {
            ObjectRequest::Chunk(descriptor) => {
                open_chunk(object, descriptor, self.index)?;
                None
            }
            ObjectRequest::Manifest(descriptor) => {
                Some(open_manifest(object, descriptor, ManifestPosition::Child)?.into_node())
            }
            ObjectRequest::Root(descriptor) => {
                Some(open_manifest(object, descriptor, ManifestPosition::Root)?.into_node())
            }
        };
        let id = pending.binding().object_id;
        self.state.verified.insert(pending.context());
        let Some(completed) = self.state.pending.pop() else {
            return Err(ObjectError::ValidationComplete);
        };
        if matches!(completed, ObjectRequest::Root(_)) {
            self.state.opened = true;
        }
        match node {
            Some(ManifestNode::Leaf(chunks)) => {
                self.state
                    .pending
                    .extend(chunks.into_iter().rev().map(ObjectRequest::Chunk));
            }
            Some(ManifestNode::Branch(children)) => {
                self.state
                    .pending
                    .extend(children.into_iter().rev().map(ObjectRequest::Manifest));
            }
            Some(ManifestNode::EmptyRoot) | None => {}
        }
        Ok(id)
    }

    /// Return only completed traversal data, not deserialized body evidence.
    pub fn finish(mut self) -> Result<BodyValidationCheckpoint, ObjectError> {
        if self.next_object().is_some() {
            return Err(ObjectError::IncompleteValidation);
        }
        Ok(self.state)
    }

    fn skip_verified(&mut self) {
        while self
            .state
            .pending
            .last()
            .is_some_and(|pending| self.state.verified.contains(&pending.context()))
        {
            self.state.pending.pop();
        }
    }
}

/// Fresh-only validation evidence above the same walker. There is no resume
/// constructor: exporting a checkpoint deliberately discards this provenance.
pub struct FileBodyValidation<'a> {
    traversal: FileBodyTraversal<'a>,
}

impl<'a> FileBodyValidation<'a> {
    pub fn new(
        root: impl Into<Arc<ManifestDescriptor>>,
        index: &'a DomainIndexKey,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            traversal: FileBodyTraversal::new(root, index)?,
        })
    }

    pub fn next_object(&mut self) -> Option<ObjectBinding> {
        self.traversal.next_object()
    }

    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        self.traversal.supply(object)
    }

    pub fn into_checkpoint(self) -> BodyValidationCheckpoint {
        self.traversal.into_checkpoint()
    }

    pub fn finish(self) -> Result<ValidatedFileBody, ObjectError> {
        let completed = self.traversal.finish()?;
        Ok(ValidatedFileBody {
            contexts: completed.validated_contexts(),
            root: completed.source,
        })
    }
}

/// All reachable private contexts were checked against actual objects. This
/// process-local evidence is not a read capability or a durable-save receipt.
///
/// ```compile_fail
/// use replica_kernel::objects::ValidatedFileBody;
/// fn forge() -> ValidatedFileBody { ValidatedFileBody { root: todo!(), contexts: 0 } }
/// ```
pub struct ValidatedFileBody {
    root: Arc<ManifestDescriptor>,
    contexts: u64,
}

impl ValidatedFileBody {
    pub fn root(&self) -> &ManifestDescriptor {
        &self.root
    }

    pub fn validated_contexts(&self) -> u64 {
        self.contexts
    }
}
