use std::collections::BTreeSet;

use resource_crypto::{DomainIndexKey, ObjectBinding};
use resource_types::cipher::CipherObjectV1;
use resource_types::codec::{Encoder, WireValue};
use zeroize::Zeroizing;

use super::{
    ChunkDescriptor, ManifestDescriptor, ManifestNode, ManifestPosition, ObjectError, open_chunk,
    open_manifest,
};

enum PendingObject {
    Chunk(ChunkDescriptor),
    Manifest(ManifestDescriptor, ManifestPosition),
}

impl PendingObject {
    fn binding(&self) -> ObjectBinding {
        match self {
            Self::Chunk(descriptor) => descriptor.binding(),
            Self::Manifest(descriptor, _) => descriptor.binding(),
        }
    }

    fn context(&self) -> [u8; 32] {
        let mut encoder = Encoder::default();
        encoder.array(2);
        match self {
            Self::Chunk(descriptor) => {
                encoder.unsigned(0);
                descriptor.encode(&mut encoder);
            }
            Self::Manifest(descriptor, position) => {
                encoder.unsigned(if *position == ManifestPosition::Root {
                    1
                } else {
                    2
                });
                descriptor.encode(&mut encoder);
            }
        }
        let bytes = Zeroizing::new(encoder.into_bytes());
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-private-validation-context-v1");
        hasher.update(&bytes);
        *hasher.finalize().as_bytes()
    }
}

/// One object per supply step, with an explicit stack. The host controls IO,
/// scheduling budgets and cancellation, and must keep its own access barrier.
/// Verified contexts are private to this validation and this exact K_index.
pub struct FileBodyValidation<'a> {
    index: &'a DomainIndexKey,
    root: Option<ManifestDescriptor>,
    pending: Vec<PendingObject>,
    verified: BTreeSet<[u8; 32]>,
}

impl<'a> FileBodyValidation<'a> {
    pub fn new(root: ManifestDescriptor, index: &'a DomainIndexKey) -> Result<Self, ObjectError> {
        if root.binding().domain_id != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        root.validate_position(ManifestPosition::Root)?;
        Ok(Self {
            index,
            root: None,
            pending: vec![PendingObject::Manifest(root, ManifestPosition::Root)],
            verified: BTreeSet::new(),
        })
    }

    pub fn next_object(&mut self) -> Option<ObjectBinding> {
        self.skip_verified();
        self.pending.last().map(PendingObject::binding)
    }

    /// An invalid supply changes no validation state and exposes no bytes.
    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        self.skip_verified();
        let pending = self.pending.last().ok_or(ObjectError::ValidationComplete)?;
        let node = match pending {
            PendingObject::Chunk(descriptor) => {
                open_chunk(object, descriptor, self.index)?;
                None
            }
            PendingObject::Manifest(descriptor, position) => {
                Some(open_manifest(object, descriptor, *position)?.into_node())
            }
        };
        self.verified.insert(pending.context());
        let completed = self.pending.pop().unwrap();
        if let PendingObject::Manifest(descriptor, ManifestPosition::Root) = completed {
            self.root = Some(descriptor);
        }
        match node {
            Some(ManifestNode::Leaf(chunks)) => {
                self.pending
                    .extend(chunks.into_iter().rev().map(PendingObject::Chunk));
            }
            Some(ManifestNode::Branch(children)) => {
                self.pending
                    .extend(children.into_iter().rev().map(|descriptor| {
                        PendingObject::Manifest(descriptor, ManifestPosition::Child)
                    }));
            }
            Some(ManifestNode::EmptyRoot) | None => {}
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<ValidatedFileBody, ObjectError> {
        if self.next_object().is_some() {
            return Err(ObjectError::IncompleteValidation);
        }
        Ok(ValidatedFileBody {
            root: self.root.ok_or(ObjectError::IncompleteValidation)?,
            contexts: self.verified.len() as u64,
        })
    }

    fn skip_verified(&mut self) {
        while self
            .pending
            .last()
            .is_some_and(|pending| self.verified.contains(&pending.context()))
        {
            self.pending.pop();
        }
    }
}

/// All reachable private contexts were checked against actual objects. This
/// process-local evidence is not a read capability or a durable-save receipt.
///
/// ```compile_fail
/// use resource_core::objects::ValidatedFileBody;
/// fn forge() -> ValidatedFileBody { ValidatedFileBody { root: todo!(), contexts: 0 } }
/// ```
pub struct ValidatedFileBody {
    root: ManifestDescriptor,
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
