use std::ops::Range;
use std::sync::Arc;

use protocol_crypto::ObjectBinding;
use protocol_types::AccessDomainId;
use protocol_types::cipher::CipherObjectV1;

use super::{
    ManifestConcat, ManifestDescriptor, ManifestPosition, ManifestSplit, ObjectError,
    PendingManifest, SealedManifest,
};

mod checkpoint;

enum ReplaceStep {
    End(Box<ManifestSplit>),
    Start {
        split: Box<ManifestSplit>,
        suffix: Arc<ManifestDescriptor>,
    },
    Prefix {
        concat: Box<ManifestConcat>,
        suffix: Arc<ManifestDescriptor>,
    },
    Suffix(Box<ManifestConcat>),
    Complete(Arc<ManifestDescriptor>),
}

/// Structural replacement at existing chunk boundaries, using only the
/// shared split and concat algorithms. Byte editing must first authenticate
/// and rechunk its seams with FileChunker; this is not a second chunker.
/// Checkpoints contain private roots, not authority or persistence receipts.
pub struct ManifestReplace {
    source: Arc<ManifestDescriptor>,
    range: Range<u64>,
    replacement: Arc<ManifestDescriptor>,
    step: ReplaceStep,
}

impl ManifestReplace {
    pub fn new(
        source: impl Into<Arc<ManifestDescriptor>>,
        range: Range<u64>,
        replacement: impl Into<Arc<ManifestDescriptor>>,
    ) -> Result<Self, ObjectError> {
        let source = source.into();
        let replacement = replacement.into();
        Self::validate_inputs(&source, &range, &replacement)?;
        let split = ManifestSplit::new(Arc::clone(&source), range.end)?;
        Ok(Self {
            source,
            range,
            replacement,
            step: ReplaceStep::End(Box::new(split)),
        })
    }

    fn validate_inputs(
        source: &ManifestDescriptor,
        range: &Range<u64>,
        replacement: &ManifestDescriptor,
    ) -> Result<(), ObjectError> {
        source.validate_position(ManifestPosition::Root)?;
        replacement.validate_position(ManifestPosition::Root)?;
        if source.binding().domain_id != replacement.binding().domain_id {
            return Err(ObjectError::WrongDomain);
        }
        if range.start > range.end || range.end > source.content_length() {
            return Err(ObjectError::InvalidRange);
        }
        (source.content_length() - (range.end - range.start))
            .checked_add(replacement.content_length())
            .ok_or(ObjectError::LengthOverflow)?;
        Ok(())
    }

    pub fn source(&self) -> &Arc<ManifestDescriptor> {
        &self.source
    }

    pub fn range(&self) -> Range<u64> {
        self.range.clone()
    }

    pub fn replacement(&self) -> &Arc<ManifestDescriptor> {
        &self.replacement
    }

    pub fn domain(&self) -> AccessDomainId {
        self.source.binding().domain_id
    }

    pub fn content_length(&self) -> u64 {
        self.source.content_length() - (self.range.end - self.range.start)
            + self.replacement.content_length()
    }

    pub fn next_object(&self) -> Option<ObjectBinding> {
        match &self.step {
            ReplaceStep::End(split) | ReplaceStep::Start { split, .. } => split.next_object(),
            ReplaceStep::Prefix { concat, .. } | ReplaceStep::Suffix(concat) => {
                concat.next_object()
            }
            ReplaceStep::Complete(_) => None,
        }
    }

    pub fn pending_manifest(&self) -> Option<&PendingManifest> {
        match &self.step {
            ReplaceStep::End(split) | ReplaceStep::Start { split, .. } => split.pending_manifest(),
            ReplaceStep::Prefix { concat, .. } | ReplaceStep::Suffix(concat) => {
                concat.pending_manifest()
            }
            ReplaceStep::Complete(_) => None,
        }
    }

    /// At most one actual object is consumed. Interior cuts keep the same
    /// pending read and report the original source's global chunk interval.
    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        match &mut self.step {
            ReplaceStep::End(split) | ReplaceStep::Start { split, .. } => split.supply(object)?,
            ReplaceStep::Prefix { concat, .. } | ReplaceStep::Suffix(concat) => {
                concat.supply(object)?;
            }
            ReplaceStep::Complete(_) => return Err(ObjectError::ValidationComplete),
        }
        self.settle();
        Ok(())
    }

    pub fn accept_manifest(&mut self, sealed: SealedManifest) -> Result<(), ObjectError> {
        match &mut self.step {
            ReplaceStep::End(split) | ReplaceStep::Start { split, .. } => {
                split.accept_manifest(sealed)?;
            }
            ReplaceStep::Prefix { concat, .. } | ReplaceStep::Suffix(concat) => {
                concat.accept_manifest(sealed)?;
            }
            ReplaceStep::Complete(_) => return Err(ObjectError::NoPendingOutput),
        }
        self.settle();
        Ok(())
    }

    pub fn root(&self) -> Option<&Arc<ManifestDescriptor>> {
        match &self.step {
            ReplaceStep::Complete(root) => Some(root),
            _ => None,
        }
    }

    pub fn into_root(self) -> Result<Arc<ManifestDescriptor>, ObjectError> {
        match self.step {
            ReplaceStep::Complete(root) => Ok(root),
            _ => Err(ObjectError::IncompleteBuild),
        }
    }

    fn settle(&mut self) {
        let next = match &self.step {
            ReplaceStep::End(split) => split.roots().and_then(|roots| {
                let (prefix, suffix) = roots.into_roots();
                let split = ManifestSplit::new(prefix, self.range.start).ok()?;
                Some(ReplaceStep::Start {
                    split: Box::new(split),
                    suffix,
                })
            }),
            ReplaceStep::Start { split, suffix } => split.roots().and_then(|roots| {
                Some(ReplaceStep::Prefix {
                    concat: Self::join(Arc::clone(roots.left()), Arc::clone(&self.replacement))?,
                    suffix: Arc::clone(suffix),
                })
            }),
            ReplaceStep::Prefix { concat, suffix } => concat.root().and_then(|prefix| {
                Some(ReplaceStep::Suffix(Self::join(
                    Arc::clone(prefix),
                    Arc::clone(suffix),
                )?))
            }),
            ReplaceStep::Suffix(concat) => concat
                .root()
                .map(|root| ReplaceStep::Complete(Arc::clone(root))),
            ReplaceStep::Complete(_) => None,
        };
        if let Some(next) = next {
            self.step = next;
        }
    }

    fn join(
        left: Arc<ManifestDescriptor>,
        right: Arc<ManifestDescriptor>,
    ) -> Option<Box<ManifestConcat>> {
        // The immutable request and recovery checks bound both intermediate
        // concatenations by the already checked final file length.
        ManifestConcat::new(left, right).ok().map(Box::new)
    }
}
