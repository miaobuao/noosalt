use std::ops::Range;
use std::sync::Arc;

use resource_crypto::{ChunkFingerprint, DomainIndexKey, ObjectBinding};
use resource_types::cipher::CipherObjectV1;

use super::{
    ChunkBoundary, ChunkDescriptor, EditChunkingCheckpoint, FileEditChunker, ManifestBuilder,
    ManifestDescriptor, ManifestReplace, ObjectError, PendingManifest, RechunkedRange,
    SealedManifest,
};

mod checkpoint;

struct EditBuildData {
    source: Arc<ManifestDescriptor>,
    range: Range<u64>,
    index: ChunkFingerprint,
    replacement_length: u64,
    input_eof: bool,
}

struct RewriteStep<E> {
    editor: E,
    builder: ManifestBuilder,
}

struct RewrittenSpan {
    source: Range<u64>,
    length: u64,
}

impl RewrittenSpan {
    fn of(result: &RechunkedRange) -> Self {
        Self {
            source: result.source_range(),
            length: result.content_length(),
        }
    }
}

enum EditBuildStep<E> {
    Rechunk(Box<RewriteStep<E>>),
    Replace {
        rewritten: RewrittenSpan,
        replace: Box<ManifestReplace>,
    },
    Complete {
        rewritten: RewrittenSpan,
        root: Arc<ManifestDescriptor>,
    },
}

impl<E> EditBuildStep<E> {
    fn map_editor<T, Error>(
        self,
        map: impl FnOnce(E) -> Result<T, Error>,
    ) -> Result<EditBuildStep<T>, Error> {
        Ok(match self {
            Self::Rechunk(rewrite) => EditBuildStep::Rechunk(Box::new(RewriteStep {
                editor: map(rewrite.editor)?,
                builder: rewrite.builder,
            })),
            Self::Replace { rewritten, replace } => EditBuildStep::Replace { rewritten, replace },
            Self::Complete { rewritten, root } => EditBuildStep::Complete { rewritten, root },
        })
    }
}

/// Secret-bearing construction data, not authority, available body or a save
/// receipt. A host must authenticate this data before accepting its frontier.
pub struct EditBuildCheckpoint {
    data: EditBuildData,
    step: EditBuildStep<EditChunkingCheckpoint>,
}

/// One byte-edit construction path: authenticated rechunking, the single
/// manifest builder, then structural replacement. This performs no IO and
/// cannot acknowledge publication, durable saving or untouched availability.
pub struct FileEditBuilder<'a> {
    index: &'a DomainIndexKey,
    data: EditBuildData,
    step: EditBuildStep<FileEditChunker<'a>>,
}

impl<'a> FileEditBuilder<'a> {
    pub fn new(
        source: impl Into<Arc<ManifestDescriptor>>,
        index: &'a DomainIndexKey,
        range: Range<u64>,
    ) -> Result<Self, ObjectError> {
        let source = source.into();
        let editor = FileEditChunker::new(Arc::clone(&source), index, range.clone())?;
        Ok(Self {
            index,
            data: EditBuildData {
                source,
                range,
                index: index.fingerprint(&[]),
                replacement_length: 0,
                input_eof: false,
            },
            step: EditBuildStep::Rechunk(Box::new(RewriteStep {
                editor,
                builder: ManifestBuilder::new(index.domain()),
            })),
        })
    }

    pub fn resume(
        state: EditBuildCheckpoint,
        index: &'a DomainIndexKey,
    ) -> Result<Self, ObjectError> {
        if state.data.source.binding().domain_id != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        if !index.verify(&[], state.data.index) {
            return Err(ObjectError::FingerprintMismatch);
        }
        Ok(Self {
            index,
            data: state.data,
            step: state
                .step
                .map_editor(|state| FileEditChunker::resume(state, index))?,
        })
    }

    /// Move private windows rather than cloning plaintext to checkpoint them.
    pub fn into_checkpoint(self) -> EditBuildCheckpoint {
        let step = self
            .step
            .map_editor(|editor| Ok::<_, std::convert::Infallible>(editor.into_checkpoint()));
        EditBuildCheckpoint {
            data: self.data,
            step: step.unwrap_or_else(|never| match never {}),
        }
    }

    pub fn source(&self) -> &Arc<ManifestDescriptor> {
        &self.data.source
    }

    pub fn range(&self) -> Range<u64> {
        self.data.range.clone()
    }

    pub fn replacement_length(&self) -> u64 {
        self.data.replacement_length
    }

    /// Rewritten bytes whose references were accepted, not published bytes.
    pub fn processed_length(&self) -> u64 {
        match &self.step {
            EditBuildStep::Rechunk(rewrite) => rewrite.editor.processed_length(),
            EditBuildStep::Replace { rewritten, .. }
            | EditBuildStep::Complete { rewritten, .. } => rewritten.length,
        }
    }

    pub fn is_input_finished(&self) -> bool {
        self.data.input_eof
    }

    pub fn needs_input(&self) -> bool {
        matches!(&self.step, EditBuildStep::Rechunk(rewrite)
            if rewrite.builder.pending_manifest().is_none() && rewrite.editor.needs_input())
    }

    pub fn next_object(&self) -> Option<ObjectBinding> {
        match &self.step {
            EditBuildStep::Rechunk(rewrite) if rewrite.builder.pending_manifest().is_none() => {
                rewrite.editor.next_object()
            }
            EditBuildStep::Replace { replace, .. } => replace.next_object(),
            _ => None,
        }
    }

    pub fn pending_manifest(&self) -> Option<&PendingManifest> {
        match &self.step {
            EditBuildStep::Rechunk(rewrite) => rewrite.builder.pending_manifest(),
            EditBuildStep::Replace { replace, .. } => replace.pending_manifest(),
            EditBuildStep::Complete { .. } => None,
        }
    }

    pub fn boundary(&self) -> Option<ChunkBoundary> {
        match &self.step {
            EditBuildStep::Rechunk(rewrite) if rewrite.builder.pending_manifest().is_none() => {
                rewrite.editor.boundary()
            }
            _ => None,
        }
    }

    pub fn pending_bytes(&self) -> Option<&[u8]> {
        match &self.step {
            EditBuildStep::Rechunk(rewrite) if rewrite.builder.pending_manifest().is_none() => {
                rewrite.editor.pending_bytes()
            }
            _ => None,
        }
    }

    /// Accept only the returned prefix, not a durable input acknowledgement.
    /// Hosts must preserve submitted new bytes independently of baseline reads.
    pub fn push(&mut self, input: &[u8]) -> Result<usize, ObjectError> {
        if self.data.input_eof {
            return Err(ObjectError::InputFinished);
        }
        let EditBuildStep::Rechunk(rewrite) = &mut self.step else {
            unreachable!()
        };
        if rewrite.builder.pending_manifest().is_some() {
            return Err(ObjectError::PendingOutput);
        }
        let accepted = rewrite.editor.push(input)?;
        self.data.replacement_length = rewrite.editor.replacement_length();
        Ok(accepted)
    }

    pub fn finish_input(&mut self) {
        self.data.input_eof = true;
        if let EditBuildStep::Rechunk(rewrite) = &mut self.step {
            rewrite.editor.finish_input();
        }
        self.settle();
    }

    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        match &mut self.step {
            EditBuildStep::Rechunk(rewrite) => {
                if rewrite.builder.pending_manifest().is_some() {
                    return Err(ObjectError::PendingOutput);
                }
                rewrite.editor.supply(object)?;
            }
            EditBuildStep::Replace { replace, .. } => replace.supply(object)?,
            EditBuildStep::Complete { .. } => return Err(ObjectError::ValidationComplete),
        }
        self.settle();
        Ok(())
    }

    /// Accept only the expected private fingerprint and length. This does not
    /// check ciphertext or publication: the host must verify and durably keep
    /// the actual typed chunk work before advancing this reference frontier.
    pub fn accept_chunk_reference(
        &mut self,
        descriptor: ChunkDescriptor,
    ) -> Result<ChunkBoundary, ObjectError> {
        let boundary = self.boundary().ok_or(ObjectError::NoPendingOutput)?;
        if descriptor.binding().domain_id != self.index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        if descriptor.binding().plaintext_length != boundary.length {
            return Err(ObjectError::PreparationMismatch);
        }
        if !self
            .index
            .verify(self.pending_bytes().unwrap(), descriptor.fingerprint())
        {
            return Err(ObjectError::FingerprintMismatch);
        }
        let EditBuildStep::Rechunk(rewrite) = &mut self.step else {
            unreachable!()
        };
        rewrite.builder.push_chunk(descriptor)?;
        let consumed = rewrite.editor.consume_chunk()?;
        self.settle();
        Ok(consumed)
    }

    pub fn accept_manifest(&mut self, sealed: SealedManifest) -> Result<(), ObjectError> {
        match &mut self.step {
            EditBuildStep::Rechunk(rewrite) => rewrite.builder.accept_manifest(sealed)?,
            EditBuildStep::Replace { replace, .. } => replace.accept_manifest(sealed)?,
            EditBuildStep::Complete { .. } => return Err(ObjectError::NoPendingOutput),
        }
        self.settle();
        Ok(())
    }

    pub fn root(&self) -> Option<&Arc<ManifestDescriptor>> {
        match &self.step {
            EditBuildStep::Complete { root, .. } => Some(root),
            _ => None,
        }
    }

    pub fn rewritten_range(&self) -> Option<Range<u64>> {
        match &self.step {
            EditBuildStep::Rechunk(rewrite) => {
                rewrite.editor.result().map(RechunkedRange::source_range)
            }
            EditBuildStep::Replace { rewritten, .. }
            | EditBuildStep::Complete { rewritten, .. } => Some(rewritten.source.clone()),
        }
    }

    pub fn into_root(self) -> Result<Arc<ManifestDescriptor>, ObjectError> {
        match self.step {
            EditBuildStep::Complete { root, .. } => Ok(root),
            _ => Err(ObjectError::IncompleteBuild),
        }
    }

    fn settle(&mut self) {
        let next = match &mut self.step {
            EditBuildStep::Rechunk(rewrite) => {
                if rewrite.editor.result().is_some() {
                    rewrite.builder.finish_input();
                }
                if rewrite.builder.root().is_none() {
                    return;
                }
                let rewritten = RewrittenSpan::of(
                    rewrite
                        .editor
                        .result()
                        .expect("completed construction has a rechunked interval"),
                );
                let old = std::mem::replace(
                    &mut rewrite.builder,
                    ManifestBuilder::new(self.index.domain()),
                );
                let replace = ManifestReplace::new(
                    Arc::clone(&self.data.source),
                    rewritten.source.clone(),
                    old.into_root().unwrap(),
                )
                .expect("rechunking preserves the checked final edit length");
                EditBuildStep::Replace {
                    rewritten,
                    replace: Box::new(replace),
                }
            }
            EditBuildStep::Replace { rewritten, replace } => {
                let Some(root) = replace.root() else {
                    return;
                };
                EditBuildStep::Complete {
                    rewritten: RewrittenSpan {
                        source: rewritten.source.clone(),
                        length: rewritten.length,
                    },
                    root: Arc::clone(root),
                }
            }
            EditBuildStep::Complete { .. } => return,
        };
        self.step = next;
    }
}
