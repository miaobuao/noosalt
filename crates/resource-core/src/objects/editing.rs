use std::collections::VecDeque;
use std::ops::Range;
use std::sync::Arc;

use resource_crypto::{ChunkFingerprint, DomainIndexKey, ObjectBinding};
use resource_types::cipher::CipherObjectV1;
use zeroize::{Zeroize, Zeroizing};

use super::{
    ChunkBoundary, ChunkingCheckpoint, FileChunker, MAX_CHUNK_BYTES, ManifestDescriptor,
    ManifestPosition, ObjectError, RangeReadCheckpoint,
};

mod checkpoint;

enum EditSource {
    Prefix(RangeReadCheckpoint),
    Replacement,
    Suffix(RangeReadCheckpoint),
}

struct SourceFragment {
    bytes: Zeroizing<Vec<u8>>,
    consumed: usize,
}

impl SourceFragment {
    fn remaining(&self) -> &[u8] {
        &self.bytes[self.consumed..]
    }
}

struct EditFrontier<C> {
    chunker: C,
    phase: EditSource,
    anchor: Option<u64>,
    pending: Option<SourceFragment>,
    tail_position: u64,
    boundaries: VecDeque<u64>,
}

enum EditState<C> {
    Active(Box<EditFrontier<C>>),
    Complete(RechunkedRange),
}

impl<C> EditState<C> {
    fn map_chunker<T, E>(self, map: impl FnOnce(C) -> Result<T, E>) -> Result<EditState<T>, E> {
        Ok(match self {
            Self::Active(active) => EditState::Active(Box::new(EditFrontier {
                chunker: map(active.chunker)?,
                phase: active.phase,
                anchor: active.anchor,
                pending: active.pending,
                tail_position: active.tail_position,
                boundaries: active.boundaries,
            })),
            Self::Complete(result) => EditState::Complete(result),
        })
    }
}

struct EditData {
    source: Arc<ManifestDescriptor>,
    range: Range<u64>,
    index: ChunkFingerprint,
    replacement_length: u64,
    input_eof: bool,
}

/// Private resumable work, not authentication, authority or a save receipt.
/// Contains plaintext and private descriptors; encode only in protected storage.
pub struct EditChunkingCheckpoint {
    data: EditData,
    state: EditState<ChunkingCheckpoint>,
}

impl EditChunkingCheckpoint {
    pub(super) fn index_fingerprint(&self) -> ChunkFingerprint {
        self.data.index
    }
}

/// Replace this original chunk-aligned interval with the emitted chunks.
/// This establishes neither object publication nor availability of the reused
/// prefix/suffix, caller authority, durable saving or protection completion.
pub struct RechunkedRange {
    source: Range<u64>,
    length: u64,
}

impl RechunkedRange {
    pub fn source_range(&self) -> Range<u64> {
        self.source.clone()
    }

    pub fn content_length(&self) -> u64 {
        self.length
    }
}

/// Authenticated byte replacement with the single FileChunker implementation.
/// Reads only the starting chunk and the suffix until boundary resynchronizing;
/// deleted interior bytes are not read. Holds at most one source plaintext and
/// one chunking window, never the replacement or the original file in full.
/// Emitted chunk offsets start at zero within the rewritten interval.
pub struct FileEditChunker<'a> {
    index: &'a DomainIndexKey,
    data: EditData,
    state: EditState<FileChunker>,
}

impl<'a> FileEditChunker<'a> {
    pub fn new(
        source: impl Into<Arc<ManifestDescriptor>>,
        index: &'a DomainIndexKey,
        range: Range<u64>,
    ) -> Result<Self, ObjectError> {
        let source = source.into();
        source.validate_position(ManifestPosition::Root)?;
        if source.binding().domain_id != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        if range.start > range.end || range.end > source.content_length() {
            return Err(ObjectError::InvalidRange);
        }
        let phase = if range.start == 0 {
            EditSource::Replacement
        } else {
            // cut_gear tests the byte at its returned cut, outside the chunk.
            // Even a non-EOF boundary edit can invalidate the preceding cut.
            EditSource::Prefix(RangeReadCheckpoint::new(
                Arc::clone(&source),
                index,
                range.start - 1..range.start,
            )?)
        };
        let anchor = (range.start == 0).then_some(0);
        let tail_position = range.end;
        let mut boundaries = VecDeque::new();
        if range.end == 0 {
            boundaries.push_back(0);
        }
        Ok(Self {
            index,
            data: EditData {
                source,
                range,
                index: index.fingerprint(&[]),
                replacement_length: 0,
                input_eof: false,
            },
            state: EditState::Active(Box::new(EditFrontier {
                chunker: FileChunker::new(index),
                phase,
                anchor,
                pending: None,
                tail_position,
                boundaries,
            })),
        })
    }

    pub fn resume(
        checkpoint: EditChunkingCheckpoint,
        index: &'a DomainIndexKey,
    ) -> Result<Self, ObjectError> {
        if checkpoint.data.source.binding().domain_id != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        if !index.verify(&[], checkpoint.data.index) {
            return Err(ObjectError::FingerprintMismatch);
        }
        Ok(Self {
            index,
            data: checkpoint.data,
            state: checkpoint
                .state
                .map_chunker(|state| FileChunker::resume(state, index))?,
        })
    }

    /// Move the window and lookahead without copying plaintext allocations.
    pub fn into_checkpoint(self) -> EditChunkingCheckpoint {
        let state = self
            .state
            .map_chunker(|chunker| Ok::<_, std::convert::Infallible>(chunker.into_checkpoint()));
        EditChunkingCheckpoint {
            data: self.data,
            state: state.unwrap_or_else(|never| match never {}),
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

    pub fn processed_length(&self) -> u64 {
        match &self.state {
            EditState::Active(active) => active.chunker.processed_length(),
            EditState::Complete(result) => result.content_length(),
        }
    }

    pub fn is_input_finished(&self) -> bool {
        self.data.input_eof
    }

    pub fn needs_input(&self) -> bool {
        !self.data.input_eof
            && matches!(&self.state, EditState::Active(active)
                if matches!(active.phase, EditSource::Replacement)
                    && active.pending.is_none() && active.chunker.boundary().is_none())
    }

    pub fn next_object(&self) -> Option<ObjectBinding> {
        let EditState::Active(active) = &self.state else {
            return None;
        };
        if active.pending.is_some() || active.chunker.boundary().is_some() {
            return None;
        }
        match &active.phase {
            EditSource::Prefix(reader) | EditSource::Suffix(reader) => reader.next_object(),
            EditSource::Replacement => None,
        }
    }

    pub fn boundary(&self) -> Option<ChunkBoundary> {
        match &self.state {
            EditState::Active(active) => active.chunker.boundary(),
            EditState::Complete(_) => None,
        }
    }

    pub fn pending_bytes(&self) -> Option<&[u8]> {
        match &self.state {
            EditState::Active(active) => active.chunker.pending_bytes(),
            EditState::Complete(_) => None,
        }
    }

    /// Accept only the returned prefix. Pending source reads and emitted
    /// chunks must be advanced before accepting more replacement input.
    pub fn push(&mut self, input: &[u8]) -> Result<usize, ObjectError> {
        if self.data.input_eof {
            return Err(ObjectError::InputFinished);
        }
        let EditState::Active(active) = &mut self.state else {
            unreachable!()
        };
        if active.chunker.boundary().is_some() {
            return Err(ObjectError::PendingOutput);
        }
        if !matches!(active.phase, EditSource::Replacement) || active.pending.is_some() {
            return Err(ObjectError::IncompleteRead);
        }
        let buffered = active.chunker.received_length() - active.chunker.processed_length();
        let count = input.len().min((MAX_CHUNK_BYTES - buffered) as usize);
        let length = self
            .data
            .replacement_length
            .checked_add(count as u64)
            .ok_or(ObjectError::LengthOverflow)?;
        (self.data.source.content_length() - (self.data.range.end - self.data.range.start))
            .checked_add(length)
            .ok_or(ObjectError::LengthOverflow)?;
        let accepted = active.chunker.push(&input[..count])?;
        self.data.replacement_length = length;
        Ok(accepted)
    }

    /// Explicit, idempotent EOF for replacement input, not for the old tail.
    /// It may precede the starting read when deleting without new bytes.
    pub fn finish_input(&mut self) {
        self.data.input_eof = true;
        self.pump();
    }

    /// Hash, AEAD, length and private fingerprint checks all precede progress.
    /// A failed actual object leaves this step pending and yields no bytes.
    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        let EditState::Active(active) = &mut self.state else {
            return Err(ObjectError::ValidationComplete);
        };
        if active.chunker.boundary().is_some() || active.pending.is_some() {
            return Err(ObjectError::PendingOutput);
        }
        let (reader, suffix) = match &mut active.phase {
            EditSource::Prefix(reader) => (reader, false),
            EditSource::Suffix(reader) => (reader, true),
            EditSource::Replacement => return Err(ObjectError::InputRequired),
        };
        let fragment = reader.supply(object, self.index)?;
        if let Some(fragment) = fragment {
            let boundary = fragment.chunk_boundary();
            if boundary.offset >= self.data.range.end {
                active.remember_boundary(boundary.offset);
            }
            let end = boundary.offset + boundary.length;
            if end >= self.data.range.end {
                active.remember_boundary(end);
            }
            if suffix {
                active.pending = Some(SourceFragment {
                    bytes: fragment.into_selected_bytes(),
                    consumed: 0,
                });
            } else {
                let fragment = fragment.into_chunk_prefix(self.data.range.start);
                active.anchor = Some(fragment.offset());
                let accepted = active
                    .chunker
                    .push(fragment.as_bytes())
                    .expect("the starting prefix fits the empty chunking window");
                debug_assert_eq!(accepted, fragment.as_bytes().len());
                active.phase = EditSource::Replacement;
            }
        }
        self.pump();
        Ok(())
    }

    /// Consumption advances the pure edit, not object publication. A host
    /// must persist the original output before acknowledging this boundary.
    pub fn consume_chunk(&mut self) -> Result<ChunkBoundary, ObjectError> {
        let EditState::Active(active) = &mut self.state else {
            return Err(ObjectError::NoPendingOutput);
        };
        let boundary = active.chunker.consume_chunk()?;
        self.pump();
        Ok(boundary)
    }

    pub fn result(&self) -> Option<&RechunkedRange> {
        match &self.state {
            EditState::Complete(result) => Some(result),
            _ => None,
        }
    }

    pub fn into_result(self) -> Result<RechunkedRange, ObjectError> {
        match self.state {
            EditState::Complete(result) => Ok(result),
            _ => Err(ObjectError::IncompleteBuild),
        }
    }

    fn pump(&mut self) {
        let EditState::Active(active) = &mut self.state else {
            return;
        };
        if active.chunker.boundary().is_none()
            && let Some(pending) = &mut active.pending
        {
            let count = active
                .chunker
                .push(pending.remaining())
                .expect("authenticated source bytes fit the checked edit length");
            pending.bytes[pending.consumed..pending.consumed + count].zeroize();
            pending.consumed += count;
            active.tail_position += count as u64;
            if pending.remaining().is_empty() {
                active.pending = None;
            }
        }
        if self.data.input_eof && matches!(active.phase, EditSource::Replacement) {
            active.phase = EditSource::Suffix(
                RangeReadCheckpoint::new(
                    Arc::clone(&self.data.source),
                    self.index,
                    self.data.range.end..self.data.source.content_length(),
                )
                .expect("the fixed edit suffix lies within its source"),
            );
        }
        if let EditSource::Suffix(reader) = &active.phase
            && reader.next_object().is_none()
            && active.pending.is_none()
        {
            active.chunker.finish_input();
        }
        if self.data.input_eof
            && let Some(anchor) = active.anchor
        {
            let threshold = (self.data.range.start - anchor) + self.data.replacement_length;
            let length = active.chunker.processed_length();
            if length >= threshold {
                let end = self.data.range.end + (length - threshold);
                debug_assert!(end <= active.tail_position);
                while active
                    .boundaries
                    .front()
                    .is_some_and(|boundary| *boundary < end)
                {
                    active.boundaries.pop_front();
                }
                if active.boundaries.front() == Some(&end) || active.chunker.is_complete() {
                    // Dropping the frontier immediately zeroizes lookahead
                    // and any unused source plaintext beyond this alignment.
                    self.state = EditState::Complete(RechunkedRange {
                        source: anchor..end,
                        length,
                    });
                }
            }
        }
    }
}

impl<C> EditFrontier<C> {
    fn remember_boundary(&mut self, offset: u64) {
        if self
            .boundaries
            .back()
            .is_none_or(|previous| *previous < offset)
        {
            self.boundaries.push_back(offset);
        }
    }
}
