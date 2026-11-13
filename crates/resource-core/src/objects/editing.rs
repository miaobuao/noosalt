use std::collections::VecDeque;
use std::ops::Range;
use std::sync::Arc;

use resource_crypto::{DomainIndexKey, ObjectBinding};
use resource_types::cipher::CipherObjectV1;

use super::{
    ChunkBoundary, FileChunker, FileRangeFragment, FileRangeReader, MAX_CHUNK_BYTES,
    ManifestDescriptor, ManifestPosition, ObjectError,
};

enum EditSource<'a> {
    Prefix(FileRangeReader<'a>),
    Replacement,
    Suffix(FileRangeReader<'a>),
}

struct SourceFragment {
    fragment: FileRangeFragment,
    consumed: usize,
    suffix: bool,
}

struct EditFrontier<'a> {
    chunker: FileChunker,
    phase: EditSource<'a>,
    anchor: Option<u64>,
    pending: Option<SourceFragment>,
    tail_position: u64,
    boundaries: VecDeque<u64>,
}

enum EditState<'a> {
    Active(Box<EditFrontier<'a>>),
    Complete(RechunkedRange),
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
    source: Arc<ManifestDescriptor>,
    range: Range<u64>,
    index: &'a DomainIndexKey,
    replacement_length: u64,
    input_eof: bool,
    state: EditState<'a>,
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
            EditSource::Prefix(FileRangeReader::new(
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
            source,
            range,
            index,
            replacement_length: 0,
            input_eof: false,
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

    pub fn source(&self) -> &Arc<ManifestDescriptor> {
        &self.source
    }

    pub fn range(&self) -> Range<u64> {
        self.range.clone()
    }

    pub fn replacement_length(&self) -> u64 {
        self.replacement_length
    }

    pub fn is_input_finished(&self) -> bool {
        self.input_eof
    }

    pub fn needs_input(&self) -> bool {
        !self.input_eof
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
        if self.input_eof {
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
            .replacement_length
            .checked_add(count as u64)
            .ok_or(ObjectError::LengthOverflow)?;
        (self.source.content_length() - (self.range.end - self.range.start))
            .checked_add(length)
            .ok_or(ObjectError::LengthOverflow)?;
        let accepted = active.chunker.push(&input[..count])?;
        self.replacement_length = length;
        Ok(accepted)
    }

    /// Explicit, idempotent EOF for replacement input, not for the old tail.
    /// It may precede the starting read when deleting without new bytes.
    pub fn finish_input(&mut self) {
        self.input_eof = true;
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
        let fragment = reader.supply(object)?;
        if let Some(fragment) = fragment {
            let boundary = fragment.chunk_boundary();
            if boundary.offset >= self.range.end {
                active.remember_boundary(boundary.offset);
            }
            let end = boundary.offset + boundary.length;
            if end >= self.range.end {
                active.remember_boundary(end);
            }
            let fragment = if suffix {
                fragment
            } else {
                let fragment = fragment.into_chunk_prefix(self.range.start);
                active.anchor = Some(fragment.offset());
                active.phase = EditSource::Replacement;
                fragment
            };
            active.pending = Some(SourceFragment {
                fragment,
                consumed: 0,
                suffix,
            });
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
                .push(&pending.fragment.as_bytes()[pending.consumed..])
                .expect("authenticated source bytes fit the checked edit length");
            pending.consumed += count;
            if pending.suffix {
                active.tail_position += count as u64;
            }
            if pending.consumed == pending.fragment.as_bytes().len() {
                active.pending = None;
            }
        }
        if self.input_eof && matches!(active.phase, EditSource::Replacement) {
            active.phase = EditSource::Suffix(
                FileRangeReader::new(
                    Arc::clone(&self.source),
                    self.index,
                    self.range.end..self.source.content_length(),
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
        if self.input_eof
            && let Some(anchor) = active.anchor
        {
            let threshold = (self.range.start - anchor) + self.replacement_length;
            let length = active.chunker.processed_length();
            if length >= threshold {
                let end = self.range.end + (length - threshold);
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

impl EditFrontier<'_> {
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
