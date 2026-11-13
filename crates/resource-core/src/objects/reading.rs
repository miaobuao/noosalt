use std::ops::Range;
use std::sync::Arc;

use resource_crypto::{AeadOpenedPlaintext, ChunkFingerprint, DomainIndexKey, ObjectBinding};
use resource_types::cipher::CipherObjectV1;

use super::request::ObjectRequest;
use super::{
    ChunkBoundary, ManifestDescriptor, ManifestNode, ManifestPosition, ObjectError, open_chunk,
    open_manifest,
};

mod checkpoint;

struct PendingRange {
    request: ObjectRequest,
    offset: u64,
}

/// An authenticated selection from one fully checked chunk. The underlying
/// plaintext stays in its zeroizing allocation; no unauthenticated prefix or
/// extra copy of the full chunk is returned.
pub struct FileRangeFragment {
    offset: u64,
    plaintext: AeadOpenedPlaintext,
    selection: Range<usize>,
}

impl FileRangeFragment {
    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.plaintext.as_bytes()[self.selection.clone()]
    }

    pub fn chunk_boundary(&self) -> ChunkBoundary {
        ChunkBoundary {
            offset: self.offset - self.selection.start as u64,
            length: self.plaintext.as_bytes().len() as u64,
        }
    }

    pub(super) fn into_chunk_prefix(mut self, end: u64) -> Self {
        let boundary = self.chunk_boundary();
        let length = end - boundary.offset;
        debug_assert!(length <= boundary.length);
        self.offset = boundary.offset;
        self.selection = 0..length as usize;
        self
    }
}

/// Private traversal data, not a capability or proof of available objects.
/// Encode only in protected storage; caller qualification and leases are not
/// serialized and must be reestablished independently after recovery.
pub struct RangeReadCheckpoint {
    source: Arc<ManifestDescriptor>,
    index: ChunkFingerprint,
    range: Range<u64>,
    cursor: u64,
    pending: Vec<PendingRange>,
}

impl RangeReadCheckpoint {
    pub fn source(&self) -> &Arc<ManifestDescriptor> {
        &self.source
    }

    pub fn range(&self) -> Range<u64> {
        self.range.clone()
    }

    pub fn position(&self) -> u64 {
        self.cursor
    }
}

/// One actual object per supply, visiting only intersecting subtrees. This
/// owns no IO or authority; a host must guard each fragment and bind a version.
pub struct FileRangeReader<'a> {
    index: &'a DomainIndexKey,
    state: RangeReadCheckpoint,
}

impl<'a> FileRangeReader<'a> {
    pub fn new(
        root: impl Into<Arc<ManifestDescriptor>>,
        index: &'a DomainIndexKey,
        range: Range<u64>,
    ) -> Result<Self, ObjectError> {
        let root = root.into();
        if root.binding().domain_id != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        root.validate_position(ManifestPosition::Root)?;
        if range.start > range.end || range.end > root.content_length() {
            return Err(ObjectError::InvalidRange);
        }
        let pending = if range.is_empty() {
            Vec::new()
        } else {
            vec![PendingRange {
                request: ObjectRequest::Root(Arc::clone(&root)),
                offset: 0,
            }]
        };
        Ok(Self {
            index,
            state: RangeReadCheckpoint {
                source: root,
                index: index.fingerprint(&[]),
                cursor: range.start,
                range,
                pending,
            },
        })
    }

    pub fn resume(
        state: RangeReadCheckpoint,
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

    pub fn checkpoint(&self) -> &RangeReadCheckpoint {
        &self.state
    }

    pub fn into_checkpoint(self) -> RangeReadCheckpoint {
        self.state
    }

    pub fn range(&self) -> Range<u64> {
        self.state.range.clone()
    }

    pub fn position(&self) -> u64 {
        self.state.cursor
    }

    pub fn next_object(&self) -> Option<ObjectBinding> {
        self.state
            .pending
            .last()
            .map(|pending| pending.request.binding())
    }

    /// Failure changes no read state and exposes no plaintext. Whole-chunk
    /// authentication and private fingerprint checks precede every selection.
    pub fn supply(
        &mut self,
        object: &CipherObjectV1,
    ) -> Result<Option<FileRangeFragment>, ObjectError> {
        let pending = self
            .state
            .pending
            .last()
            .ok_or(ObjectError::ValidationComplete)?;
        let node = match &pending.request {
            ObjectRequest::Chunk(descriptor) => {
                let plaintext = open_chunk(object, descriptor, self.index)?;
                let end = pending
                    .offset
                    .checked_add(descriptor.binding().plaintext_length)
                    .ok_or(ObjectError::LengthOverflow)?;
                let selected =
                    self.state.range.start.max(pending.offset)..self.state.range.end.min(end);
                if selected.is_empty() || selected.start != self.state.cursor {
                    return Err(ObjectError::InvalidRange);
                }
                let selection = usize::try_from(selected.start - pending.offset)
                    .map_err(|_| ObjectError::InvalidRange)?
                    ..usize::try_from(selected.end - pending.offset)
                        .map_err(|_| ObjectError::InvalidRange)?;
                if plaintext.as_bytes().get(selection.clone()).is_none() {
                    return Err(ObjectError::InvalidRange);
                }
                let fragment = FileRangeFragment {
                    offset: selected.start,
                    plaintext,
                    selection,
                };
                self.state.pending.pop();
                self.state.cursor = selected.end;
                return Ok(Some(fragment));
            }
            ObjectRequest::Manifest(descriptor) => {
                open_manifest(object, descriptor, ManifestPosition::Child)?.into_node()
            }
            ObjectRequest::Root(descriptor) => {
                open_manifest(object, descriptor, ManifestPosition::Root)?.into_node()
            }
        };
        let mut offset = pending.offset;
        let mut selected = Vec::new();
        match node {
            ManifestNode::EmptyRoot => {}
            ManifestNode::Leaf(chunks) => {
                for descriptor in chunks {
                    let length = descriptor.binding().plaintext_length;
                    self.select(
                        &mut selected,
                        &mut offset,
                        length,
                        ObjectRequest::Chunk(descriptor),
                    )?;
                }
            }
            ManifestNode::Branch(children) => {
                for descriptor in children {
                    let length = descriptor.content_length();
                    self.select(
                        &mut selected,
                        &mut offset,
                        length,
                        ObjectRequest::Manifest(descriptor),
                    )?;
                }
            }
        }
        self.state.pending.pop();
        self.state.pending.extend(selected.into_iter().rev());
        Ok(None)
    }

    pub fn finish(self) -> Result<(), ObjectError> {
        if !self.state.pending.is_empty() || self.state.cursor != self.state.range.end {
            return Err(ObjectError::IncompleteRead);
        }
        Ok(())
    }

    fn select(
        &self,
        selected: &mut Vec<PendingRange>,
        offset: &mut u64,
        length: u64,
        request: ObjectRequest,
    ) -> Result<(), ObjectError> {
        let end = offset
            .checked_add(length)
            .ok_or(ObjectError::LengthOverflow)?;
        if *offset < self.state.range.end && self.state.range.start < end {
            selected.push(PendingRange {
                request,
                offset: *offset,
            });
        }
        *offset = end;
        Ok(())
    }
}
