use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use super::*;
use crate::objects::{ChunkDescriptor, MAX_MANIFEST_ENTRIES};

impl WireValue for RangeReadCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.source.encode(encoder);
        self.index.encode(encoder);
        encoder.unsigned(self.range.start);
        encoder.unsigned(self.range.end);
        encoder.unsigned(self.cursor);
        encoder.array(self.pending.len() as u64);
        for pending in &self.pending {
            encoder.array(if matches!(pending.request, ObjectRequest::Root(_)) {
                2
            } else {
                3
            });
            encoder.unsigned(match pending.request {
                ObjectRequest::Root(_) => 0,
                ObjectRequest::Manifest(_) => 1,
                ObjectRequest::Chunk(_) => 2,
            });
            encoder.unsigned(pending.offset);
            match &pending.request {
                // The initial root is exactly the fixed source, not a second
                // private context that may drift during recovery.
                ObjectRequest::Root(_) => {}
                ObjectRequest::Manifest(descriptor) => descriptor.encode(encoder),
                ObjectRequest::Chunk(descriptor) => descriptor.encode(encoder),
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let source = Arc::new(ManifestDescriptor::decode(decoder)?);
        source
            .validate_position(ManifestPosition::Root)
            .map_err(|_| DecodeError::InvalidValue)?;
        let index = ChunkFingerprint::decode(decoder)?;
        let range = decoder.unsigned()?..decoder.unsigned()?;
        let cursor = decoder.unsigned()?;
        if range.start > cursor || cursor > range.end || range.end > source.content_length() {
            return Err(DecodeError::InvalidValue);
        }
        let count = decoder.array_len()?;
        // Each descent replaces one frontier entry with at most 128 children.
        // The source's occupancy-derived height bounds the number of descents.
        let maximum = source
            .height()
            .checked_add(1)
            .and_then(|height| height.checked_mul((MAX_MANIFEST_ENTRIES - 1) as u64))
            .and_then(|siblings| siblings.checked_add(1))
            .ok_or(DecodeError::InvalidValue)?;
        if count > maximum || (cursor == range.end) != (count == 0) {
            return Err(DecodeError::InvalidValue);
        }
        let mut pending = Vec::new();
        for _ in 0..count {
            let fields = decoder.array_len()?;
            let tag = decoder.unsigned()?;
            let offset = decoder.unsigned()?;
            let request = match (fields, tag) {
                (2, 0) => ObjectRequest::Root(Arc::clone(&source)),
                (3, 1) => ObjectRequest::Manifest(ManifestDescriptor::decode(decoder)?),
                (3, 2) => ObjectRequest::Chunk(ChunkDescriptor::decode(decoder)?),
                _ => return Err(DecodeError::UnsupportedProfile),
            };
            pending.push(PendingRange { request, offset });
        }
        let checkpoint = Self {
            source,
            index,
            range,
            cursor,
            pending,
        };
        checkpoint.check_checkpoint()?;
        Ok(checkpoint)
    }
}

impl RangeReadCheckpoint {
    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        let mut cursor = self.cursor;
        let mut raw_end = None;
        let mut first_rank = None;
        let mut previous_rank = None;
        let mut rank_count = 0;
        for pending in self.pending.iter().rev() {
            if pending.request.binding().domain_id != self.source.binding().domain_id {
                return Err(invalid);
            }
            let (rank, length) = match &pending.request {
                ObjectRequest::Root(root) => {
                    if self.pending.len() != 1
                        || pending.offset != 0
                        || self.cursor != self.range.start
                    {
                        return Err(invalid);
                    }
                    (root.height() + 1, root.content_length())
                }
                ObjectRequest::Manifest(descriptor) => {
                    descriptor
                        .validate_position(ManifestPosition::Child)
                        .map_err(|_| invalid)?;
                    let rank = descriptor.height() + 1;
                    if rank > self.source.height() {
                        return Err(invalid);
                    }
                    (rank, descriptor.content_length())
                }
                ObjectRequest::Chunk(descriptor) => (0, descriptor.binding().plaintext_length),
            };
            if previous_rank.is_some_and(|previous| rank < previous) {
                return Err(invalid);
            }
            if previous_rank == Some(rank) {
                rank_count += 1;
            } else {
                rank_count = 1;
            }
            let first = *first_rank.get_or_insert(rank);
            let maximum = MAX_MANIFEST_ENTRIES - usize::from(rank != first);
            if rank_count > maximum {
                return Err(invalid);
            }
            previous_rank = Some(rank);

            let end = pending
                .offset
                .checked_add(length)
                .filter(|end| *end <= self.source.content_length())
                .ok_or(invalid)?;
            if raw_end.is_some_and(|previous| pending.offset != previous)
                || (raw_end.is_none()
                    && self.cursor > self.range.start
                    && pending.offset != self.cursor)
            {
                return Err(invalid);
            }
            let selected_start = pending.offset.max(self.cursor);
            let selected_end = end.min(self.range.end);
            if selected_start != cursor || selected_start >= selected_end {
                return Err(invalid);
            }
            cursor = selected_end;
            raw_end = Some(end);
        }
        if cursor != self.range.end {
            return Err(invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
