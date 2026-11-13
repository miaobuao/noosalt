use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use super::*;
use crate::objects::{ChunkDescriptor, MAX_MANIFEST_ENTRIES};

impl BodyValidationCheckpoint {
    pub fn source(&self) -> &Arc<ManifestDescriptor> {
        &self.source
    }

    /// A workflow claim on recovery, not independent validation evidence.
    pub fn validated_contexts(&self) -> u64 {
        self.verified.len() as u64
    }

    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        if !self.opened {
            return if self.verified.is_empty()
                && matches!(self.pending.as_slice(), [ObjectRequest::Root(_)])
            {
                Ok(())
            } else {
                Err(invalid)
            };
        }
        if !self
            .verified
            .contains(&ObjectRequest::Root(Arc::clone(&self.source)).context())
        {
            return Err(invalid);
        }
        let mut previous_rank = None;
        let mut first_rank = None;
        let mut count = 0;
        let mut remaining = 0_u64;
        for request in self.pending.iter().rev() {
            if request.binding().domain_id != self.source.binding().domain_id {
                return Err(invalid);
            }
            let (rank, length) = match request {
                ObjectRequest::Root(_) => return Err(invalid),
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
            count = if previous_rank == Some(rank) {
                count + 1
            } else {
                1
            };
            let first = *first_rank.get_or_insert(rank);
            if count > MAX_MANIFEST_ENTRIES - usize::from(rank != first) {
                return Err(invalid);
            }
            previous_rank = Some(rank);
            remaining = remaining
                .checked_add(length)
                .filter(|length| *length <= self.source.content_length())
                .ok_or(invalid)?;
        }
        Ok(())
    }
}

impl WireValue for BodyValidationCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.source.encode(encoder);
        self.index.encode(encoder);
        encoder.boolean(self.opened);
        encoder.array(self.pending.len() as u64);
        for request in &self.pending {
            encoder.array(if matches!(request, ObjectRequest::Root(_)) {
                1
            } else {
                2
            });
            match request {
                ObjectRequest::Root(_) => encoder.unsigned(0),
                ObjectRequest::Manifest(descriptor) => {
                    encoder.unsigned(1);
                    descriptor.encode(encoder);
                }
                ObjectRequest::Chunk(descriptor) => {
                    encoder.unsigned(2);
                    descriptor.encode(encoder);
                }
            }
        }
        encoder.array(self.verified.len() as u64);
        for context in &self.verified {
            encoder.bytes(context);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let source = Arc::new(ManifestDescriptor::decode(decoder)?);
        source
            .validate_position(ManifestPosition::Root)
            .map_err(|_| DecodeError::InvalidValue)?;
        let index = ChunkFingerprint::decode(decoder)?;
        let opened = decoder.boolean()?;
        let count = decoder.array_len()?;
        let maximum = source
            .height()
            .checked_add(1)
            .and_then(|height| height.checked_mul((MAX_MANIFEST_ENTRIES - 1) as u64))
            .and_then(|siblings| siblings.checked_add(1))
            .ok_or(DecodeError::InvalidValue)?;
        if count > maximum || (!opened && count != 1) {
            return Err(DecodeError::InvalidValue);
        }
        let mut pending = Vec::new();
        for _ in 0..count {
            let fields = decoder.array_len()?;
            let request = match (fields, decoder.unsigned()?) {
                (1, 0) => ObjectRequest::Root(Arc::clone(&source)),
                (2, 1) => ObjectRequest::Manifest(ManifestDescriptor::decode(decoder)?),
                (2, 2) => ObjectRequest::Chunk(ChunkDescriptor::decode(decoder)?),
                _ => return Err(DecodeError::UnsupportedProfile),
            };
            pending.push(request);
        }
        let contexts = decoder.array_len()?;
        // Every data context contributes a positive logical byte. Even without
        // DAG deduplication, all manifest contexts fit this tree-derived bound.
        let maximum = source.content_length().saturating_mul(2).saturating_add(1);
        if contexts > maximum || (contexts == 0) == opened {
            return Err(DecodeError::InvalidValue);
        }
        let mut verified = BTreeSet::new();
        for _ in 0..contexts {
            let context = decoder.fixed_bytes()?;
            if verified.last().is_some_and(|last| *last >= context) {
                return Err(DecodeError::NonCanonical);
            }
            verified.insert(context);
        }
        let state = Self {
            source,
            index,
            opened,
            pending,
            verified,
        };
        state.check_checkpoint()?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests;
