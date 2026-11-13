use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use super::*;

impl WireValue for SourceFragment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(self.remaining());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let bytes = decoder.bytes()?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_CHUNK_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
            consumed: 0,
        })
    }
}

impl WireValue for EditSource {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Prefix(reader) | Self::Suffix(reader) => {
                encoder.array(2);
                encoder.unsigned(if matches!(self, Self::Prefix(_)) {
                    0
                } else {
                    2
                });
                reader.encode(encoder);
            }
            Self::Replacement => {
                encoder.array(1);
                encoder.unsigned(1);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (2, 0) => Ok(Self::Prefix(RangeReadCheckpoint::decode(decoder)?)),
            (1, 1) => Ok(Self::Replacement),
            (2, 2) => Ok(Self::Suffix(RangeReadCheckpoint::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for EditState<ChunkingCheckpoint> {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Active(active) => {
                encoder.array(7);
                encoder.unsigned(0);
                active.chunker.encode(encoder);
                active.phase.encode(encoder);
                encoder.array(u64::from(active.anchor.is_some()));
                if let Some(anchor) = active.anchor {
                    encoder.unsigned(anchor);
                }
                if let Some(pending) = &active.pending {
                    pending.encode(encoder);
                } else {
                    encoder.null();
                }
                encoder.unsigned(active.tail_position);
                encoder.array(active.boundaries.len() as u64);
                for boundary in &active.boundaries {
                    encoder.unsigned(*boundary);
                }
            }
            Self::Complete(result) => {
                encoder.array(4);
                encoder.unsigned(1);
                encoder.unsigned(result.source.start);
                encoder.unsigned(result.source.end);
                encoder.unsigned(result.length);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (7, 0) => {
                let chunker = ChunkingCheckpoint::decode(decoder)?;
                let phase = EditSource::decode(decoder)?;
                let anchor = match decoder.array_len()? {
                    0 => None,
                    1 => Some(decoder.unsigned()?),
                    _ => return Err(DecodeError::UnsupportedProfile),
                };
                let pending: Option<SourceFragment> = decoder.optional()?;
                let tail_position = decoder.unsigned()?;
                let count = decoder.array_len()?;
                // Every retained old boundary has a positive intervening
                // span in the window or the single unconsumed source chunk.
                let maximum = match &phase {
                    EditSource::Prefix(_) => 0,
                    EditSource::Replacement => 1,
                    EditSource::Suffix(_) => {
                        chunker.received_length() - chunker.processed_length()
                            + pending.as_ref().map_or(0, |p| p.remaining().len() as u64)
                            + 1
                    }
                };
                if count > maximum {
                    return Err(DecodeError::InvalidValue);
                }
                let mut boundaries = VecDeque::new();
                for _ in 0..count {
                    boundaries.push_back(decoder.unsigned()?);
                }
                Ok(Self::Active(Box::new(EditFrontier {
                    chunker,
                    phase,
                    anchor,
                    pending,
                    tail_position,
                    boundaries,
                })))
            }
            (4, 1) => Ok(Self::Complete(RechunkedRange {
                source: decoder.unsigned()?..decoder.unsigned()?,
                length: decoder.unsigned()?,
            })),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for EditChunkingCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.data.source.encode(encoder);
        self.data.index.encode(encoder);
        encoder.unsigned(self.data.range.start);
        encoder.unsigned(self.data.range.end);
        encoder.unsigned(self.data.replacement_length);
        encoder.boolean(self.data.input_eof);
        self.state.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let source = Arc::new(ManifestDescriptor::decode(decoder)?);
        source
            .validate_position(ManifestPosition::Root)
            .map_err(|_| DecodeError::InvalidValue)?;
        let index = ChunkFingerprint::decode(decoder)?;
        let range = decoder.unsigned()?..decoder.unsigned()?;
        let replacement_length = decoder.unsigned()?;
        if range.start > range.end
            || range.end > source.content_length()
            || (source.content_length() - (range.end - range.start))
                .checked_add(replacement_length)
                .is_none()
        {
            return Err(DecodeError::InvalidValue);
        }
        let checkpoint = Self {
            data: EditData {
                source,
                range,
                index,
                replacement_length,
                input_eof: decoder.boolean()?,
            },
            state: EditState::decode(decoder)?,
        };
        checkpoint.check_checkpoint()?;
        Ok(checkpoint)
    }
}

impl EditChunkingCheckpoint {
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

    pub fn result(&self) -> Option<&RechunkedRange> {
        match &self.state {
            EditState::Complete(result) => Some(result),
            _ => None,
        }
    }

    pub fn is_input_finished(&self) -> bool {
        self.data.input_eof
    }

    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        match &self.state {
            EditState::Active(active) => active.check_checkpoint(&self.data),
            EditState::Complete(result) => {
                let invalid = DecodeError::InvalidValue;
                let prefix = self.data.prefix_length(result.source.start)?;
                if !self.data.input_eof
                    || result.source.end < self.data.range.end
                    || result.source.end > self.data.source.content_length()
                    || prefix
                        .checked_add(self.data.replacement_length)
                        .and_then(|length| {
                            length.checked_add(result.source.end - self.data.range.end)
                        })
                        != Some(result.length)
                {
                    return Err(invalid);
                }
                Ok(())
            }
        }
    }
}

impl EditData {
    fn prefix_length(&self, anchor: u64) -> Result<u64, DecodeError> {
        let prefix = self
            .range
            .start
            .checked_sub(anchor)
            .ok_or(DecodeError::InvalidValue)?;
        if prefix > MAX_CHUNK_BYTES || (prefix == 0) != (self.range.start == 0) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(prefix)
    }

    fn check_reader(&self, reader: &RangeReadCheckpoint) -> Result<(), DecodeError> {
        if reader.index_fingerprint() != self.index
            || *Zeroizing::new(reader.source().to_canonical_bytes())
                != *Zeroizing::new(self.source.to_canonical_bytes())
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl EditFrontier<ChunkingCheckpoint> {
    fn check_checkpoint(&self, data: &EditData) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        if self.chunker.context() != (data.source.binding().domain_id, data.index) {
            return Err(invalid);
        }
        let received = self.chunker.received_length();
        let processed = self.chunker.processed_length();
        let eof = self.chunker.is_input_finished();
        let EditSource::Prefix(reader) = &self.phase else {
            return self.check_anchored(data);
        };
        data.check_reader(reader)?;
        if data.range.start == 0
            || reader.range() != (data.range.start - 1..data.range.start)
            || reader.position() != data.range.start - 1
            || reader.next_object().is_none()
            || self.anchor.is_some()
            || data.replacement_length != 0
            || self.pending.is_some()
            || self.tail_position != data.range.end
            || !self.boundaries.is_empty()
            || received != 0
            || processed != 0
            || eof
        {
            return Err(invalid);
        }
        Ok(())
    }

    fn check_anchored(&self, data: &EditData) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        let anchor = self.anchor.ok_or(invalid)?;
        let prefix = data.prefix_length(anchor)?;
        let threshold = prefix.checked_add(data.replacement_length).ok_or(invalid)?;
        let received = self.chunker.received_length();
        let processed = self.chunker.processed_length();
        let eof = self.chunker.is_input_finished();
        let pending = self
            .pending
            .as_ref()
            .map_or(0, |p| p.remaining().len() as u64);
        let reader_position = match &self.phase {
            EditSource::Replacement => {
                if data.input_eof || self.pending.is_some() || eof {
                    return Err(invalid);
                }
                data.range.end
            }
            EditSource::Suffix(reader) => {
                data.check_reader(reader)?;
                if !data.input_eof
                    || reader.range() != (data.range.end..data.source.content_length())
                    || self.tail_position.checked_add(pending) != Some(reader.position())
                    || eof != (self.tail_position == data.source.content_length())
                    || (self.pending.is_some() && received - processed != MAX_CHUNK_BYTES)
                    || (eof && received == processed)
                {
                    return Err(invalid);
                }
                reader.position()
            }
            EditSource::Prefix(_) => return Err(invalid),
        };
        let tail = self
            .tail_position
            .checked_sub(data.range.end)
            .ok_or(invalid)?;
        if self.tail_position > data.source.content_length()
            || threshold.checked_add(tail) != Some(received)
            || (matches!(self.phase, EditSource::Replacement) && tail != 0)
        {
            return Err(invalid);
        }
        let mut previous = None;
        for boundary in &self.boundaries {
            if *boundary < data.range.end
                || *boundary > data.source.content_length()
                || previous.is_some_and(|old| *boundary <= old || *boundary - old > MAX_CHUNK_BYTES)
                || (data.input_eof
                    && processed >= threshold
                    && *boundary <= data.range.end + (processed - threshold))
            {
                return Err(invalid);
            }
            previous = Some(*boundary);
        }
        if reader_position > data.range.end {
            if self.boundaries.back() != Some(&reader_position) {
                return Err(invalid);
            }
        } else {
            self.check_probe_boundary(data, anchor)?;
        }
        Ok(())
    }

    fn check_probe_boundary(&self, data: &EditData, anchor: u64) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        if data.range.start == 0 {
            if (data.range.end == 0 && self.boundaries.iter().copied().ne([0]))
                || (data.range.end != 0 && !self.boundaries.is_empty())
            {
                return Err(invalid);
            }
        } else if self.boundaries.len() > 1
            || (data.range.start == data.range.end && self.boundaries.is_empty())
            || self
                .boundaries
                .front()
                .is_some_and(|end| *end < data.range.start || *end - anchor > MAX_CHUNK_BYTES)
        {
            return Err(invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
