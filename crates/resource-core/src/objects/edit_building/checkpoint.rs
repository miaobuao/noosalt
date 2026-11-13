use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use zeroize::Zeroizing;

use super::*;
use crate::objects::{MAX_CHUNK_BYTES, ManifestPosition};

impl WireValue for RewrittenSpan {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        encoder.unsigned(self.source.start);
        encoder.unsigned(self.source.end);
        encoder.unsigned(self.length);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        Ok(Self {
            source: decoder.unsigned()?..decoder.unsigned()?,
            length: decoder.unsigned()?,
        })
    }
}

impl WireValue for EditBuildStep<EditChunkingCheckpoint> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        match self {
            Self::Rechunk(rewrite) => {
                encoder.unsigned(0);
                rewrite.editor.encode(encoder);
                rewrite.builder.encode(encoder);
            }
            Self::Replace { rewritten, replace } => {
                encoder.unsigned(1);
                rewritten.encode(encoder);
                replace.encode(encoder);
            }
            Self::Complete { rewritten, root } => {
                encoder.unsigned(2);
                rewritten.encode(encoder);
                root.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Rechunk(Box::new(RewriteStep {
                editor: EditChunkingCheckpoint::decode(decoder)?,
                builder: ManifestBuilder::decode(decoder)?,
            }))),
            1 => Ok(Self::Replace {
                rewritten: RewrittenSpan::decode(decoder)?,
                replace: Box::new(ManifestReplace::decode(decoder)?),
            }),
            2 => Ok(Self::Complete {
                rewritten: RewrittenSpan::decode(decoder)?,
                root: Arc::new(ManifestDescriptor::decode(decoder)?),
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for EditBuildCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.data.source.encode(encoder);
        self.data.index.encode(encoder);
        encoder.unsigned(self.data.range.start);
        encoder.unsigned(self.data.range.end);
        encoder.unsigned(self.data.replacement_length);
        encoder.boolean(self.data.input_eof);
        self.step.encode(encoder);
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
            data: EditBuildData {
                source,
                range,
                index,
                replacement_length,
                input_eof: decoder.boolean()?,
            },
            step: EditBuildStep::decode(decoder)?,
        };
        checkpoint.check_checkpoint()?;
        Ok(checkpoint)
    }
}

impl EditBuildCheckpoint {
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
        match &self.step {
            EditBuildStep::Rechunk(rewrite) => rewrite.editor.processed_length(),
            EditBuildStep::Replace { rewritten, .. }
            | EditBuildStep::Complete { rewritten, .. } => rewritten.length,
        }
    }

    pub fn is_input_finished(&self) -> bool {
        self.data.input_eof
    }

    pub fn root(&self) -> Option<&Arc<ManifestDescriptor>> {
        match &self.step {
            EditBuildStep::Complete { root, .. } => Some(root),
            _ => None,
        }
    }

    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        match &self.step {
            EditBuildStep::Rechunk(rewrite) => {
                if !self.data.same_source(rewrite.editor.source())
                    || rewrite.editor.index_fingerprint() != self.data.index
                    || rewrite.editor.range() != self.data.range
                    || rewrite.editor.replacement_length() != self.data.replacement_length
                    || rewrite.editor.is_input_finished() != self.data.input_eof
                    || rewrite.builder.domain() != self.data.source.binding().domain_id
                    || rewrite.builder.content_length() != rewrite.editor.processed_length()
                    || rewrite.builder.is_input_finished() != rewrite.editor.result().is_some()
                    || rewrite.builder.root().is_some()
                {
                    return Err(invalid);
                }
            }
            EditBuildStep::Replace { rewritten, replace } => {
                self.data.check_rewritten(rewritten)?;
                if !self.data.same_source(replace.source())
                    || replace.range() != rewritten.source
                    || replace.replacement().content_length() != rewritten.length
                    || replace.content_length() != self.data.content_length()
                    || replace.root().is_some()
                {
                    return Err(invalid);
                }
            }
            EditBuildStep::Complete { rewritten, root } => {
                self.data.check_rewritten(rewritten)?;
                root.validate_position(ManifestPosition::Root)
                    .map_err(|_| invalid)?;
                if root.binding().domain_id != self.data.source.binding().domain_id
                    || root.content_length() != self.data.content_length()
                {
                    return Err(invalid);
                }
            }
        }
        Ok(())
    }
}

impl EditBuildData {
    fn content_length(&self) -> u64 {
        self.source.content_length() - (self.range.end - self.range.start) + self.replacement_length
    }

    fn same_source(&self, source: &ManifestDescriptor) -> bool {
        *Zeroizing::new(source.to_canonical_bytes())
            == *Zeroizing::new(self.source.to_canonical_bytes())
    }

    fn check_rewritten(&self, rewritten: &RewrittenSpan) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        let prefix = self
            .range
            .start
            .checked_sub(rewritten.source.start)
            .ok_or(invalid)?;
        if !self.input_eof
            || prefix > MAX_CHUNK_BYTES
            || (prefix == 0) != (self.range.start == 0)
            || rewritten.source.end < self.range.end
            || rewritten.source.end > self.source.content_length()
            || prefix
                .checked_add(self.replacement_length)
                .and_then(|length| length.checked_add(rewritten.source.end - self.range.end))
                != Some(rewritten.length)
        {
            return Err(invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
