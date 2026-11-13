use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use zeroize::Zeroizing;

use super::*;

impl WireValue for ReplaceStep {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::End(split) => {
                encoder.array(2);
                encoder.unsigned(0);
                split.encode(encoder);
            }
            Self::Start { split, suffix } => {
                encoder.array(3);
                encoder.unsigned(1);
                split.encode(encoder);
                suffix.encode(encoder);
            }
            Self::Prefix { concat, suffix } => {
                encoder.array(3);
                encoder.unsigned(2);
                concat.encode(encoder);
                suffix.encode(encoder);
            }
            Self::Suffix(concat) => {
                encoder.array(2);
                encoder.unsigned(3);
                concat.encode(encoder);
            }
            Self::Complete(root) => {
                encoder.array(2);
                encoder.unsigned(4);
                root.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (2, 0) => Ok(Self::End(Box::new(ManifestSplit::decode(decoder)?))),
            (3, 1) => Ok(Self::Start {
                split: Box::new(ManifestSplit::decode(decoder)?),
                suffix: Arc::new(ManifestDescriptor::decode(decoder)?),
            }),
            (3, 2) => Ok(Self::Prefix {
                concat: Box::new(ManifestConcat::decode(decoder)?),
                suffix: Arc::new(ManifestDescriptor::decode(decoder)?),
            }),
            (2, 3) => Ok(Self::Suffix(Box::new(ManifestConcat::decode(decoder)?))),
            (2, 4) => Ok(Self::Complete(Arc::new(ManifestDescriptor::decode(
                decoder,
            )?))),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ManifestReplace {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.source.encode(encoder);
        encoder.array(2);
        encoder.unsigned(self.range.start);
        encoder.unsigned(self.range.end);
        self.replacement.encode(encoder);
        self.step.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let source = Arc::new(ManifestDescriptor::decode(decoder)?);
        decoder.array(2)?;
        let range = decoder.unsigned()?..decoder.unsigned()?;
        let replacement = Arc::new(ManifestDescriptor::decode(decoder)?);
        Self::validate_inputs(&source, &range, &replacement)
            .map_err(|_| DecodeError::InvalidValue)?;
        let replace = Self {
            source,
            range,
            replacement,
            step: ReplaceStep::decode(decoder)?,
        };
        replace.check_checkpoint()?;
        Ok(replace)
    }
}

impl ManifestReplace {
    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        match &self.step {
            ReplaceStep::End(split) => {
                if split.is_complete()
                    || split.offset() != self.range.end
                    || *Zeroizing::new(split.source().to_canonical_bytes())
                        != *Zeroizing::new(self.source.to_canonical_bytes())
                {
                    return Err(invalid);
                }
            }
            ReplaceStep::Start { split, suffix } => {
                if split.is_complete() || split.offset() != self.range.start {
                    return Err(invalid);
                }
                self.check_original_part(split.source(), self.range.end)?;
                self.check_suffix(suffix)?;
            }
            ReplaceStep::Prefix { concat, suffix } => {
                self.check_concat(concat, self.range.start + self.replacement.content_length())?;
                self.check_suffix(suffix)?;
            }
            ReplaceStep::Suffix(concat) => {
                self.check_concat(concat, self.content_length())?;
            }
            ReplaceStep::Complete(root) => {
                self.check_root(root, self.content_length())?;
            }
        }
        Ok(())
    }

    fn check_root(&self, root: &ManifestDescriptor, length: u64) -> Result<(), DecodeError> {
        if root.binding().domain_id != self.domain() || root.content_length() != length {
            return Err(DecodeError::InvalidValue);
        }
        root.validate_position(ManifestPosition::Root)
            .map_err(|_| DecodeError::InvalidValue)
    }

    fn check_original_part(
        &self,
        root: &ManifestDescriptor,
        length: u64,
    ) -> Result<(), DecodeError> {
        self.check_root(root, length)?;
        if root.height() > self.source.height() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }

    fn check_suffix(&self, suffix: &ManifestDescriptor) -> Result<(), DecodeError> {
        self.check_original_part(suffix, self.source.content_length() - self.range.end)
    }

    fn check_concat(&self, concat: &ManifestConcat, length: u64) -> Result<(), DecodeError> {
        if concat.domain() != self.domain()
            || concat.content_length() != length
            || concat.root().is_some()
        {
            return Err(DecodeError::InvalidValue);
        }
        // The same validator handles roles, domains, occupancy and partial
        // batches; the outer workflow only adds its fixed span constraints.
        concat.check_checkpoint().map(|_| ())
    }
}
