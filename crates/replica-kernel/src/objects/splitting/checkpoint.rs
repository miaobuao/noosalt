use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use super::*;
use crate::objects::{MAX_MANIFEST_ENTRIES, MIN_MANIFEST_ENTRIES};

struct ReadCheckpoint {
    child: Option<ManifestDescriptor>,
    offset: u64,
}

fn encode_reading(child: Option<&ManifestDescriptor>, offset: u64, encoder: &mut Encoder) {
    encoder.array(if child.is_some() { 3 } else { 2 });
    encoder.unsigned(u64::from(child.is_some()));
    if let Some(child) = child {
        child.encode(encoder);
    }
    encoder.unsigned(offset);
}

impl WireValue for ReadCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encode_reading(self.child.as_ref(), self.offset, encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        let child = match (fields, decoder.unsigned()?) {
            (2, 0) => None,
            (3, 1) => Some(ManifestDescriptor::decode(decoder)?),
            _ => return Err(DecodeError::UnsupportedProfile),
        };
        Ok(Self {
            child,
            offset: decoder.unsigned()?,
        })
    }
}

impl WireValue for Attachment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.unsigned(u64::from(self.prefix));
        self.edge.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let prefix = match decoder.unsigned()? {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::InvalidValue),
        };
        Ok(Self {
            prefix,
            edge: Arc::new(ManifestDescriptor::decode(decoder)?),
        })
    }
}

impl WireValue for Part {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Ready(root) => {
                encoder.array(2);
                encoder.unsigned(0);
                root.encode(encoder);
            }
            Self::Promoting {
                descriptor,
                attachment,
            } => {
                encoder.array(3);
                encoder.unsigned(1);
                descriptor.encode(encoder);
                encode_attachment(attachment.as_ref(), encoder);
            }
            Self::Pending {
                manifest,
                attachment,
            } => {
                encoder.array(3);
                encoder.unsigned(2);
                manifest.node.encode(encoder);
                encode_attachment(attachment.as_ref(), encoder);
            }
            Self::Joining(joining) => {
                encoder.array(2);
                encoder.unsigned(3);
                joining.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (2, 0) => Ok(Self::Ready(Arc::new(ManifestDescriptor::decode(decoder)?))),
            (3, 1) => Ok(Self::Promoting {
                descriptor: ManifestDescriptor::decode(decoder)?,
                attachment: decoder.optional()?,
            }),
            (3, 2) => Ok(Self::Pending {
                manifest: PendingManifest {
                    node: ManifestNode::decode(decoder)?,
                    position: ManifestPosition::Root,
                },
                attachment: decoder.optional()?,
            }),
            (2, 3) => Ok(Self::Joining(Box::new(ManifestConcat::decode(decoder)?))),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

fn encode_attachment(attachment: Option<&Attachment>, encoder: &mut Encoder) {
    if let Some(attachment) = attachment {
        attachment.encode(encoder);
    } else {
        encoder.null();
    }
}

impl WireValue for Parts {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.left.encode(encoder);
        self.right.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            left: Part::decode(decoder)?,
            right: Part::decode(decoder)?,
        })
    }
}

impl WireValue for SplitFrame {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        for siblings in [&self.before, &self.after] {
            encoder.array(siblings.len() as u64);
            for sibling in siblings {
                sibling.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        fn siblings(
            decoder: &mut Decoder<'_>,
            remaining: usize,
        ) -> Result<Vec<ManifestDescriptor>, DecodeError> {
            let count = decoder.array_len()?;
            if count > remaining as u64 {
                return Err(DecodeError::InvalidValue);
            }
            let mut siblings = Vec::new();
            for _ in 0..count {
                siblings.push(ManifestDescriptor::decode(decoder)?);
            }
            Ok(siblings)
        }

        decoder.array(2)?;
        let before = siblings(decoder, MAX_MANIFEST_ENTRIES - 1)?;
        let after = siblings(decoder, MAX_MANIFEST_ENTRIES - 1 - before.len())?;
        if before.is_empty() && after.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { before, after })
    }
}

impl WireValue for ManifestSplit {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.source.encode(encoder);
        encoder.unsigned(self.offset);
        if let Some(reading) = &self.reading {
            // The first input is exactly the fixed source. Do not encode a
            // second root context that could drift from it on recovery.
            let child = match &reading.input {
                ManifestInput::Root(_) => None,
                ManifestInput::Child(descriptor) => Some(descriptor),
            };
            encode_reading(child, reading.offset, encoder);
        } else {
            encoder.null();
        }
        encoder.array(self.frames.len() as u64);
        for frame in &self.frames {
            frame.encode(encoder);
        }
        if let Some(parts) = &self.parts {
            parts.encode(encoder);
        } else {
            encoder.null();
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let source = Arc::new(ManifestDescriptor::decode(decoder)?);
        source
            .validate_position(ManifestPosition::Root)
            .map_err(|_| DecodeError::InvalidValue)?;
        let offset = decoder.unsigned()?;
        if offset > source.content_length() {
            return Err(DecodeError::InvalidValue);
        }
        let reading = decoder
            .optional::<ReadCheckpoint>()?
            .map(|reading| SplitRead {
                input: match reading.child {
                    Some(child) => ManifestInput::Child(child),
                    None => ManifestInput::Root(Arc::clone(&source)),
                },
                offset: reading.offset,
            });
        let count = decoder.array_len()?;
        // The authenticated source descriptor's occupancy-derived height is
        // the exact maximum path length, not a user-configurable depth limit.
        if count > source.height() {
            return Err(DecodeError::InvalidValue);
        }
        let mut frames = Vec::new();
        for _ in 0..count {
            frames.push(SplitFrame::decode(decoder)?);
        }
        let split = Self {
            source,
            offset,
            reading,
            frames,
            parts: decoder.optional()?,
        };
        split.check_checkpoint()?;
        Ok(split)
    }
}

impl ManifestSplit {
    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        self.source
            .validate_position(ManifestPosition::Root)
            .map_err(|_| invalid)?;
        if self.offset > self.content_length() || self.reading.is_some() == self.parts.is_some() {
            return Err(invalid);
        }
        let active_height = self
            .source
            .height()
            .checked_sub(self.frames.len() as u64)
            .ok_or(invalid)?;
        let (mut left, mut right) = if let Some(reading) = &self.reading {
            let (descriptor, position) = reading.input.expected();
            let expected = if self.frames.is_empty() {
                ManifestPosition::Root
            } else {
                ManifestPosition::Child
            };
            if position != expected || descriptor.height() != active_height {
                return Err(invalid);
            }
            self.check_descriptor(descriptor, position)?;
            if reading.offset > descriptor.content_length()
                || (!self.frames.is_empty()
                    && (reading.offset == 0 || reading.offset == descriptor.content_length()))
            {
                return Err(invalid);
            }
            (reading.offset, descriptor.content_length() - reading.offset)
        } else {
            let parts = self.parts.as_ref().ok_or(invalid)?;
            if !matches!(parts.left, Part::Ready(_)) && matches!(parts.right, Part::Joining(_)) {
                return Err(invalid);
            }
            if !self.frames.is_empty() && parts.active().is_none() {
                return Err(invalid);
            }
            let lengths = (
                self.check_part(&parts.left, active_height, true)?,
                self.check_part(&parts.right, active_height, false)?,
            );
            if !self.frames.is_empty() && (lengths.0 == 0 || lengths.1 == 0) {
                return Err(invalid);
            }
            lengths
        };
        for (index, frame) in self.frames.iter().enumerate().rev() {
            let height = self.source.height() - index as u64 - 1;
            let count = frame.before.len() + frame.after.len();
            let minimum = if index == 0 {
                1
            } else {
                MIN_MANIFEST_ENTRIES - 1
            };
            if !(minimum..MAX_MANIFEST_ENTRIES).contains(&count) {
                return Err(invalid);
            }
            for (siblings, total) in [(&frame.before, &mut left), (&frame.after, &mut right)] {
                for sibling in siblings {
                    if sibling.height() != height {
                        return Err(invalid);
                    }
                    *total = total
                        .checked_add(self.check_descriptor(sibling, ManifestPosition::Child)?)
                        .ok_or(invalid)?;
                }
            }
        }
        if left != self.offset || right != self.content_length() - self.offset {
            return Err(invalid);
        }
        Ok(())
    }

    fn check_descriptor(
        &self,
        descriptor: &ManifestDescriptor,
        position: ManifestPosition,
    ) -> Result<u64, DecodeError> {
        if descriptor.binding().domain_id != self.domain() {
            return Err(DecodeError::InvalidValue);
        }
        descriptor
            .validate_position(position)
            .map_err(|_| DecodeError::InvalidValue)?;
        Ok(descriptor.content_length())
    }

    fn check_part(&self, part: &Part, height: u64, prefix: bool) -> Result<u64, DecodeError> {
        let invalid = DecodeError::InvalidValue;
        let (length, attachment) = match part {
            Part::Ready(root) => {
                if root.height() > height {
                    return Err(invalid);
                }
                (self.check_descriptor(root, ManifestPosition::Root)?, None)
            }
            Part::Promoting {
                descriptor,
                attachment,
            } => {
                if descriptor.height().checked_add(1) != Some(height) {
                    return Err(invalid);
                }
                (
                    self.check_descriptor(descriptor, ManifestPosition::Child)?,
                    attachment.as_ref(),
                )
            }
            Part::Pending {
                manifest,
                attachment,
            } => {
                let (node_height, length) = manifest
                    .node
                    .summary(self.domain(), ManifestPosition::Root)
                    .map_err(|_| invalid)?;
                if manifest.position != ManifestPosition::Root
                    || node_height > height
                    || (attachment.is_some() && node_height != height)
                {
                    return Err(invalid);
                }
                (length, attachment.as_ref())
            }
            Part::Joining(joining) => {
                if height == 0
                    || joining.domain() != self.domain()
                    || joining.root().is_some()
                    || joining.check_checkpoint()? > height
                {
                    return Err(invalid);
                }
                (joining.content_length(), None)
            }
        };
        if let Some(attachment) = attachment {
            if attachment.prefix != prefix
                || attachment.edge.height() >= height
                || attachment.edge.content_length() == 0
            {
                return Err(invalid);
            }
            length
                .checked_add(self.check_descriptor(&attachment.edge, ManifestPosition::Root)?)
                .ok_or(invalid)
        } else {
            Ok(length)
        }
    }
}

#[cfg(test)]
mod tests;
