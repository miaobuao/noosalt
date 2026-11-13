use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use super::*;
use crate::objects::MIN_MANIFEST_ENTRIES;

fn position(decoder: &mut Decoder<'_>) -> Result<ManifestPosition, DecodeError> {
    match decoder.unsigned()? {
        0 => Ok(ManifestPosition::Root),
        1 => Ok(ManifestPosition::Child),
        _ => Err(DecodeError::InvalidValue),
    }
}

impl WireValue for Input {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        let (descriptor, position) = self.expected();
        encoder.unsigned(u64::from(position == ManifestPosition::Child));
        descriptor.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let position = position(decoder)?;
        let descriptor = ManifestDescriptor::decode(decoder)?;
        Ok(match position {
            ManifestPosition::Root => Self::Root(Arc::new(descriptor)),
            ManifestPosition::Child => Self::Child(descriptor),
        })
    }
}

impl WireValue for Reading {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::IdentityEmpty { empty, keep } => {
                encoder.array(3);
                encoder.unsigned(0);
                empty.encode(encoder);
                keep.encode(encoder);
            }
            Self::IdentityKeep(keep) => {
                encoder.array(2);
                encoder.unsigned(1);
                keep.encode(encoder);
            }
            Self::Left { left, right } => {
                encoder.array(3);
                encoder.unsigned(2);
                left.encode(encoder);
                right.encode(encoder);
            }
            Self::Right { left, right } => {
                encoder.array(3);
                encoder.unsigned(3);
                left.encode(encoder);
                right.encode(encoder);
            }
            Self::EqualRight { left, right } => {
                encoder.array(3);
                encoder.unsigned(4);
                left.encode(encoder);
                right.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (3, 0) => Ok(Self::IdentityEmpty {
                empty: Arc::new(ManifestDescriptor::decode(decoder)?),
                keep: Arc::new(ManifestDescriptor::decode(decoder)?),
            }),
            (2, 1) => Ok(Self::IdentityKeep(Arc::new(ManifestDescriptor::decode(
                decoder,
            )?))),
            (3, 2) => Ok(Self::Left {
                left: Input::decode(decoder)?,
                right: Input::decode(decoder)?,
            }),
            (3, 3) => Ok(Self::Right {
                left: Input::decode(decoder)?,
                right: Input::decode(decoder)?,
            }),
            (3, 4) => Ok(Self::EqualRight {
                left: ManifestNode::decode(decoder)?,
                right: Input::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for JoinFrame {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.unsigned(u64::from(self.prefix));
        encoder.array(self.siblings.len() as u64);
        for sibling in &self.siblings {
            sibling.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let prefix = match decoder.unsigned()? {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::InvalidValue),
        };
        let count = decoder.array_len()?;
        if !(1..MAX_MANIFEST_ENTRIES as u64).contains(&count) {
            return Err(DecodeError::InvalidValue);
        }
        let mut siblings = Vec::new();
        for _ in 0..count {
            siblings.push(ManifestDescriptor::decode(decoder)?);
        }
        Ok(Self { siblings, prefix })
    }
}

impl WireValue for OutputBatch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.array(self.pending.len() as u64);
        for pending in &self.pending {
            encoder.array(2);
            encoder.unsigned(u64::from(pending.position == ManifestPosition::Child));
            pending.node.encode(encoder);
        }
        encoder.array(self.accepted.len() as u64);
        for descriptor in &self.accepted {
            descriptor.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let count = decoder.array_len()?;
        if !(1..=2).contains(&count) {
            return Err(DecodeError::InvalidValue);
        }
        let mut pending = VecDeque::new();
        for _ in 0..count {
            decoder.array(2)?;
            pending.push_back(PendingManifest {
                position: position(decoder)?,
                node: ManifestNode::decode(decoder)?,
            });
        }
        let count = decoder.array_len()?;
        if count > 1 || count + pending.len() as u64 > 2 {
            return Err(DecodeError::InvalidValue);
        }
        let mut accepted = Vec::new();
        for _ in 0..count {
            accepted.push(ManifestDescriptor::decode(decoder)?);
        }
        Ok(Self { pending, accepted })
    }
}

impl WireValue for ManifestConcat {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.unsigned(self.length);
        if let Some(reading) = &self.reading {
            reading.encode(encoder);
        } else {
            encoder.null();
        }
        encoder.array(self.frames.len() as u64);
        for frame in &self.frames {
            frame.encode(encoder);
        }
        if let Some(output) = &self.output {
            output.encode(encoder);
        } else {
            encoder.null();
        }
        if let Some(root) = &self.root {
            root.encode(encoder);
        } else {
            encoder.null();
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let length = decoder.unsigned()?;
        let reading = decoder.optional()?;
        let mut frames = Vec::new();
        let mut minimum_span = 1_u64;
        for _ in 0..decoder.array_len()? {
            // A serialized count cannot authorize unbounded depth: positive
            // chunks and minimum child occupancy imply a span at every level.
            minimum_span = minimum_span
                .checked_mul(MIN_MANIFEST_ENTRIES as u64)
                .filter(|span| *span <= length)
                .ok_or(DecodeError::InvalidValue)?;
            frames.push(JoinFrame::decode(decoder)?);
        }
        let output = decoder.optional()?;
        let root = decoder.optional::<ManifestDescriptor>()?.map(Arc::new);
        let concat = Self {
            domain,
            length,
            reading,
            frames,
            output,
            root,
        };
        concat.check_checkpoint()?;
        Ok(concat)
    }
}

impl ManifestConcat {
    fn check_checkpoint(&self) -> Result<(), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        if u8::from(self.reading.is_some())
            + u8::from(self.output.is_some())
            + u8::from(self.root.is_some())
            != 1
        {
            return Err(invalid);
        }
        if let Some(root) = &self.root {
            let (_, length) = self.check_descriptor(root, ManifestPosition::Root)?;
            return if self.frames.is_empty() && length == self.length {
                Ok(())
            } else {
                Err(invalid)
            };
        }
        let (mut height, mut length) = if let Some(reading) = &self.reading {
            self.check_reading(reading)?
        } else {
            self.check_output(self.output.as_ref().unwrap())?
        };
        let direction = self.frames.first().map(|frame| frame.prefix);
        for (index, frame) in self.frames.iter().enumerate().rev() {
            let minimum = if index == 0 {
                1
            } else {
                MIN_MANIFEST_ENTRIES - 1
            };
            if Some(frame.prefix) != direction
                || !(minimum..MAX_MANIFEST_ENTRIES).contains(&frame.siblings.len())
            {
                return Err(invalid);
            }
            for sibling in &frame.siblings {
                let (sibling_height, span) =
                    self.check_descriptor(sibling, ManifestPosition::Child)?;
                if sibling_height != height {
                    return Err(invalid);
                }
                length = length.checked_add(span).ok_or(invalid)?;
            }
            height = height.checked_add(1).ok_or(invalid)?;
        }
        if length != self.length {
            return Err(invalid);
        }
        Ok(())
    }

    fn check_descriptor(
        &self,
        descriptor: &ManifestDescriptor,
        position: ManifestPosition,
    ) -> Result<(u64, u64), DecodeError> {
        if descriptor.binding().domain_id != self.domain {
            return Err(DecodeError::InvalidValue);
        }
        descriptor
            .validate_position(position)
            .map_err(|_| DecodeError::InvalidValue)?;
        Ok((descriptor.height(), descriptor.content_length()))
    }

    fn check_input(
        &self,
        input: &Input,
        expected: ManifestPosition,
    ) -> Result<(u64, u64), DecodeError> {
        let (descriptor, position) = input.expected();
        if position != expected || descriptor.content_length() == 0 {
            return Err(DecodeError::InvalidValue);
        }
        self.check_descriptor(descriptor, position)
    }

    fn check_reading(&self, reading: &Reading) -> Result<(u64, u64), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        let direction = self.frames.first().map(|frame| frame.prefix);
        let left_position = if direction == Some(true) {
            ManifestPosition::Child
        } else {
            ManifestPosition::Root
        };
        let right_position = if direction == Some(false) {
            ManifestPosition::Child
        } else {
            ManifestPosition::Root
        };
        match reading {
            Reading::IdentityEmpty { empty, keep } => {
                let (_, length) = self.check_descriptor(empty, ManifestPosition::Root)?;
                if direction.is_some() || length != 0 {
                    return Err(invalid);
                }
                self.check_descriptor(keep, ManifestPosition::Root)
            }
            Reading::IdentityKeep(keep) => {
                if direction.is_some() {
                    return Err(invalid);
                }
                self.check_descriptor(keep, ManifestPosition::Root)
            }
            Reading::Left { left, right } | Reading::Right { left, right } => {
                let (left_height, left_length) = self.check_input(left, left_position)?;
                let (right_height, right_length) = self.check_input(right, right_position)?;
                if matches!(reading, Reading::Left { .. }) != (left_height >= right_height)
                    || (direction == Some(true) && left_height < right_height)
                    || (direction == Some(false) && right_height < left_height)
                {
                    return Err(invalid);
                }
                Ok((
                    left_height.max(right_height),
                    left_length.checked_add(right_length).ok_or(invalid)?,
                ))
            }
            Reading::EqualRight { left, right } => {
                let (left_height, left_length) = left
                    .summary(self.domain, left_position)
                    .map_err(|_| invalid)?;
                let (right_height, right_length) = self.check_input(right, right_position)?;
                if left_height != right_height || left_length == 0 {
                    return Err(invalid);
                }
                Ok((
                    left_height,
                    left_length.checked_add(right_length).ok_or(invalid)?,
                ))
            }
        }
    }

    fn check_output(&self, output: &OutputBatch) -> Result<(u64, u64), DecodeError> {
        let invalid = DecodeError::InvalidValue;
        let count = output.pending.len() + output.accepted.len();
        if output.pending.is_empty() || !(1..=2).contains(&count) || output.accepted.len() > 1 {
            return Err(invalid);
        }
        let position = if self.frames.is_empty() && count == 1 {
            ManifestPosition::Root
        } else {
            ManifestPosition::Child
        };
        let mut height = None;
        let mut length = 0_u64;
        for pending in &output.pending {
            if pending.position != position {
                return Err(invalid);
            }
            let (node_height, span) = pending
                .node
                .summary(self.domain, position)
                .map_err(|_| invalid)?;
            if height.is_some_and(|height| height != node_height) {
                return Err(invalid);
            }
            height = Some(node_height);
            length = length.checked_add(span).ok_or(invalid)?;
        }
        for accepted in &output.accepted {
            let (node_height, span) = self.check_descriptor(accepted, position)?;
            if height != Some(node_height) {
                return Err(invalid);
            }
            length = length.checked_add(span).ok_or(invalid)?;
        }
        Ok((height.unwrap(), length))
    }
}

#[cfg(test)]
mod tests;
