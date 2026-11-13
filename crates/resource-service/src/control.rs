use resource_core::{ControlCheckpoint, ControlTransition, Kernel};
use resource_types::ObjectId;
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

use crate::IntentError;

pub(crate) const FRONTIER_LOCATOR: &[u8] = b"control-frontier-v1";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ControlFrontier {
    pub count: u64,
    pub tail: Option<ObjectId>,
    pub checkpoint: ControlCheckpoint,
}

impl WireValue for ControlFrontier {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(self.count);
        match self.tail {
            Some(id) => id.encode(encoder),
            None => encoder.null(),
        }
        self.checkpoint.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let value = Self {
            count: decoder.unsigned()?,
            tail: decoder.optional()?,
            checkpoint: ControlCheckpoint::decode(decoder)?,
        };
        if (value.count == 0) != value.tail.is_none() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ControlEntry {
    pub previous: Option<ObjectId>,
    pub transition: ControlTransition,
}

impl ControlEntry {
    pub fn id(&self) -> ObjectId {
        ObjectId::for_stored_object(&self.to_canonical_bytes())
    }
}

impl WireValue for ControlEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self.previous {
            Some(id) => id.encode(encoder),
            None => encoder.null(),
        }
        self.transition.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            previous: decoder.optional()?,
            transition: ControlTransition::decode(decoder)?,
        })
    }
}

pub(crate) fn check_frontier(
    kernel: &Kernel,
    frontier: &ControlFrontier,
) -> Result<(), IntentError> {
    if kernel.control_checkpoint() != frontier.checkpoint {
        return Err(IntentError::InvalidControlState);
    }
    Ok(())
}
