//! Public subject and evidence references, never authenticated credentials.

use crate::codec::{DecodeError, Decoder, Encoder, WireValue};
use crate::{DeviceId, UserControlId, UserId};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Subject {
    pub user: UserId,
    pub device: DeviceId,
}

impl WireValue for Subject {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.user.encode(encoder);
        self.device.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
            device: DeviceId::decode(decoder)?,
        })
    }
}

/// A claimed device at an identity-control cut. Decoding establishes neither
/// registration nor current eligibility; those require verified evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceRef {
    pub subject: Subject,
    pub control: UserControlId,
}

impl WireValue for DeviceRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.subject.encode(encoder);
        self.control.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            control: UserControlId::decode(decoder)?,
        })
    }
}
