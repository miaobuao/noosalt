use crate::UserControlId;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

/// Commands scoped to the authenticated device's own user, never a caller-
/// supplied user or domain. Decoding does not qualify a device or an original.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaUserControlRequest {
    Head,
    Original(UserControlId),
}

impl ReplicaUserControlRequest {
    pub const MAX_ENCODED_LEN: usize = 37;
}

impl WireValue for ReplicaUserControlRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Head => {
                encoder.unsigned(0);
                encoder.null();
            }
            Self::Original(id) => {
                encoder.unsigned(1);
                id.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => {
                decoder.null()?;
                Ok(Self::Head)
            }
            1 => Ok(Self::Original(UserControlId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
