use super::{decode_head_or_original, encode_head_or_original};
use crate::UserControlId;
use crate::codec::{DecodeError, Decoder, Encoder, WireValue};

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
        encode_head_or_original(
            encoder,
            match self {
                Self::Head => None,
                Self::Original(id) => Some(id),
            },
        );
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(match decode_head_or_original(decoder)? {
            None => Self::Head,
            Some(id) => Self::Original(id),
        })
    }
}
