use super::{decode_head_or_original, encode_head_or_original};
use crate::DomainControlId;
use crate::codec::{DecodeError, Decoder, Encoder, WireValue};

/// Untrusted queries scoped to one already-selected domain stream.
/// Decoding does not qualify membership, admission, or any control record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaDomainControlRequest {
    Head,
    Original(DomainControlId),
}

impl ReplicaDomainControlRequest {
    pub const MAX_ENCODED_LEN: usize = 37;
}

impl WireValue for ReplicaDomainControlRequest {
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
