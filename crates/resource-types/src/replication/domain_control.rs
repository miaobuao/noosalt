use super::{decode_head_or_original, encode_head_or_original};
use crate::codec::{DecodeError, Decoder, Encoder, WireValue};
use crate::{DomainControlId, UserControlId};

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

/// Untrusted queries scoped to one domain participant's user-control stream.
/// Decoding does not qualify domain membership, participant history, or originals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaDomainUserControlRequest {
    Heads,
    Original(UserControlId),
}

impl ReplicaDomainUserControlRequest {
    pub const MAX_ENCODED_LEN: usize = 37;
}

impl WireValue for ReplicaDomainUserControlRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encode_head_or_original(
            encoder,
            match self {
                Self::Heads => None,
                Self::Original(id) => Some(id),
            },
        );
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(match decode_head_or_original(decoder)? {
            None => Self::Heads,
            Some(id) => Self::Original(id),
        })
    }
}
