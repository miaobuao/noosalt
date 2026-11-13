use crate::codec::{DecodeError, Decoder, Encoder, WireValue};
use crate::{AccessDomainId, UserId};

/// Management keys never acquire authority outside their appointed scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlScope {
    User(UserId),
    Domain(AccessDomainId),
}

impl WireValue for ControlScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::User(user) => {
                encoder.unsigned(0);
                user.encode(encoder);
            }
            Self::Domain(domain) => {
                encoder.unsigned(1);
                domain.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::User(UserId::decode(decoder)?)),
            1 => Ok(Self::Domain(AccessDomainId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
