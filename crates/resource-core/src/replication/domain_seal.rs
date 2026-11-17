use resource_types::AccessDomainId;
use resource_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use resource_types::replication::ReplicaDomainSealRequest;
use resource_types::seal::HistorySealIndex;

use super::{decode_control_envelope_tag, encode_control_envelope};
use crate::files::SignedResourceFact;

/// Unverified complete-seal evidence, never a disclosure or completion grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaDomainSealResponse {
    Index(Box<HistorySealIndex>),
    Fact(Box<SignedResourceFact>),
    Unavailable,
}

impl ReplicaDomainSealResponse {
    pub fn matches_request(
        &self,
        request: ReplicaDomainSealRequest,
        domain: AccessDomainId,
    ) -> bool {
        match (request, self) {
            (ReplicaDomainSealRequest::Index(_), Self::Index(index)) => index.domain() == domain,
            (ReplicaDomainSealRequest::Fact { fact, .. }, Self::Fact(original)) => {
                original.encrypted.header.context.domain == domain && original.id() == fact
            }
            (_, Self::Unavailable) => true,
            _ => false,
        }
    }
}

impl WireValue for ReplicaDomainSealResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Index(index) => encode_control_envelope(encoder, 0, |e| index.encode(e)),
            Self::Fact(fact) => encode_control_envelope(encoder, 1, |e| fact.encode(e)),
            Self::Unavailable => encode_control_envelope(encoder, 2, |e| e.null()),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decode_control_envelope_tag(decoder)? {
            0 => Ok(Self::Index(Box::new(HistorySealIndex::decode(decoder)?))),
            1 => Ok(Self::Fact(Box::new(SignedResourceFact::decode(decoder)?))),
            2 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
