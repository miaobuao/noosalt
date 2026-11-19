use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::replication::ReplicaDomainControlRequest;
use protocol_types::{AccessDomainId, DomainControlId};

use super::{decode_control_envelope_tag, encode_control_envelope};
use crate::ControlRecord;
use crate::authority::{DomainGenesis, DomainProposal, DomainRecovery};

/// Unverified domain-control claims and signed domain originals. Decoding and
/// request correlation grant no membership, seal completion or key authority;
/// acceptance must still go through the kernel authority transition path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaDomainControlResponse {
    Head(DomainControlId),
    Genesis(Box<DomainGenesis>),
    Control(Box<ControlRecord<DomainProposal>>),
    Recovery(Box<DomainRecovery>),
    Unavailable,
}

impl ReplicaDomainControlResponse {
    /// Correlate one single-flight response for `domain` without verifying its
    /// signatures, seals, or ancestry. Rejects `Unavailable` for `Head`, wrong
    /// domain claims, and hash mismatches.
    pub fn matches_request(
        &self,
        request: ReplicaDomainControlRequest,
        domain: AccessDomainId,
    ) -> bool {
        match (request, self) {
            (ReplicaDomainControlRequest::Head, Self::Head(_)) => true,
            (ReplicaDomainControlRequest::Original(id), Self::Genesis(value)) => {
                value.domain == domain && value.id() == id
            }
            (ReplicaDomainControlRequest::Original(id), Self::Control(value)) => {
                value.request.body.scope == ControlScope::Domain(domain)
                    && DomainControlId::from_object_id(value.object_id()) == id
            }
            (ReplicaDomainControlRequest::Original(id), Self::Recovery(value)) => {
                value.domain == domain && value.id() == id
            }
            (ReplicaDomainControlRequest::Original(_), Self::Unavailable) => true,
            _ => false,
        }
    }
}

impl WireValue for ReplicaDomainControlResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Head(id) => encode_control_envelope(encoder, 0, |encoder| id.encode(encoder)),
            Self::Genesis(original) => {
                encode_control_envelope(encoder, 1, |encoder| original.encode(encoder));
            }
            Self::Control(original) => {
                encode_control_envelope(encoder, 2, |encoder| original.encode(encoder));
            }
            Self::Recovery(original) => {
                encode_control_envelope(encoder, 3, |encoder| original.encode(encoder));
            }
            Self::Unavailable => encode_control_envelope(encoder, 4, |encoder| encoder.null()),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decode_control_envelope_tag(decoder)? {
            0 => Ok(Self::Head(DomainControlId::decode(decoder)?)),
            1 => Ok(Self::Genesis(Box::new(DomainGenesis::decode(decoder)?))),
            2 => {
                let value = ControlRecord::<DomainProposal>::decode(decoder)?;
                if !matches!(value.request.body.scope, ControlScope::Domain(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Control(Box::new(value)))
            }
            3 => Ok(Self::Recovery(Box::new(DomainRecovery::decode(decoder)?))),
            4 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
