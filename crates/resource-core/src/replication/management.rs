use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::{DomainControlId, Subject, UserControlId};

use crate::ControlEvidence;
use crate::authority::DomainProposal;
use crate::identity::DeviceChanges;
use crate::{ControlRecord, SignedRequest};

use super::{decode_user_evidences, encode_evidences};

/// Single-writer control proposal sent from a member or non-host device to the
/// scope's current management host over `ReplicaStreamScope::ManagementRequest`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagementSubmitRequest {
    User(Box<SignedRequest<DeviceChanges>>),
    Domain {
        request: Box<SignedRequest<DomainProposal>>,
        user_controls: Vec<ControlEvidence>,
        grant_prior_history: bool,
    },
}

impl ManagementSubmitRequest {
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for ManagementSubmitRequest {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::User(request) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                request.encode(encoder);
            }
            Self::Domain {
                request,
                user_controls,
                grant_prior_history,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                request.encode(encoder);
                encode_evidences(encoder, user_controls);
                encoder.boolean(*grant_prior_history);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (3, 0) => {
                let request = SignedRequest::<DeviceChanges>::decode(decoder)?;
                if !matches!(request.body.scope, ControlScope::User(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::User(Box::new(request)))
            }
            (5, 1) => {
                let request = SignedRequest::<DomainProposal>::decode(decoder)?;
                if !matches!(request.body.scope, ControlScope::Domain(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                let user_controls = decode_user_evidences(decoder)?;
                let grant_prior_history = decoder.boolean()?;
                Ok(Self::Domain {
                    request: Box::new(request),
                    user_controls,
                    grant_prior_history,
                })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Untrusted response from a management host; callers must verify any returned
/// `ControlRecord` through `Kernel` before advancing local state or outbox status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagementSubmitResponse {
    AcceptedUser(Box<ControlRecord<DeviceChanges>>),
    AcceptedDomain(Box<ControlRecord<DomainProposal>>),
    StaleUser { head: UserControlId, term: u64 },
    StaleDomain { head: DomainControlId, term: u64 },
    NotHost { host: Subject, term: u64 },
    Rejected,
}

impl ManagementSubmitResponse {
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
}

impl WireValue for ManagementSubmitResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AcceptedUser(record) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                record.encode(encoder);
            }
            Self::AcceptedDomain(record) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                record.encode(encoder);
            }
            Self::StaleUser { head, term } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                head.encode(encoder);
                encoder.unsigned(*term);
            }
            Self::StaleDomain { head, term } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                head.encode(encoder);
                encoder.unsigned(*term);
            }
            Self::NotHost { host, term } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                host.encode(encoder);
                encoder.unsigned(*term);
            }
            Self::Rejected => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (3, 0) => {
                let record = ControlRecord::<DeviceChanges>::decode(decoder)?;
                if !matches!(record.request.body.scope, ControlScope::User(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::AcceptedUser(Box::new(record)))
            }
            (3, 1) => {
                let record = ControlRecord::<DomainProposal>::decode(decoder)?;
                if !matches!(record.request.body.scope, ControlScope::Domain(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::AcceptedDomain(Box::new(record)))
            }
            (4, 2) => Ok(Self::StaleUser {
                head: UserControlId::decode(decoder)?,
                term: decoder.unsigned()?,
            }),
            (4, 3) => Ok(Self::StaleDomain {
                head: DomainControlId::decode(decoder)?,
                term: decoder.unsigned()?,
            }),
            (4, 4) => Ok(Self::NotHost {
                host: Subject::decode(decoder)?,
                term: decoder.unsigned()?,
            }),
            (2, 5) => Ok(Self::Rejected),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
