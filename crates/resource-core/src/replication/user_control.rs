use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::replication::ReplicaUserControlRequest;
use resource_types::{UserControlId, UserId};

use crate::ControlRecord;
use crate::identity::{DeviceChanges, UserGenesis, UserRecovery};

/// Unverified public claims and signed user originals. This deliberately has
/// no bootstrap trust anchors, domain records or local completion operations.
/// Decode and request correlation grant no authority; use the original kernel
/// identity validation under independently approved anchors for acceptance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaUserControlResponse {
    Head(UserControlId),
    Genesis(Box<UserGenesis>),
    Control(Box<ControlRecord<DeviceChanges>>),
    Recovery(Box<UserRecovery>),
    Unavailable,
}

impl ReplicaUserControlResponse {
    /// Correlate one single-flight response without verifying its signatures,
    /// ancestry or current device qualification. Unavailable has no reason code.
    pub fn matches_request(&self, request: ReplicaUserControlRequest, user: UserId) -> bool {
        match (request, self) {
            (_, Self::Unavailable) | (ReplicaUserControlRequest::Head, Self::Head(_)) => true,
            (ReplicaUserControlRequest::Original(id), Self::Genesis(value)) => {
                value.user == user && value.id() == id
            }
            (ReplicaUserControlRequest::Original(id), Self::Control(value)) => {
                value.request.body.scope == ControlScope::User(user)
                    && UserControlId::from_object_id(value.object_id()) == id
            }
            (ReplicaUserControlRequest::Original(id), Self::Recovery(value)) => {
                value.user == user && value.id() == id
            }
            _ => false,
        }
    }
}

impl WireValue for ReplicaUserControlResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Head(id) => {
                encoder.unsigned(0);
                id.encode(encoder);
            }
            Self::Genesis(value) => {
                encoder.unsigned(1);
                value.encode(encoder);
            }
            Self::Control(value) => {
                encoder.unsigned(2);
                value.encode(encoder);
            }
            Self::Recovery(value) => {
                encoder.unsigned(3);
                value.encode(encoder);
            }
            Self::Unavailable => {
                encoder.unsigned(4);
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Head(UserControlId::decode(decoder)?)),
            1 => Ok(Self::Genesis(Box::new(UserGenesis::decode(decoder)?))),
            2 => {
                let value = ControlRecord::<DeviceChanges>::decode(decoder)?;
                if !matches!(value.request.body.scope, ControlScope::User(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Control(Box::new(value)))
            }
            3 => Ok(Self::Recovery(Box::new(UserRecovery::decode(decoder)?))),
            4 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
