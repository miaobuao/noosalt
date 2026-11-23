use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::replication::{
    RecoveryUserControlRequest, ReplicaDomainUserControlRequest, ReplicaUserControlRequest,
};
use protocol_types::{CanonicalSet, UserControlId, UserId};

use super::{decode_control_envelope_tag, encode_control_envelope};
use crate::ControlRecord;
use crate::identity::{DeviceChanges, UserGenesis, UserRecovery};

enum UserOriginalEnvelope<'a> {
    Genesis(&'a UserGenesis),
    Control(&'a ControlRecord<DeviceChanges>),
    Recovery(&'a UserRecovery),
    Unavailable,
}

enum DecodedUserOriginal {
    Genesis(Box<UserGenesis>),
    Control(Box<ControlRecord<DeviceChanges>>),
    Recovery(Box<UserRecovery>),
    Unavailable,
}

fn encode_user_original(encoder: &mut Encoder, value: UserOriginalEnvelope<'_>) {
    match value {
        UserOriginalEnvelope::Genesis(original) => {
            encode_control_envelope(encoder, 1, |encoder| original.encode(encoder));
        }
        UserOriginalEnvelope::Control(original) => {
            encode_control_envelope(encoder, 2, |encoder| original.encode(encoder));
        }
        UserOriginalEnvelope::Recovery(original) => {
            encode_control_envelope(encoder, 3, |encoder| original.encode(encoder));
        }
        UserOriginalEnvelope::Unavailable => {
            encode_control_envelope(encoder, 4, |encoder| encoder.null());
        }
    }
}

fn decode_user_original(
    tag: u64,
    decoder: &mut Decoder<'_>,
) -> Result<DecodedUserOriginal, DecodeError> {
    match tag {
        1 => Ok(DecodedUserOriginal::Genesis(Box::new(UserGenesis::decode(
            decoder,
        )?))),
        2 => {
            let value = ControlRecord::<DeviceChanges>::decode(decoder)?;
            if !matches!(value.request.body.scope, ControlScope::User(_)) {
                return Err(DecodeError::InvalidValue);
            }
            Ok(DecodedUserOriginal::Control(Box::new(value)))
        }
        3 => Ok(DecodedUserOriginal::Recovery(Box::new(
            UserRecovery::decode(decoder)?,
        ))),
        4 => {
            decoder.null()?;
            Ok(DecodedUserOriginal::Unavailable)
        }
        _ => Err(DecodeError::UnsupportedProfile),
    }
}

fn matches_user_original(
    original: UserOriginalEnvelope<'_>,
    id: UserControlId,
    user: UserId,
) -> bool {
    match original {
        UserOriginalEnvelope::Genesis(value) => value.user == user && value.id() == id,
        UserOriginalEnvelope::Control(value) => {
            value.request.body.scope == ControlScope::User(user)
                && UserControlId::from_object_id(value.object_id()) == id
        }
        UserOriginalEnvelope::Recovery(value) => value.user == user && value.id() == id,
        UserOriginalEnvelope::Unavailable => true,
    }
}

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
            (ReplicaUserControlRequest::Original(id), original) => {
                let Some(original) = original.as_original() else {
                    return false;
                };
                matches_user_original(original, id, user)
            }
            _ => false,
        }
    }

    fn as_original(&self) -> Option<UserOriginalEnvelope<'_>> {
        match self {
            Self::Head(_) => None,
            Self::Genesis(value) => Some(UserOriginalEnvelope::Genesis(value)),
            Self::Control(value) => Some(UserOriginalEnvelope::Control(value)),
            Self::Recovery(value) => Some(UserOriginalEnvelope::Recovery(value)),
            Self::Unavailable => Some(UserOriginalEnvelope::Unavailable),
        }
    }
}

impl WireValue for ReplicaUserControlResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Head(id) => encode_control_envelope(encoder, 0, |encoder| id.encode(encoder)),
            Self::Genesis(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Genesis(value))
            }
            Self::Control(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Control(value))
            }
            Self::Recovery(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Recovery(value))
            }
            Self::Unavailable => encode_user_original(encoder, UserOriginalEnvelope::Unavailable),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decode_control_envelope_tag(decoder)? {
            0 => Ok(Self::Head(UserControlId::decode(decoder)?)),
            tag => match decode_user_original(tag, decoder)? {
                DecodedUserOriginal::Genesis(value) => Ok(Self::Genesis(value)),
                DecodedUserOriginal::Control(value) => Ok(Self::Control(value)),
                DecodedUserOriginal::Recovery(value) => Ok(Self::Recovery(value)),
                DecodedUserOriginal::Unavailable => Ok(Self::Unavailable),
            },
        }
    }
}

/// Unverified root-recovery heads and signed user originals. Heads must be
/// non-empty; Unavailable is valid only for Original queries, never for Heads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryUserControlResponse {
    Heads(CanonicalSet<UserControlId>),
    Genesis(Box<UserGenesis>),
    Control(Box<ControlRecord<DeviceChanges>>),
    Recovery(Box<UserRecovery>),
    Unavailable,
}

impl RecoveryUserControlResponse {
    /// Correlate one single-flight recovery response without verifying its
    /// signatures, ancestry or root qualification.
    pub fn matches_request(&self, request: RecoveryUserControlRequest, user: UserId) -> bool {
        match (request, self) {
            (RecoveryUserControlRequest::Heads, Self::Heads(heads)) => !heads.as_slice().is_empty(),
            (RecoveryUserControlRequest::Original(id), original) => {
                let Some(original) = original.as_original() else {
                    return false;
                };
                matches_user_original(original, id, user)
            }
            _ => false,
        }
    }

    fn as_original(&self) -> Option<UserOriginalEnvelope<'_>> {
        match self {
            Self::Heads(_) => None,
            Self::Genesis(value) => Some(UserOriginalEnvelope::Genesis(value)),
            Self::Control(value) => Some(UserOriginalEnvelope::Control(value)),
            Self::Recovery(value) => Some(UserOriginalEnvelope::Recovery(value)),
            Self::Unavailable => Some(UserOriginalEnvelope::Unavailable),
        }
    }
}

fn encode_user_heads(encoder: &mut Encoder, heads: &CanonicalSet<UserControlId>, label: &str) {
    assert!(!heads.as_slice().is_empty(), "{label}");
    encode_control_envelope(encoder, 0, |encoder| heads.encode(encoder));
}

fn decode_user_heads(
    decoder: &mut Decoder<'_>,
) -> Result<CanonicalSet<UserControlId>, DecodeError> {
    let heads = CanonicalSet::<UserControlId>::decode(decoder)?;
    if heads.as_slice().is_empty() {
        return Err(DecodeError::InvalidValue);
    }
    Ok(heads)
}

impl WireValue for RecoveryUserControlResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Heads(heads) => {
                encode_user_heads(encoder, heads, "recovery heads cannot be empty")
            }
            Self::Genesis(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Genesis(value))
            }
            Self::Control(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Control(value))
            }
            Self::Recovery(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Recovery(value))
            }
            Self::Unavailable => encode_user_original(encoder, UserOriginalEnvelope::Unavailable),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decode_control_envelope_tag(decoder)? {
            0 => Ok(Self::Heads(decode_user_heads(decoder)?)),
            tag => match decode_user_original(tag, decoder)? {
                DecodedUserOriginal::Genesis(value) => Ok(Self::Genesis(value)),
                DecodedUserOriginal::Control(value) => Ok(Self::Control(value)),
                DecodedUserOriginal::Recovery(value) => Ok(Self::Recovery(value)),
                DecodedUserOriginal::Unavailable => Ok(Self::Unavailable),
            },
        }
    }
}

/// Unverified domain-participant user heads and signed user originals. Heads must
/// be non-empty when present; Unavailable is valid for both Heads and Original.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaDomainUserControlResponse {
    Heads(CanonicalSet<UserControlId>),
    Genesis(Box<UserGenesis>),
    Control(Box<ControlRecord<DeviceChanges>>),
    Recovery(Box<UserRecovery>),
    Unavailable,
}

impl ReplicaDomainUserControlResponse {
    /// Correlate one single-flight participant response without verifying signatures,
    /// ancestry, domain admission, or participant scope.
    pub fn matches_request(&self, request: ReplicaDomainUserControlRequest, user: UserId) -> bool {
        match (request, self) {
            (_, Self::Unavailable) => true,
            (ReplicaDomainUserControlRequest::Heads, Self::Heads(heads)) => {
                !heads.as_slice().is_empty()
            }
            (ReplicaDomainUserControlRequest::Original(id), original) => {
                let Some(original) = original.as_original() else {
                    return false;
                };
                matches_user_original(original, id, user)
            }
            _ => false,
        }
    }

    fn as_original(&self) -> Option<UserOriginalEnvelope<'_>> {
        match self {
            Self::Heads(_) => None,
            Self::Genesis(value) => Some(UserOriginalEnvelope::Genesis(value)),
            Self::Control(value) => Some(UserOriginalEnvelope::Control(value)),
            Self::Recovery(value) => Some(UserOriginalEnvelope::Recovery(value)),
            Self::Unavailable => Some(UserOriginalEnvelope::Unavailable),
        }
    }
}

impl WireValue for ReplicaDomainUserControlResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Heads(heads) => {
                encode_user_heads(encoder, heads, "domain participant heads cannot be empty")
            }
            Self::Genesis(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Genesis(value))
            }
            Self::Control(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Control(value))
            }
            Self::Recovery(value) => {
                encode_user_original(encoder, UserOriginalEnvelope::Recovery(value))
            }
            Self::Unavailable => encode_user_original(encoder, UserOriginalEnvelope::Unavailable),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decode_control_envelope_tag(decoder)? {
            0 => Ok(Self::Heads(decode_user_heads(decoder)?)),
            tag => match decode_user_original(tag, decoder)? {
                DecodedUserOriginal::Genesis(value) => Ok(Self::Genesis(value)),
                DecodedUserOriginal::Control(value) => Ok(Self::Control(value)),
                DecodedUserOriginal::Recovery(value) => Ok(Self::Recovery(value)),
                DecodedUserOriginal::Unavailable => Ok(Self::Unavailable),
            },
        }
    }
}
