//! Public replication data, never transport, identity or access credentials.

mod body;
pub use body::{ReplicaBodyRequest, ReplicaBodyResponse, ReplicaBodySelection};
mod custody;
pub use custody::{
    CustodyBackupEntryV1, CustodyBackupInventory, CustodyOfferV1, RecoveryCustodyRequest,
    RecoveryCustodyResponse, ReplicaCustodyRequest, ReplicaCustodyResponse,
};
mod domain_control;
pub use domain_control::{ReplicaDomainControlRequest, ReplicaDomainUserControlRequest};
mod domain_seal;
pub use domain_seal::ReplicaDomainSealRequest;
mod domain_sync;
pub use domain_sync::{
    DomainSyncBodyChunk, DomainSyncBodyCursor, DomainSyncFingerprint, DomainSyncIndex,
    DomainSyncItem, DomainSyncKey, DomainSyncRangeClaim, DomainSyncRangeResolution,
    DomainSyncRequest, DomainSyncResponse,
};
mod key_shard;
pub use key_shard::ReplicaKeyShardRequest;
mod metadata;
pub use metadata::{ReplicaMetadataRequest, ReplicaMetadataResponse};
mod public_read;
pub use public_read::{PublicReadAnchorV1, PublicReadRequest};
mod scope;
pub use scope::{
    ReplicaBodyScope, ReplicaCustodyScope, ReplicaMetadataScope, ReplicaResourceSealScope,
    ReplicaStreamScope,
};
mod user_control;
pub use user_control::ReplicaUserControlRequest;
mod recovery;
pub use recovery::{
    RecoveryHelloV1, RecoveryPublishResponse, RecoverySessionChallenge, RecoverySessionProof,
    RecoveryStreamScope, RecoveryUserControlRequest,
};

use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};

pub(super) fn encode_head_or_original<I: WireValue>(encoder: &mut Encoder, id: Option<&I>) {
    encoder.array(3);
    SchemaVersion.encode(encoder);
    match id {
        None => {
            encoder.unsigned(0);
            encoder.null();
        }
        Some(id) => {
            encoder.unsigned(1);
            id.encode(encoder);
        }
    }
}

pub(super) fn decode_head_or_original<I: WireValue>(
    decoder: &mut Decoder<'_>,
) -> Result<Option<I>, DecodeError> {
    decoder.array(3)?;
    SchemaVersion::decode(decoder)?;
    match decoder.unsigned()? {
        0 => {
            decoder.null()?;
            Ok(None)
        }
        1 => Ok(Some(I::decode(decoder)?)),
        _ => Err(DecodeError::UnsupportedProfile),
    }
}
use crate::{Ed25519Signature, EndpointId, ProtocolProfileId, Subject};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRole {
    Initiator,
    Responder,
}

impl SessionRole {
    pub const fn peer(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

impl WireValue for SessionRole {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Initiator => 0,
            Self::Responder => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Initiator),
            1 => Ok(Self::Responder),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionParty {
    pub subject: Subject,
    pub endpoint: EndpointId,
    pub challenge: [u8; 32],
}

impl WireValue for SessionParty {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        self.subject.encode(encoder);
        self.endpoint.encode(encoder);
        encoder.bytes(&self.challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            endpoint: EndpointId::decode(decoder)?,
            challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceSessionHello {
    pub profile: ProtocolProfileId,
    pub role: SessionRole,
    pub party: SessionParty,
}

impl WireValue for DeviceSessionHello {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.profile.encode(encoder);
        self.role.encode(encoder);
        self.party.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            profile: ProtocolProfileId::decode(decoder)?,
            role: SessionRole::decode(decoder)?,
            party: SessionParty::decode(decoder)?,
        })
    }
}

/// Both challenges and the roles of both registered endpoint/device pairs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceSessionTranscript {
    pub profile: ProtocolProfileId,
    pub initiator: SessionParty,
    pub responder: SessionParty,
}

impl DeviceSessionTranscript {
    pub fn party(&self, role: SessionRole) -> &SessionParty {
        match role {
            SessionRole::Initiator => &self.initiator,
            SessionRole::Responder => &self.responder,
        }
    }
}

impl WireValue for DeviceSessionTranscript {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.profile.encode(encoder);
        self.initiator.encode(encoder);
        self.responder.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            profile: ProtocolProfileId::decode(decoder)?,
            initiator: SessionParty::decode(decoder)?,
            responder: SessionParty::decode(decoder)?,
        })
    }
}

/// Decoding a signed claim does not verify its signature or establish a session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceSessionProof {
    pub transcript: DeviceSessionTranscript,
    pub role: SessionRole,
    pub signature: Ed25519Signature,
}

impl DeviceSessionProof {
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(3);
        SchemaVersion.encode(&mut encoder);
        self.transcript.encode(&mut encoder);
        self.role.encode(&mut encoder);
        encoder.into_bytes()
    }
}

impl WireValue for DeviceSessionProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        body.array(3)?;
        SchemaVersion::decode(&mut body)?;
        let transcript = DeviceSessionTranscript::decode(&mut body)?;
        let role = SessionRole::decode(&mut body)?;
        body.finish()?;
        Ok(Self {
            transcript,
            role,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}
