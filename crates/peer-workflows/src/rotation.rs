use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, DomainControlId, IntentDigest, IntentNonce, ObjectId, OperationId,
    ProtocolProfileId,
};

/// An explicit rotation at one approved predecessor. Neither retries nor
/// identity changes silently rebase it or expand its historical seal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainRotationIntent {
    pub domain: AccessDomainId,
    pub base: DomainControlId,
    pub profile: ProtocolProfileId,
    pub nonce: IntentNonce,
    pub seal: HistorySealIndex,
}

impl DomainRotationIntent {
    pub fn digest(&self) -> IntentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-domain-rotation-intent-v1");
        hasher.update(&self.to_canonical_bytes());
        IntentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

impl WireValue for DomainRotationIntent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.base.encode(encoder);
        self.profile.encode(encoder);
        self.nonce.encode(encoder);
        self.seal.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            base: DomainControlId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
            nonce: IntentNonce::decode(decoder)?,
            seal: HistorySealIndex::decode(decoder)?,
        })
    }
}

/// Only the original private device-signed request is durable. This is not a
/// management result, current preparation capability or CryptoReady receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainRotationStatus {
    pub id: OperationId,
    pub request: IntentDigest,
    pub base: DomainControlId,
    pub phase: u64,
    pub candidate: ObjectId,
}
