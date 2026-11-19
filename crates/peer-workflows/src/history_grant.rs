use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{DomainControlId, IntentDigest, ObjectId, OperationId};
use replica_kernel::keys::HistoryGrantPlan;

/// Approval fixes one original phase source and every target's identity cut.
/// An obsolete plan requires a new approval, never an implicit rebase.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryKeyGrantIntent {
    pub plan: HistoryGrantPlan,
    pub seal: HistorySealIndex,
}

impl HistoryKeyGrantIntent {
    pub fn digest(&self) -> IntentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-history-key-grant-intent-v1");
        hasher.update(&self.to_canonical_bytes());
        IntentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

impl WireValue for HistoryKeyGrantIntent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.plan.encode(encoder);
        self.seal.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            plan: HistoryGrantPlan::decode(decoder)?,
            seal: HistorySealIndex::decode(decoder)?,
        })
    }
}

/// Durable private preparation only, not a completed grant, current output
/// capability or proof that a recipient has received historical material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryKeyGrantStatus {
    pub id: OperationId,
    pub request: IntentDigest,
    pub base: DomainControlId,
    pub phase: u64,
    pub candidate: ObjectId,
}
