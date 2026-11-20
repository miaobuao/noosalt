use std::collections::{BTreeMap, BTreeSet};

use protocol_types::DeviceId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use serde::{Deserialize, Serialize};

/// Unique collaborator/device replica identifier for causal CRDT ordering.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct ReplicaId(pub [u8; 32]);

impl ReplicaId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_device(device: DeviceId) -> Self {
        Self(*device.as_bytes())
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl WireValue for ReplicaId {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

/// Unique causal operation identifier ordered deterministically by
/// `(lamport, replica, seq)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct OpId {
    pub lamport: u64,
    pub replica: ReplicaId,
    pub seq: u64,
}

impl OpId {
    pub fn is_valid(&self) -> bool {
        self.lamport > 0 && self.seq > 0
    }
}

impl WireValue for OpId {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        encoder.unsigned(self.lamport);
        self.replica.encode(encoder);
        encoder.unsigned(self.seq);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        let id = Self {
            lamport: decoder.unsigned()?,
            replica: ReplicaId::decode(decoder)?,
            seq: decoder.unsigned()?,
        };
        if !id.is_valid() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(id)
    }
}

/// Per-replica contiguous sequence vector for delta synchronization.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VersionVector(pub BTreeMap<ReplicaId, u64>);

impl VersionVector {
    pub fn get(&self, replica: &ReplicaId) -> u64 {
        self.0.get(replica).copied().unwrap_or(0)
    }

    pub fn observe(&mut self, id: OpId) {
        let entry = self.0.entry(id.replica).or_insert(0);
        if id.seq > *entry {
            *entry = id.seq;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        for (replica, seq) in &other.0 {
            let entry = self.0.entry(*replica).or_insert(0);
            if *seq > *entry {
                *entry = *seq;
            }
        }
    }

    pub fn contains(&self, id: OpId) -> bool {
        self.get(&id.replica) >= id.seq
    }
}

impl WireValue for VersionVector {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(self.0.len() as u64);
        for (replica, seq) in &self.0 {
            encoder.array(2);
            replica.encode(encoder);
            encoder.unsigned(*seq);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len =
            usize::try_from(decoder.array_len()?).map_err(|_| DecodeError::IntegerOverflow)?;
        if len > decoder.remaining_len() {
            return Err(DecodeError::Truncated);
        }
        let mut map = BTreeMap::new();
        let mut prev: Option<ReplicaId> = None;
        for _ in 0..len {
            decoder.array(2)?;
            let replica = ReplicaId::decode(decoder)?;
            if prev.is_some_and(|p| p >= replica) {
                return Err(DecodeError::NonCanonical);
            }
            prev = Some(replica);
            let seq = decoder.unsigned()?;
            if seq == 0 {
                return Err(DecodeError::InvalidValue);
            }
            map.insert(replica, seq);
        }
        Ok(Self(map))
    }
}

/// Current maximal causal frontier `OpId`s in the document DAG.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Frontiers(pub BTreeSet<OpId>);

impl Frontiers {
    pub fn advance(&mut self, id: OpId, parents: &BTreeSet<OpId>) {
        for parent in parents {
            self.0.remove(parent);
        }
        self.0.insert(id);
    }

    pub fn as_set(&self) -> &BTreeSet<OpId> {
        &self.0
    }
}
