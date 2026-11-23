use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::RecordRevision;
use protocol_types::{LocalRecordId, ObjectId};
use replica_kernel::ControlTransition;
use replica_kernel::files::SignedResourceFact;
use replica_kernel::retention::{ObjectDescriptor, ProtectionRoot};

use crate::control_work::DomainControlWorkIndex;
use crate::custody::CustodyIndex;
use crate::invitation::InvitationIndex;
use crate::journal::{SessionCheckpoint, SessionEvent};
use crate::key_shards::InstalledKeyShardIndex;
use crate::onboarding::UserSetupState;
use crate::outbox::ManagementOutboxIndex;
use crate::pairing::PairingIndex;
use crate::protection::ProtectionIndex;
use crate::seal_cache::ResourceSealProofIndex;
use crate::work::WorkIndex;
use crate::write_grants::WriteResourceGrantIndex;

pub(crate) const SNAPSHOT_LOCATOR: &[u8] = b"session-snapshot-v1";
pub(crate) const SESSION_SNAPSHOT_INTERVAL: u64 = 256;

const REPLAY_SEGMENT_PREFIX: &[u8; 21] = b"session-replay-seg-v1";

pub(crate) fn replay_segment_locator(index: u64) -> [u8; 29] {
    let mut locator = [0_u8; 29];
    locator[..21].copy_from_slice(REPLAY_SEGMENT_PREFIX);
    locator[21..].copy_from_slice(&index.to_be_bytes());
    locator
}

/// Immutable append-only segment of historical kernel replay entries and record
/// effects flushed during snapshot compaction. Bound by ciphertext fingerprint
/// inside `SessionSnapshotV1::replay_segments`, eliminating O(N) snapshot rewrites.
pub(crate) struct SessionReplaySegmentV1 {
    pub index: u64,
    pub up_to_sequence: u64,
    pub kernel_replay: Vec<KernelReplayEntry>,
    pub effects: BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
}

pub(crate) struct SessionReplaySegmentRef<'a> {
    pub index: u64,
    pub up_to_sequence: u64,
    pub kernel_replay: &'a [KernelReplayEntry],
    pub effects: &'a BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
}

fn encode_replay_segment_fields(
    encoder: &mut Encoder,
    index: u64,
    up_to_sequence: u64,
    kernel_replay: &[KernelReplayEntry],
    effects: &BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
) {
    encoder.array(5);
    SchemaVersion.encode(encoder);
    encoder.unsigned(index);
    encoder.unsigned(up_to_sequence);
    encoder.array(kernel_replay.len() as u64);
    for entry in kernel_replay {
        entry.encode(encoder);
    }
    encoder.array(effects.len() as u64);
    for (key, (revision, fingerprint)) in effects {
        encoder.array(3);
        key.encode(encoder);
        revision.encode(encoder);
        fingerprint.encode(encoder);
    }
}

impl WireValue for SessionReplaySegmentRef<'_> {
    fn encode(&self, encoder: &mut Encoder) {
        encode_replay_segment_fields(
            encoder,
            self.index,
            self.up_to_sequence,
            self.kernel_replay,
            self.effects,
        );
    }

    fn decode(_decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Err(DecodeError::UnsupportedProfile)
    }
}

impl WireValue for SessionReplaySegmentV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encode_replay_segment_fields(
            encoder,
            self.index,
            self.up_to_sequence,
            &self.kernel_replay,
            &self.effects,
        );
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let index = decoder.unsigned()?;
        let up_to_sequence = decoder.unsigned()?;
        if up_to_sequence == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let kernel_replay = decoder.decode_vec(KernelReplayEntry::decode)?;
        let effects_len = decoder.bounded_array_len()?;
        let mut effects = BTreeMap::new();
        for _ in 0..effects_len {
            decoder.array(3)?;
            let key = LocalRecordId::decode(decoder)?;
            if effects
                .last_key_value()
                .is_some_and(|(last, _)| *last >= key)
            {
                return Err(DecodeError::NonCanonical);
            }
            effects.insert(
                key,
                (RecordRevision::decode(decoder)?, ObjectId::decode(decoder)?),
            );
        }
        Ok(Self {
            index,
            up_to_sequence,
            kernel_replay,
            effects,
        })
    }
}

/// Minimal cryptographic replay entry needed to reconstruct `Kernel` and
/// `ControlEvidenceIndex` from scratch without scanning ephemeral journal entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum KernelReplayEntry {
    Control {
        sequence: u64,
        entry_id: ObjectId,
        transition: ControlTransition,
    },
    Admit(Arc<SignedResourceFact>),
    RetainHistory(Arc<SignedResourceFact>),
    PrepareFileCandidate(Arc<SignedResourceFact>),
}

impl KernelReplayEntry {
    pub fn extend_from_session_event(
        sequence: u64,
        entry_id: ObjectId,
        event: &SessionEvent,
        out: &mut Vec<Self>,
    ) {
        match event {
            SessionEvent::Control(transition) => out.push(Self::Control {
                sequence,
                entry_id,
                transition: transition.clone(),
            }),
            SessionEvent::Admit(fact) => out.push(Self::Admit(Arc::clone(fact))),
            SessionEvent::RetainHistory(fact) => out.push(Self::RetainHistory(Arc::clone(fact))),
            SessionEvent::PrepareFileCandidate(fact) => {
                out.push(Self::PrepareFileCandidate(Arc::clone(fact)))
            }
            SessionEvent::CommitBundle { admitted, .. } => {
                out.extend(admitted.iter().map(|fact| Self::Admit(Arc::clone(fact))));
            }
            SessionEvent::RetainReplicaBatch(facts) => {
                out.extend(
                    facts
                        .iter()
                        .map(|fact| Self::RetainHistory(Arc::clone(fact))),
                );
            }
            _ => {}
        }
    }
}

impl WireValue for KernelReplayEntry {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Control {
                sequence,
                entry_id,
                transition,
            } => {
                encoder.array(4);
                encoder.unsigned(0);
                encoder.unsigned(*sequence);
                entry_id.encode(encoder);
                transition.encode(encoder);
            }
            Self::Admit(fact) => {
                encoder.array(2);
                encoder.unsigned(1);
                fact.encode(encoder);
            }
            Self::RetainHistory(fact) => {
                encoder.array(2);
                encoder.unsigned(2);
                fact.encode(encoder);
            }
            Self::PrepareFileCandidate(fact) => {
                encoder.array(2);
                encoder.unsigned(3);
                fact.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        match (len, decoder.unsigned()?) {
            (4, 0) => {
                let sequence = decoder.unsigned()?;
                if sequence == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Control {
                    sequence,
                    entry_id: ObjectId::decode(decoder)?,
                    transition: ControlTransition::decode(decoder)?,
                })
            }
            (2, 1) => Ok(Self::Admit(Arc::new(SignedResourceFact::decode(decoder)?))),
            (2, 2) => Ok(Self::RetainHistory(Arc::new(SignedResourceFact::decode(
                decoder,
            )?))),
            (2, 3) => Ok(Self::PrepareFileCandidate(Arc::new(
                SignedResourceFact::decode(decoder)?,
            ))),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Encrypted compacted session state at `sequence`. Control transitions in
/// `kernel_replay` still undergo full signature verification on cold start,
/// while already-compacted resource facts rely on `K_store` AEAD authenticity,
/// `PhaseSecret` AEAD decryption, and kernel admission/history validation.
pub(crate) struct SessionSnapshotV1 {
    pub sequence: u64,
    pub tail: ObjectId,
    pub checkpoint: SessionCheckpoint,
    pub retention_events: u64,
    pub effects: BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
    pub kernel_replay: Vec<KernelReplayEntry>,
    pub retention_objects: Vec<ObjectDescriptor>,
    pub retention_roots: Vec<ProtectionRoot>,
    pub retention_deleting: Vec<ObjectId>,
    pub work: WorkIndex,
    pub user_setup: UserSetupState,
    pub control_work: DomainControlWorkIndex,
    pub protection: ProtectionIndex,
    pub custody: CustodyIndex,
    pub outbox: ManagementOutboxIndex,
    pub pairing: PairingIndex,
    pub invitations: InvitationIndex,
    pub seal_cache: ResourceSealProofIndex,
    pub key_shards: InstalledKeyShardIndex,
    pub write_grants: WriteResourceGrantIndex,
    pub replay_segments: Vec<ObjectId>,
}

/// Borrowed view used to encode `SessionSnapshotV1` directly from live session
/// indices without cloning large in-memory index structures.
pub(crate) struct SessionSnapshotRef<'a> {
    pub sequence: u64,
    pub tail: ObjectId,
    pub checkpoint: &'a SessionCheckpoint,
    pub retention_events: u64,
    pub effects: &'a BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
    pub kernel_replay: &'a [KernelReplayEntry],
    pub retention_objects: Vec<ObjectDescriptor>,
    pub retention_roots: Vec<ProtectionRoot>,
    pub retention_deleting: Vec<ObjectId>,
    pub work: &'a WorkIndex,
    pub user_setup: &'a UserSetupState,
    pub control_work: &'a DomainControlWorkIndex,
    pub protection: &'a ProtectionIndex,
    pub custody: &'a CustodyIndex,
    pub outbox: &'a ManagementOutboxIndex,
    pub pairing: &'a PairingIndex,
    pub invitations: &'a InvitationIndex,
    pub seal_cache: &'a ResourceSealProofIndex,
    pub key_shards: &'a InstalledKeyShardIndex,
    pub write_grants: &'a WriteResourceGrantIndex,
    pub replay_segments: &'a [ObjectId],
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn encode_snapshot_fields(
    encoder: &mut Encoder,
    sequence: u64,
    tail: ObjectId,
    checkpoint: &SessionCheckpoint,
    retention_events: u64,
    effects: &BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
    kernel_replay: &[KernelReplayEntry],
    retention_objects: &[ObjectDescriptor],
    retention_roots: &[ProtectionRoot],
    retention_deleting: &[ObjectId],
    work: &WorkIndex,
    user_setup: &UserSetupState,
    control_work: &DomainControlWorkIndex,
    protection: &ProtectionIndex,
    custody: &CustodyIndex,
    outbox: &ManagementOutboxIndex,
    pairing: &PairingIndex,
    invitations: &InvitationIndex,
    seal_cache: &ResourceSealProofIndex,
    key_shards: &InstalledKeyShardIndex,
    write_grants: &WriteResourceGrantIndex,
    replay_segments: &[ObjectId],
) {
    let array_len = if !replay_segments.is_empty() {
        22
    } else if !write_grants.is_empty() {
        21
    } else {
        20
    };
    encoder.array(array_len);
    SchemaVersion.encode(encoder);
    encoder.unsigned(sequence);
    tail.encode(encoder);
    checkpoint.encode(encoder);
    encoder.unsigned(retention_events);
    encoder.array(effects.len() as u64);
    for (key, (revision, fingerprint)) in effects {
        encoder.array(3);
        key.encode(encoder);
        revision.encode(encoder);
        fingerprint.encode(encoder);
    }
    encoder.array(kernel_replay.len() as u64);
    for entry in kernel_replay {
        entry.encode(encoder);
    }
    encoder.array(retention_objects.len() as u64);
    for obj in retention_objects {
        obj.encode(encoder);
    }
    encoder.array(retention_roots.len() as u64);
    for root in retention_roots {
        root.encode(encoder);
    }
    encoder.array(retention_deleting.len() as u64);
    for id in retention_deleting {
        id.encode(encoder);
    }
    work.encode_snapshot(encoder);
    user_setup.encode_snapshot(encoder);
    control_work.encode_snapshot(encoder);
    protection.encode_snapshot(encoder);
    custody.encode_snapshot(encoder);
    outbox.encode_snapshot(encoder);
    pairing.encode_snapshot(encoder);
    invitations.encode_snapshot(encoder);
    seal_cache.encode_snapshot(encoder);
    key_shards.encode_snapshot(encoder);
    if array_len >= 21 {
        write_grants.encode_snapshot(encoder);
    }
    if array_len == 22 {
        encoder.array(replay_segments.len() as u64);
        for digest in replay_segments {
            digest.encode(encoder);
        }
    }
}

impl WireValue for SessionSnapshotRef<'_> {
    fn encode(&self, encoder: &mut Encoder) {
        encode_snapshot_fields(
            encoder,
            self.sequence,
            self.tail,
            self.checkpoint,
            self.retention_events,
            self.effects,
            self.kernel_replay,
            &self.retention_objects,
            &self.retention_roots,
            &self.retention_deleting,
            self.work,
            self.user_setup,
            self.control_work,
            self.protection,
            self.custody,
            self.outbox,
            self.pairing,
            self.invitations,
            self.seal_cache,
            self.key_shards,
            self.write_grants,
            self.replay_segments,
        );
    }

    fn decode(_decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Err(DecodeError::UnsupportedProfile)
    }
}

impl WireValue for SessionSnapshotV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encode_snapshot_fields(
            encoder,
            self.sequence,
            self.tail,
            &self.checkpoint,
            self.retention_events,
            &self.effects,
            &self.kernel_replay,
            &self.retention_objects,
            &self.retention_roots,
            &self.retention_deleting,
            &self.work,
            &self.user_setup,
            &self.control_work,
            &self.protection,
            &self.custody,
            &self.outbox,
            &self.pairing,
            &self.invitations,
            &self.seal_cache,
            &self.key_shards,
            &self.write_grants,
            &self.replay_segments,
        );
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        if !matches!(len, 20..=22) {
            return Err(DecodeError::UnsupportedProfile);
        }
        SchemaVersion::decode(decoder)?;
        let sequence = decoder.unsigned()?;
        if sequence == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let tail = ObjectId::decode(decoder)?;
        let checkpoint = SessionCheckpoint::decode(decoder)?;
        let retention_events = decoder.unsigned()?;
        if retention_events != checkpoint.retention {
            return Err(DecodeError::InvalidValue);
        }
        let effects_len = decoder.bounded_array_len()?;
        let mut effects = BTreeMap::new();
        for _ in 0..effects_len {
            decoder.array(3)?;
            let key = LocalRecordId::decode(decoder)?;
            if effects
                .last_key_value()
                .is_some_and(|(last, _)| *last >= key)
            {
                return Err(DecodeError::NonCanonical);
            }
            effects.insert(
                key,
                (RecordRevision::decode(decoder)?, ObjectId::decode(decoder)?),
            );
        }
        let kernel_replay = decoder.decode_vec(KernelReplayEntry::decode)?;
        let retention_objects = decoder.decode_vec(ObjectDescriptor::decode)?;
        let retention_roots = decoder.decode_vec(ProtectionRoot::decode)?;
        let retention_deleting = decoder.decode_vec(ObjectId::decode)?;
        let work = WorkIndex::decode_snapshot(decoder)?;
        let user_setup = UserSetupState::decode_snapshot(decoder)?;
        let control_work = DomainControlWorkIndex::decode_snapshot(decoder)?;
        let protection = ProtectionIndex::decode_snapshot(decoder)?;
        let custody = CustodyIndex::decode_snapshot(decoder)?;
        let outbox = ManagementOutboxIndex::decode_snapshot(decoder)?;
        let pairing = PairingIndex::decode_snapshot(decoder)?;
        let invitations = InvitationIndex::decode_snapshot(decoder)?;
        let seal_cache = ResourceSealProofIndex::decode_snapshot(decoder)?;
        let key_shards = InstalledKeyShardIndex::decode_snapshot(decoder)?;
        let write_grants = if len >= 21 {
            let index = WriteResourceGrantIndex::decode_snapshot(decoder)?;
            if len == 21 && index.is_empty() {
                return Err(DecodeError::NonCanonical);
            }
            index
        } else {
            WriteResourceGrantIndex::default()
        };
        let replay_segments = if len == 22 {
            let segments = decoder.decode_vec(ObjectId::decode)?;
            if segments.is_empty() {
                return Err(DecodeError::NonCanonical);
            }
            segments
        } else {
            Vec::new()
        };
        Ok(Self {
            sequence,
            tail,
            checkpoint,
            retention_events,
            effects,
            kernel_replay,
            retention_objects,
            retention_roots,
            retention_deleting,
            work,
            user_setup,
            control_work,
            protection,
            custody,
            outbox,
            pairing,
            invitations,
            seal_cache,
            key_shards,
            write_grants,
            replay_segments,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRAFTED_GIANT_ARRAY_LENS: [u64; 3] = [u64::MAX, 1_000_000_000, (1_u64 << 32) + 1];

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn replay_segment_decode_rejects_giant_array_lengths_without_oom() {
        for declared_len in CRAFTED_GIANT_ARRAY_LENS {
            // Craft giant kernel_replay array length.
            let mut enc = Encoder::default();
            enc.array(5);
            SchemaVersion.encode(&mut enc);
            enc.unsigned(0);
            enc.unsigned(1);
            enc.array(declared_len);
            assert_eq!(
                SessionReplaySegmentV1::from_canonical_bytes(&enc.into_bytes()).err(),
                Some(DecodeError::Truncated)
            );

            // Craft giant effects array length after empty kernel_replay.
            let mut enc = Encoder::default();
            enc.array(5);
            SchemaVersion.encode(&mut enc);
            enc.unsigned(0);
            enc.unsigned(1);
            enc.array(0);
            enc.array(declared_len);
            assert_eq!(
                SessionReplaySegmentV1::from_canonical_bytes(&enc.into_bytes()).err(),
                Some(DecodeError::Truncated)
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn snapshot_decode_rejects_giant_replay_segments_length_without_oom() {
        let base = SessionSnapshotV1 {
            sequence: 1,
            tail: ObjectId::from_bytes([0x11; 32]),
            checkpoint: SessionCheckpoint::default(),
            retention_events: 0,
            effects: BTreeMap::new(),
            kernel_replay: Vec::new(),
            retention_objects: Vec::new(),
            retention_roots: Vec::new(),
            retention_deleting: Vec::new(),
            work: WorkIndex::default(),
            user_setup: UserSetupState::default(),
            control_work: DomainControlWorkIndex::default(),
            protection: ProtectionIndex::default(),
            custody: CustodyIndex::default(),
            outbox: ManagementOutboxIndex::default(),
            pairing: PairingIndex::default(),
            invitations: InvitationIndex::default(),
            seal_cache: ResourceSealProofIndex::default(),
            key_shards: InstalledKeyShardIndex::default(),
            write_grants: WriteResourceGrantIndex::default(),
            replay_segments: vec![ObjectId::from_bytes([0x22; 32])],
        };
        let encoded = base.to_canonical_bytes();
        // Tail encodes replay_segments: 1-byte array(1) header (0x81) + 34-byte ObjectId.
        assert_eq!(encoded[encoded.len() - 35], 0x81);
        let prefix = &encoded[..encoded.len() - 35];

        for declared_len in CRAFTED_GIANT_ARRAY_LENS {
            let mut tail = Encoder::default();
            tail.array(declared_len);
            let mut crafted = prefix.to_vec();
            crafted.extend_from_slice(&tail.into_bytes());
            assert_eq!(
                SessionSnapshotV1::from_canonical_bytes(&crafted).err(),
                Some(DecodeError::Truncated)
            );
        }
    }
}
