//! Pure deterministic local checkpoint & cold-record tiering types (`SchemaVersion = 1`).
//! Zero I/O, zero async, zero platform dependencies: persistence and AEAD sealing belong to
//! `node-substrate`.

use protocol_core::{
    AccessDomainId, BlobChunkId, DecodeError, Decoder, DeviceRef, DomainControlId, Encoder,
    ObjectId, RecordId, SchemaVersion, WireValue, domain_separated_hash,
};

use crate::causal::{
    LocalWorkEntry, MAX_RETAINED_REFS_PER_RECORD, ObjectGenesisV1, RefScope, RetentionRef,
    SignedRecordV1,
};
use crate::domain::DomainControlRecordV1;
use crate::identity::UserControlRecordV1;

const PURPOSE_COLD_RECORD_DIGEST: &[u8] = b"noosalt/cold-record-digest/v1";

pub const MAX_CHECKPOINT_USER_CONTROLS: usize = 65_536;
pub const MAX_CHECKPOINT_DOMAIN_CONTROLS: usize = 65_536;
pub const MAX_CHECKPOINT_OBJECTS: usize = 65_536;
pub const MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ: usize = 16_384;
pub const MAX_CHECKPOINT_LOCAL_WORKS: usize = 4_096;
pub const MAX_CHECKPOINT_HISTORY_CHUNKS: usize = 65_536;

/// Order-independent 256-bit fingerprint for a single cold-tiered `RecordId`.
pub fn cold_record_fingerprint(rid: RecordId) -> [u8; 32] {
    domain_separated_hash(PURPOSE_COLD_RECORD_DIGEST, &[rid.as_bytes()])
}

/// Commutative, associative, self-inverse XOR accumulator update for cold record digests.
pub fn xor_digest_in_place(acc: &mut [u8; 32], item: &[u8; 32]) {
    for i in 0..32 {
        acc[i] ^= item[i];
    }
}

/// Compact immutable metadata stored alongside each cold-tiered `SignedRecordV1` in `NS_COLD_RECORDS`,
/// enabling pure-sync parent validation without keeping evicted historical records in RAM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ColdRecordMeta {
    pub record_id: RecordId,
    pub scope: RefScope,
    pub causal_height: u64,
    pub author: DeviceRef,
    pub policy_phase: DomainControlId,
}

impl WireValue for ColdRecordMeta {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.record_id.encode(encoder);
        self.scope.encode(encoder);
        encoder.unsigned(self.causal_height);
        self.author.encode(encoder);
        self.policy_phase.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let record_id = RecordId::decode(decoder)?;
        let scope = RefScope::decode(decoder)?;
        let causal_height = decoder.unsigned()?;
        let author = DeviceRef::decode(decoder)?;
        let policy_phase = DomainControlId::decode(decoder)?;
        Ok(Self {
            record_id,
            scope,
            causal_height,
            author,
            policy_phase,
        })
    }
}

/// Checkpoint representation of a single `ObjectState` preserving hot tips, genesis bindings,
/// active retention references, and cold-record accounting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectCheckpointV1 {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub genesis: ObjectGenesisV1,
    pub genesis_record_ids: Vec<RecordId>,
    pub hot_records: Vec<SignedRecordV1>,
    pub tips: Vec<RecordId>,
    pub causal_heights: Vec<(RecordId, u64)>,
    pub active_refs: Vec<(RefScope, RecordId, Vec<RetentionRef>)>,
    pub cold_record_count: u64,
    pub cold_records_digest: [u8; 32],
}

impl WireValue for ObjectCheckpointV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(11);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.genesis.encode(encoder);

        encoder.array(self.genesis_record_ids.len() as u64);
        for gid in &self.genesis_record_ids {
            gid.encode(encoder);
        }

        encoder.array(self.hot_records.len() as u64);
        for rec in &self.hot_records {
            rec.encode(encoder);
        }

        encoder.array(self.tips.len() as u64);
        for tip in &self.tips {
            tip.encode(encoder);
        }

        encoder.array(self.causal_heights.len() as u64);
        for (rid, h) in &self.causal_heights {
            encoder.array(2);
            rid.encode(encoder);
            encoder.unsigned(*h);
        }

        encoder.array(self.active_refs.len() as u64);
        for (scope, rid, refs) in &self.active_refs {
            encoder.array(3);
            scope.encode(encoder);
            rid.encode(encoder);
            encoder.array(refs.len() as u64);
            for r in refs {
                r.encode(encoder);
            }
        }

        encoder.unsigned(self.cold_record_count);
        encoder.bytes(&self.cold_records_digest);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(11)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let object = ObjectId::decode(decoder)?;
        let genesis = ObjectGenesisV1::decode(decoder)?;

        let gid_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ)?;
        if gid_len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut genesis_record_ids = Vec::new();
        for _ in 0..gid_len {
            genesis_record_ids.push(RecordId::decode(decoder)?);
        }

        let hot_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ)?;
        if hot_len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut hot_records = Vec::new();
        for _ in 0..hot_len {
            hot_records.push(SignedRecordV1::decode(decoder)?);
        }

        let tips_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ)?;
        let mut tips = Vec::new();
        for _ in 0..tips_len {
            tips.push(RecordId::decode(decoder)?);
        }

        let heights_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ)?;
        let mut causal_heights = Vec::new();
        for _ in 0..heights_len {
            decoder.array(2)?;
            let rid = RecordId::decode(decoder)?;
            let h = decoder.unsigned()?;
            causal_heights.push((rid, h));
        }

        let refs_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ)?;
        let mut active_refs = Vec::new();
        for _ in 0..refs_len {
            decoder.array(3)?;
            let scope = RefScope::decode(decoder)?;
            let rid = RecordId::decode(decoder)?;
            let inner_len = decoder.bounded_array_len_max(MAX_RETAINED_REFS_PER_RECORD)?;
            let mut refs = Vec::new();
            for _ in 0..inner_len {
                refs.push(RetentionRef::decode(decoder)?);
            }
            active_refs.push((scope, rid, refs));
        }

        let cold_record_count = decoder.unsigned()?;
        let cold_records_digest: [u8; 32] = decoder.fixed_bytes()?;

        Ok(Self {
            domain,
            object,
            genesis,
            genesis_record_ids,
            hot_records,
            tips,
            causal_heights,
            active_refs,
            cold_record_count,
            cold_records_digest,
        })
    }
}

/// Authoritative deterministic snapshot of `Kernel` at `commit_seq`.
/// Control chains and hot records remain full signed/sealed wire artifacts so restoration
/// cryptographically re-verifies every trust anchor instead of trusting raw internal state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelCheckpointV1 {
    pub commit_seq: u64,
    pub users: Vec<UserControlRecordV1>,
    pub domains: Vec<DomainControlRecordV1>,
    pub objects: Vec<ObjectCheckpointV1>,
    pub local_works: Vec<LocalWorkEntry>,
    pub history_retained_chunks: Vec<BlobChunkId>,
}

pub(crate) const fn check_kernel_checkpoint_counts(
    users_len: usize,
    domains_len: usize,
    objects_len: usize,
    local_works_len: usize,
    history_chunks_len: usize,
) -> bool {
    users_len <= MAX_CHECKPOINT_USER_CONTROLS
        && domains_len <= MAX_CHECKPOINT_DOMAIN_CONTROLS
        && objects_len <= MAX_CHECKPOINT_OBJECTS
        && local_works_len <= MAX_CHECKPOINT_LOCAL_WORKS
        && history_chunks_len <= MAX_CHECKPOINT_HISTORY_CHUNKS
}

pub(crate) const fn check_object_checkpoint_counts(
    genesis_ids_len: usize,
    hot_records_len: usize,
    tips_len: usize,
    causal_heights_len: usize,
    active_refs_len: usize,
    max_inner_refs_len: usize,
) -> bool {
    genesis_ids_len >= 1
        && genesis_ids_len <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
        && hot_records_len >= 1
        && hot_records_len <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
        && tips_len <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
        && causal_heights_len <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
        && active_refs_len <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
        && max_inner_refs_len <= MAX_RETAINED_REFS_PER_RECORD
}

impl KernelCheckpointV1 {
    /// Returns `true` iff every collection in this checkpoint fits strictly within its canonical
    /// wire decoder limits (`MAX_CHECKPOINT_*` and `MAX_RETAINED_REFS_PER_RECORD`). Must be checked
    /// BEFORE sealing a checkpoint and truncating the WAL so a node can never brick itself on reboot.
    pub fn fits_decode_limits(&self) -> bool {
        if !check_kernel_checkpoint_counts(
            self.users.len(),
            self.domains.len(),
            self.objects.len(),
            self.local_works.len(),
            self.history_retained_chunks.len(),
        ) {
            return false;
        }
        for obj in &self.objects {
            let mut max_inner_refs = 0usize;
            for (_, _, refs) in &obj.active_refs {
                if refs.len() > max_inner_refs {
                    max_inner_refs = refs.len();
                }
            }
            if !check_object_checkpoint_counts(
                obj.genesis_record_ids.len(),
                obj.hot_records.len(),
                obj.tips.len(),
                obj.causal_heights.len(),
                obj.active_refs.len(),
                max_inner_refs,
            ) {
                return false;
            }
        }
        true
    }
}

impl WireValue for KernelCheckpointV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        encoder.unsigned(self.commit_seq);

        encoder.array(self.users.len() as u64);
        for uc in &self.users {
            uc.encode(encoder);
        }

        encoder.array(self.domains.len() as u64);
        for dc in &self.domains {
            dc.encode(encoder);
        }

        encoder.array(self.objects.len() as u64);
        for obj in &self.objects {
            obj.encode(encoder);
        }

        encoder.array(self.local_works.len() as u64);
        for lw in &self.local_works {
            lw.encode(encoder);
        }

        encoder.array(self.history_retained_chunks.len() as u64);
        for cid in &self.history_retained_chunks {
            cid.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let commit_seq = decoder.unsigned()?;

        let user_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_USER_CONTROLS)?;
        let mut users = Vec::new();
        for _ in 0..user_len {
            users.push(UserControlRecordV1::decode(decoder)?);
        }

        let dom_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_DOMAIN_CONTROLS)?;
        let mut domains = Vec::new();
        for _ in 0..dom_len {
            domains.push(DomainControlRecordV1::decode(decoder)?);
        }

        let obj_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_OBJECTS)?;
        let mut objects = Vec::new();
        for _ in 0..obj_len {
            objects.push(ObjectCheckpointV1::decode(decoder)?);
        }

        let lw_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_LOCAL_WORKS)?;
        let mut local_works = Vec::new();
        for _ in 0..lw_len {
            local_works.push(LocalWorkEntry::decode(decoder)?);
        }

        let hist_len = decoder.bounded_array_len_max(MAX_CHECKPOINT_HISTORY_CHUNKS)?;
        let mut history_retained_chunks = Vec::new();
        for _ in 0..hist_len {
            history_retained_chunks.push(BlobChunkId::decode(decoder)?);
        }

        Ok(Self {
            commit_seq,
            users,
            domains,
            objects,
            local_works,
            history_retained_chunks,
        })
    }
}
