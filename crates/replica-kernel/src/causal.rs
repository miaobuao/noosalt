//! L1 `CausalObject`, `SignedRecordV1` DAG, O(1) Self-Certified `SubkeyClaimV1`,
//! Strict `WritePolicy <-> RefScope` Bijection, Immutable `NO_COMPRESSION`,
//! Native Same-Scope Parent Supersession, 6-State Admission (`Kernel::accept_record`),
//! Domain-Agnostic `RetentionPin` (Fail-Closed Monotonic TTL), `ObjectLease`,
//! and Resumable Step-Bounded Conservative GC with Generation Verification
//!.

use std::collections::{BTreeMap, BTreeSet};

use protocol_core::{
    AccessDomainId, AeadBox, BlobChunkId, BlobCompressionV1, CanonicalSet, ContentHash,
    DecodeError, Decoder, DeviceRef, DomainControlId, Ed25519Signature, Encoder, GroupId, ObjectId,
    ObjectNonce, PhaseSecret, RecordId, SchemaVersion, StorageEpoch, SubkeyId, TypeId, UserId,
    WireValue, WriteGrantId, aead_decrypt, aead_encrypt, derive_content_hash, derive_object_id,
    derive_record_aad, derive_record_id, derive_record_sig_msg, derive_subkey_id, verify_ed25519,
};

use crate::blob::BlobRef;
use crate::domain::{DomainControlRecordV1, DomainState};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlRecordV1, UserControlState};

pub const MAX_INLINE_RECORD_BYTES: usize = 64 * 1024;
pub const MAX_RETAINED_REFS_PER_RECORD: usize = 64;
pub const MAX_MERGEABLE_PARENTS: u16 = 64;
pub const MAX_LOG_PARENTS: u8 = 8;

const PURPOSE_SIGNED_RECORD: &[u8] = b"noosalt/signed-record/v1";

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct ObjectFlags(pub u8);

impl ObjectFlags {
    pub const NONE: Self = Self(0);
    /// Maps to Plan 9 QTTMP / L4 `VfsNodeFlags::TMP`: excluded from automatic Custody archiving.
    pub const NO_ARCHIVE: Self = Self(0x04);
    /// Maps to L4 `VfsNodeFlags::NO_COMPRESS`: immutably forbids compressed Blob chunks on this object.
    pub const NO_COMPRESSION: Self = Self(0x08);

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

impl WireValue for ObjectFlags {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.unsigned()?;
        let bits = u8::try_from(raw).map_err(|_| DecodeError::InvalidValue)?;
        Ok(Self(bits))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaseWritePolicy {
    ManagersOnly,
    AuthorOnly,
    DomainEditors,
    Group(GroupId),
}

impl WireValue for BaseWritePolicy {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::ManagersOnly => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::AuthorOnly => {
                encoder.array(1);
                encoder.unsigned(1);
            }
            Self::DomainEditors => {
                encoder.array(1);
                encoder.unsigned(2);
            }
            Self::Group(group) => {
                encoder.array(2);
                encoder.unsigned(3);
                group.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(2)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 1) => Ok(Self::ManagersOnly),
            (1, 1) => Ok(Self::AuthorOnly),
            (2, 1) => Ok(Self::DomainEditors),
            (3, 2) => Ok(Self::Group(GroupId::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WritePolicy {
    /// Strict bijection: ALL records MUST have `subkey == None` (`RefScope::Object`).
    Direct(BaseWritePolicy),
    /// Strict bijection: Genesis MUST have `subkey == None` & `retained_refs == ∅`;
    /// all non-genesis records MUST have `subkey == Some(...)` (`RefScope::Subkey`).
    SubkeyAuthorOnly { base: BaseWritePolicy },
}

impl WireValue for WritePolicy {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Direct(base) => {
                encoder.unsigned(0);
                base.encode(encoder);
            }
            Self::SubkeyAuthorOnly { base } => {
                encoder.unsigned(1);
                base.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Direct(BaseWritePolicy::decode(decoder)?)),
            1 => Ok(Self::SubkeyAuthorOnly {
                base: BaseWritePolicy::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DagPolicy {
    Mergeable { max_parents_per_record: u16 },
    AuthorChained { max_parents: u8 },
}

impl DagPolicy {
    pub const fn max_parents(self) -> usize {
        match self {
            Self::Mergeable {
                max_parents_per_record,
            } => max_parents_per_record as usize,
            Self::AuthorChained { max_parents } => max_parents as usize,
        }
    }
}

impl WireValue for DagPolicy {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Mergeable {
                max_parents_per_record,
            } => {
                encoder.unsigned(0);
                encoder.unsigned(u64::from(*max_parents_per_record));
            }
            Self::AuthorChained { max_parents } => {
                encoder.unsigned(1);
                encoder.unsigned(u64::from(*max_parents));
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                let raw = decoder.unsigned()?;
                let cap = u16::try_from(raw).map_err(|_| DecodeError::InvalidValue)?;
                if cap == 0 || cap > MAX_MERGEABLE_PARENTS {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Mergeable {
                    max_parents_per_record: cap,
                })
            }
            1 => {
                let raw = decoder.unsigned()?;
                let cap = u8::try_from(raw).map_err(|_| DecodeError::InvalidValue)?;
                if cap == 0 || cap > MAX_LOG_PARENTS {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::AuthorChained { max_parents: cap })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SubkeyClaimV1 {
    pub owner_user: UserId,
    pub nonce: [u8; 32],
}

impl SubkeyClaimV1 {
    pub fn subkey_id(&self, domain: AccessDomainId, object: ObjectId) -> SubkeyId {
        derive_subkey_id(domain, object, self.owner_user, &self.nonce)
    }
}

impl WireValue for SubkeyClaimV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.owner_user.encode(encoder);
        encoder.bytes(&self.nonce);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            owner_user: UserId::decode(decoder)?,
            nonce: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectGenesisV1 {
    pub type_id: TypeId,
    pub write_policy: WritePolicy,
    pub dag_policy: DagPolicy,
    pub flags: ObjectFlags,
    pub creator_user: UserId,
    pub creation_nonce: [u8; 32],
    pub initial_content_root: Option<ContentHash>,
}

impl ObjectGenesisV1 {
    pub fn derive_object_id(&self, domain: AccessDomainId) -> ObjectId {
        let bytes = self.to_canonical_bytes();
        derive_object_id(domain, &bytes)
    }
}

impl WireValue for ObjectGenesisV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.type_id.encode(encoder);
        self.write_policy.encode(encoder);
        self.dag_policy.encode(encoder);
        self.flags.encode(encoder);
        self.creator_user.encode(encoder);
        encoder.bytes(&self.creation_nonce);
        encoder.option(self.initial_content_root.as_ref());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            type_id: TypeId::decode(decoder)?,
            write_policy: WritePolicy::decode(decoder)?,
            dag_policy: DagPolicy::decode(decoder)?,
            flags: ObjectFlags::decode(decoder)?,
            creator_user: UserId::decode(decoder)?,
            creation_nonce: decoder.fixed_bytes()?,
            initial_content_root: decoder.option()?,
        })
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RetentionRef {
    Object {
        domain: AccessDomainId,
        object: ObjectId,
    },
    Blob(BlobRef),
}

impl WireValue for RetentionRef {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Object { domain, object } => {
                encoder.array(3);
                encoder.unsigned(0);
                domain.encode(encoder);
                object.encode(encoder);
            }
            Self::Blob(blob) => {
                encoder.array(2);
                encoder.unsigned(1);
                blob.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Object {
                domain: AccessDomainId::decode(decoder)?,
                object: ObjectId::decode(decoder)?,
            }),
            (1, 2) => Ok(Self::Blob(BlobRef::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RefScope {
    Object,
    Subkey(SubkeyId),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordPayloadV1 {
    Inline(Vec<u8>),
    External(BlobRef),
}

impl RecordPayloadV1 {
    pub fn content_root(&self) -> ContentHash {
        derive_content_hash(&self.to_canonical_bytes())
    }

    pub fn validate(&self, domain: AccessDomainId) -> Result<(), KernelError> {
        match self {
            Self::Inline(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_INLINE_RECORD_BYTES {
                    return Err(KernelError::PayloadTooLarge);
                }
                Ok(())
            }
            Self::External(blob) => {
                if blob.domain != domain {
                    return Err(KernelError::CrossDomainBlobForbidden);
                }
                blob.validate()
            }
        }
    }
}

impl WireValue for RecordPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Inline(bytes) => {
                encoder.array(2);
                encoder.unsigned(0);
                encoder.bytes(bytes);
            }
            Self::External(blob) => {
                encoder.array(2);
                encoder.unsigned(1);
                blob.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Inline(
                decoder.bounded_bytes(MAX_INLINE_RECORD_BYTES)?,
            )),
            1 => Ok(Self::External(BlobRef::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordBodyV1 {
    Genesis {
        spec: ObjectGenesisV1,
        initial_payload: Option<RecordPayloadV1>,
    },
    Append {
        payload: RecordPayloadV1,
    },
}

impl WireValue for RecordBodyV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Genesis {
                spec,
                initial_payload,
            } => {
                encoder.array(3);
                encoder.unsigned(0);
                spec.encode(encoder);
                encoder.option(initial_payload.as_ref());
            }
            Self::Append { payload } => {
                encoder.array(2);
                encoder.unsigned(1);
                payload.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Genesis {
                spec: ObjectGenesisV1::decode(decoder)?,
                initial_payload: decoder.option()?,
            }),
            (1, 2) => Ok(Self::Append {
                payload: RecordPayloadV1::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordPlaintextV1 {
    pub storage_epoch: StorageEpoch,
    pub subkey: Option<SubkeyClaimV1>,
    pub content_root: ContentHash,
    pub body: RecordBodyV1,
    pub retained_refs: CanonicalSet<RetentionRef>,
}

impl WireValue for RecordPlaintextV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.storage_epoch.encode(encoder);
        encoder.option(self.subkey.as_ref());
        self.content_root.encode(encoder);
        self.body.encode(encoder);
        self.retained_refs.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            storage_epoch: StorageEpoch::decode(decoder)?,
            subkey: decoder.option()?,
            content_root: ContentHash::decode(decoder)?,
            body: RecordBodyV1::decode(decoder)?,
            retained_refs: CanonicalSet::decode_bounded(decoder, MAX_RETAINED_REFS_PER_RECORD)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordContextV1 {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub author: DeviceRef,
    pub policy_phase: DomainControlId,
    pub parents: CanonicalSet<RecordId>,
    pub write_grant: Option<WriteGrantId>,
}

impl WireValue for RecordContextV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.author.encode(encoder);
        self.policy_phase.encode(encoder);
        self.parents.encode(encoder);
        encoder.option(self.write_grant.as_ref());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            object: ObjectId::decode(decoder)?,
            author: DeviceRef::decode(decoder)?,
            policy_phase: DomainControlId::decode(decoder)?,
            parents: CanonicalSet::decode_bounded(decoder, usize::from(MAX_MERGEABLE_PARENTS))?,
            write_grant: decoder.option()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRecordV1 {
    pub context: RecordContextV1,
    pub ciphertext: AeadBox,
    pub signature: Ed25519Signature,
}

impl SignedRecordV1 {
    pub fn seal_and_sign(
        context: RecordContextV1,
        plaintext: &RecordPlaintextV1,
        phase_secret: &PhaseSecret,
        nonce: ObjectNonce,
        signer: &DeviceIdentity,
    ) -> Result<Self, KernelError> {
        let context_bytes = context.to_canonical_bytes();
        let aad = derive_record_aad(&context_bytes);
        let plain_bytes = plaintext.to_canonical_bytes();
        let ciphertext = aead_encrypt(phase_secret.as_key(), nonce, &aad, &plain_bytes)?;
        let ct_bytes = ciphertext.to_canonical_bytes();
        let sig_msg = derive_record_sig_msg(&context_bytes, &ct_bytes);
        let signature = signer.signing_key.sign(PURPOSE_SIGNED_RECORD, &sig_msg);
        Ok(Self {
            context,
            ciphertext,
            signature,
        })
    }

    pub fn record_id(&self) -> RecordId {
        derive_record_id(&self.to_canonical_bytes())
    }

    pub fn verify_outer_signature(&self) -> Result<(), KernelError> {
        let context_bytes = self.context.to_canonical_bytes();
        let ct_bytes = self.ciphertext.to_canonical_bytes();
        let sig_msg = derive_record_sig_msg(&context_bytes, &ct_bytes);
        verify_ed25519(
            self.context.author.device.as_bytes(),
            PURPOSE_SIGNED_RECORD,
            &sig_msg,
            &self.signature,
        )?;
        Ok(())
    }

    pub fn open_plaintext(
        &self,
        phase_secret: &PhaseSecret,
    ) -> Result<RecordPlaintextV1, KernelError> {
        let context_bytes = self.context.to_canonical_bytes();
        let aad = derive_record_aad(&context_bytes);
        let plain = aead_decrypt(phase_secret.as_key(), &self.ciphertext, &aad)?;
        let decoded = RecordPlaintextV1::from_canonical_bytes(&plain)?;
        Ok(decoded)
    }
}

impl WireValue for SignedRecordV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.context.encode(encoder);
        self.ciphertext.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            context: RecordContextV1::decode(decoder)?,
            ciphertext: AeadBox::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

/// Strictly separates locally-authored writes from remote inbound records in `Kernel::accept_record`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionOrigin {
    Local,
    Remote,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundState {
    ReceivedCiphertext,
    DurablyStaged,
    OuterAuthenticated,
    PendingDependency,
    DeterministicallyRejected,
    Admitted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalWorkEntry {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub reason: KernelError,
    pub record: SignedRecordV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcceptOutcome {
    Admitted {
        record_id: RecordId,
        scope: RefScope,
        superseded_parents: Vec<RecordId>,
        new_refs: Vec<RetentionRef>,
        is_genesis_idempotent_replay: bool,
    },
    PendingDependency {
        record_id: RecordId,
        missing_parents: Vec<RecordId>,
    },
    RoutedToLocalWork(Box<LocalWorkEntry>),
    DeterministicallyRejected(KernelError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectState {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub genesis: ObjectGenesisV1,
    pub genesis_record_ids: BTreeSet<RecordId>,
    pub admitted_records: BTreeMap<RecordId, (SignedRecordV1, RecordPlaintextV1, RefScope)>,
    pub tips: BTreeSet<RecordId>,
    pub causal_height: BTreeMap<RecordId, u64>,
    /// Native L1 Same-Scope active retained refs: `(scope, record_id) -> retained_refs`.
    pub active_refs: BTreeMap<(RefScope, RecordId), Vec<RetentionRef>>,
}

impl ObjectState {
    pub fn live_causal_refs(&self) -> BTreeSet<RetentionRef> {
        let mut out = BTreeSet::new();
        for refs in self.active_refs.values() {
            for r in refs {
                out.insert(r.clone());
            }
        }
        out
    }

    pub fn live_blob_chunks(&self) -> BTreeSet<BlobChunkId> {
        let mut out = BTreeSet::new();
        for r in self.live_causal_refs() {
            if let RetentionRef::Blob(blob) = r {
                for id in blob.chunk_ids() {
                    out.insert(id);
                }
            }
        }
        out
    }

    pub fn live_same_domain_objects(&self) -> BTreeSet<ObjectId> {
        let mut out = BTreeSet::new();
        for r in self.live_causal_refs() {
            if let RetentionRef::Object { domain, object } = r
                && domain == self.domain
            {
                out.insert(object);
            }
        }
        out
    }

    /// Deterministically rebuilds `tips`, `causal_height`, and `active_refs` from the remaining
    /// `admitted_records` in canonical topological order (used after evicting out-of-seal records, D6a).
    pub(crate) fn rebuild_derived_state(&mut self) {
        self.tips.clear();
        self.causal_height.clear();
        self.active_refs.clear();

        // Sort remaining records topologically (parents before children; tie-break by RecordId).
        let mut remaining: BTreeSet<RecordId> = self.admitted_records.keys().copied().collect();
        let mut ordered = Vec::with_capacity(remaining.len());
        while !remaining.is_empty() {
            let ready: Vec<RecordId> = remaining
                .iter()
                .copied()
                .filter(|rid| {
                    self.admitted_records.get(rid).is_some_and(|(rec, _, _)| {
                        rec.context.parents.iter().all(|p| !remaining.contains(p))
                    })
                })
                .collect();
            if ready.is_empty() {
                // Defensive break against malformed cycles (impossible in valid DAGs).
                ordered.extend(remaining.iter().copied());
                break;
            }
            for rid in ready {
                remaining.remove(&rid);
                ordered.push(rid);
            }
        }

        let mut canonical_genesis_refs_inserted = false;
        for rid in ordered {
            let Some((rec, pt, scope)) = self.admitted_records.get(&rid) else {
                continue;
            };
            let is_genesis = matches!(pt.body, RecordBodyV1::Genesis { .. });
            let same_domain_refs: Vec<RetentionRef> = pt
                .retained_refs
                .iter()
                .filter(|r| match r {
                    RetentionRef::Object { domain: d, .. } => *d == self.domain,
                    RetentionRef::Blob(b) => b.domain == self.domain,
                })
                .cloned()
                .collect();

            if is_genesis {
                self.causal_height.insert(rid, 0);
                self.tips.insert(rid);
                if !canonical_genesis_refs_inserted && !same_domain_refs.is_empty() {
                    self.active_refs
                        .insert((RefScope::Object, rid), same_domain_refs);
                    canonical_genesis_refs_inserted = true;
                }
            } else {
                let mut max_parent_height = 0u64;
                for &p in rec.context.parents.iter() {
                    self.tips.remove(&p);
                    if let Some(&h) = self.causal_height.get(&p) {
                        max_parent_height = max_parent_height.max(h);
                    }
                    if let Some((_, _, p_scope)) = self.admitted_records.get(&p)
                        && *p_scope == *scope
                    {
                        self.active_refs.remove(&(*scope, p));
                    }
                }
                if *scope == RefScope::Object {
                    for &gid in &self.genesis_record_ids {
                        self.active_refs.remove(&(RefScope::Object, gid));
                    }
                }
                if !same_domain_refs.is_empty() {
                    self.active_refs.insert((*scope, rid), same_domain_refs);
                }
                self.tips.insert(rid);
                self.causal_height
                    .insert(rid, max_parent_height.saturating_add(1));
            }
        }
    }
}

/// Domain-agnostic persistent retention pin with Fail-Closed Monotonic Clock TTL (P0-3 + P1-4.2).
/// Immune to wall-clock forward/backward jumps and never trusts wall-clock across crash/reboot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionPin {
    pub pin_id: RecordId,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    pub remaining_ttl_ms: u64,
    pub checkpoint_boot_epoch: u64,
    pub checkpoint_mono_ms: u64,
}

impl RetentionPin {
    /// Returns remaining protected duration in ms at `(current_boot_epoch, current_mono_ms)`.
    /// Fail-closed across crashes (`current_boot_epoch != checkpoint_boot_epoch`): preserves full
    /// persisted `remaining_ttl_ms` until re-anchored and elapsed monotonically in the new boot.
    pub fn remaining_at(&self, current_boot_epoch: u64, current_mono_ms: u64) -> u64 {
        if self.remaining_ttl_ms == 0 {
            return 0;
        }
        if current_boot_epoch != self.checkpoint_boot_epoch {
            return self.remaining_ttl_ms;
        }
        let elapsed = current_mono_ms.saturating_sub(self.checkpoint_mono_ms);
        self.remaining_ttl_ms.saturating_sub(elapsed)
    }

    pub fn is_active(&self, current_boot_epoch: u64, current_mono_ms: u64) -> bool {
        self.remaining_at(current_boot_epoch, current_mono_ms) > 0
    }

    pub fn reanchor(&mut self, boot_epoch: u64, mono_ms: u64) {
        self.remaining_ttl_ms = self.remaining_at(boot_epoch, mono_ms);
        self.checkpoint_boot_epoch = boot_epoch;
        self.checkpoint_mono_ms = mono_ms;
    }
}

/// Runtime non-persistent lease protecting chunks and objects across `commit_blob_write -> admit_record`,
/// `create_object -> link_child_in_dir`, and active streaming reads (P0-1).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LeaseId(pub u64);

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObjectLease {
    pub objects: BTreeSet<(AccessDomainId, ObjectId)>,
    pub chunks: BTreeSet<BlobChunkId>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GcMarkCheckpoint {
    pub start_generation: u64,
    pub worklist: Vec<(AccessDomainId, ObjectId)>,
    pub visited_objects: BTreeSet<(AccessDomainId, ObjectId)>,
    pub visited_chunks: BTreeSet<BlobChunkId>,
    pub initialized: bool,
    pub completed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GcStepOutcome {
    BudgetPaused {
        visited: usize,
    },
    ConservativeAbortPendingDeps,
    Complete {
        reclaimable: Vec<BlobChunkId>,
        verified_generation: u64,
    },
}

/// Pure checks extracted for reuse by `Kernel::accept_record` and Kani proofs.
/// Pure RBAC decision predicate for `BaseWritePolicy`.
/// Shared directly between production admission / `EditDelta` checks and Kani symbolic verification.
pub const fn evaluate_base_write_policy(
    role: crate::domain::Role,
    policy: BaseWritePolicy,
    is_creator: bool,
    in_group: bool,
) -> bool {
    if !role.can_edit() {
        return false;
    }
    match policy {
        BaseWritePolicy::ManagersOnly => role.is_manager_or_owner(),
        BaseWritePolicy::AuthorOnly => is_creator || role.is_manager_or_owner(),
        BaseWritePolicy::DomainEditors => true,
        BaseWritePolicy::Group(_) => role.is_manager_or_owner() || in_group,
    }
}

/// Pure monotonic TTL merge law for `RetentionPin` upserts:
/// NEVER truncates an active pin's remaining monotonic TTL.
pub const fn merge_retention_pin_ttl(existing_remaining_ms: u64, incoming_ttl_ms: u64) -> u64 {
    if existing_remaining_ms > 0 && existing_remaining_ms > incoming_ttl_ms {
        existing_remaining_ms
    } else {
        incoming_ttl_ms
    }
}

pub fn validate_external_payload_retention(
    payload: Option<&RecordPayloadV1>,
    retained_refs: &CanonicalSet<RetentionRef>,
) -> Result<(), KernelError> {
    if let Some(RecordPayloadV1::External(blob)) = payload
        && !retained_refs
            .iter()
            .any(|r| matches!(r, RetentionRef::Blob(b) if b == blob))
    {
        return Err(KernelError::MissingPayloadRetentionRef);
    }
    Ok(())
}

pub fn validate_no_compression_flag(
    flags: ObjectFlags,
    payload: Option<&RecordPayloadV1>,
    retained_refs: &CanonicalSet<RetentionRef>,
) -> Result<(), KernelError> {
    if !flags.contains(ObjectFlags::NO_COMPRESSION) {
        return Ok(());
    }
    if let Some(RecordPayloadV1::External(blob)) = payload
        && blob
            .chunks
            .iter()
            .any(|c| c.compression != BlobCompressionV1::None)
    {
        return Err(KernelError::CompressionForbiddenForObject);
    }
    for r in retained_refs.iter() {
        if let RetentionRef::Blob(blob) = r
            && blob
                .chunks
                .iter()
                .any(|c| c.compression != BlobCompressionV1::None)
        {
            return Err(KernelError::CompressionForbiddenForObject);
        }
    }
    Ok(())
}

/// 100% pure synchronous L1 Security Kernel.
#[derive(Clone, Default)]
pub struct Kernel {
    pub users: BTreeMap<UserId, UserControlState>,
    pub domains: BTreeMap<AccessDomainId, DomainState>,
    pub phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
    pub objects: BTreeMap<(AccessDomainId, ObjectId), ObjectState>,
    pub record_states: BTreeMap<RecordId, InboundState>,
    /// Tracks `(domain, policy_phase)` for live `PendingDependency` records so sealing a phase
    /// prunes obsolete pending entries and prevents permanent GC paralysis (P1-2).
    pub pending_dep_meta: BTreeMap<RecordId, (AccessDomainId, DomainControlId)>,
    pub local_works: Vec<LocalWorkEntry>,
    pub retention_pins: BTreeMap<RecordId, RetentionPin>,
    pub history_retained_chunks: BTreeSet<BlobChunkId>,
    pub object_leases: BTreeMap<LeaseId, ObjectLease>,
    pub next_lease_id: u64,
    /// Monotonic generation bumped on ANY addition/mutation to retention roots (P0-1).
    pub retention_root_generation: u64,
    pub gc_checkpoint: GcMarkCheckpoint,
}

impl Kernel {
    fn bump_retention_gen(&mut self) -> u64 {
        self.retention_root_generation = self.retention_root_generation.saturating_add(1);
        self.retention_root_generation
    }

    pub fn apply_user_control(&mut self, record: UserControlRecordV1) -> Result<(), KernelError> {
        self.users.entry(record.user).or_default().apply(record)
    }

    /// Write-once registration of `(domain, phase) -> PhaseSecret`.
    /// Requires `phase` to exist in `domain`'s control chain, and verifies `phase_secret_commit`
    /// when committed in the Owner-signed `DomainControlRecordV1` (prevents Sync/Drop poisoning!).
    /// Idempotent for identical secret; rejects overwriting an existing phase secret with a different key.
    pub fn register_phase_secret(
        &mut self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) -> Result<(), KernelError> {
        let dom = self
            .domains
            .get(&domain)
            .ok_or(KernelError::UnknownDomain)?;
        let &ctrl_idx = dom
            .seq_by_control
            .get(&phase)
            .ok_or(KernelError::InvalidControlChain)?;
        if let Some(expected_commit) = dom
            .control_records
            .get(ctrl_idx)
            .and_then(|c| c.phase_secret_commit)
            && protocol_core::derive_phase_secret_commit(domain, &secret) != expected_commit
        {
            return Err(KernelError::Unauthorized);
        }
        if let Some(existing) = self.phase_secrets.get(&(domain, phase)) {
            if existing.as_key() == secret.as_key() {
                return Ok(());
            }
            return Err(KernelError::Unauthorized);
        }
        self.phase_secrets.insert((domain, phase), secret);
        Ok(())
    }

    pub fn apply_domain_control(
        &mut self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, KernelError> {
        let domain_id = record.domain;
        let cid = if let Some(existing) = self.domains.get(&domain_id).cloned() {
            let parent = existing
                .genesis
                .parent_domain
                .and_then(|pid| self.domains.get(&pid))
                .cloned();
            let mut updated = existing;
            let cid = updated.apply_control(record, &self.users, parent.as_ref())?;
            self.domains.insert(domain_id, updated);
            self.reconcile_sealed_objects(domain_id);
            self.refresh_child_freeze_states(domain_id);
            cid
        } else {
            let parent_id = match &record.op {
                crate::domain::DomainControlOp::Genesis { spec, .. } => spec.parent_domain,
                _ => return Err(KernelError::UnknownDomain),
            };
            let parent = parent_id.and_then(|pid| self.domains.get(&pid)).cloned();
            let state = DomainState::from_genesis(record, &self.users, parent.as_ref())?;
            let cid = state.head;
            self.domains.insert(domain_id, state);
            cid
        };
        self.bump_retention_gen();
        Ok(cid)
    }

    /// Order-independent seal reconciliation (D6a): whenever a `DomainControlRecordV1` seals
    /// one or more historical phases, evict any already-admitted records in those phases that
    /// are NOT covered by the authoritative `HistorySeal` (plus their causal descendants) and
    /// rebuild derived tips/heights/refs deterministically.
    fn reconcile_sealed_objects(&mut self, domain_id: AccessDomainId) {
        let Some(sealed_phases) = self
            .domains
            .get(&domain_id)
            .map(|d| d.sealed_phases.clone())
        else {
            return;
        };
        if sealed_phases.is_empty() {
            return;
        }
        let mut empty_objects = Vec::new();
        for (&(d, obj_id), obj) in &mut self.objects {
            if d != domain_id {
                continue;
            }
            let mut evicted: BTreeSet<RecordId> = BTreeSet::new();
            for (&rid, (rec, _, _)) in &obj.admitted_records {
                if let Some(allowed) = sealed_phases.get(&rec.context.policy_phase)
                    && !allowed.contains(&rid)
                {
                    evicted.insert(rid);
                }
            }
            if evicted.is_empty() {
                continue;
            }
            // Transitively evict any causal descendant depending on an evicted parent.
            loop {
                let mut newly_evicted = Vec::new();
                for (&rid, (rec, _, _)) in &obj.admitted_records {
                    if !evicted.contains(&rid)
                        && rec.context.parents.iter().any(|p| evicted.contains(p))
                    {
                        newly_evicted.push(rid);
                    }
                }
                if newly_evicted.is_empty() {
                    break;
                }
                evicted.extend(newly_evicted);
            }
            for rid in &evicted {
                obj.admitted_records.remove(rid);
                obj.genesis_record_ids.remove(rid);
                self.record_states
                    .insert(*rid, InboundState::DeterministicallyRejected);
            }
            if obj.genesis_record_ids.is_empty() || obj.admitted_records.is_empty() {
                empty_objects.push((d, obj_id));
            } else {
                obj.rebuild_derived_state();
            }
        }
        for key in empty_objects {
            self.objects.remove(&key);
        }
        // P1-2: Prune stale `PendingDependency` entries whose phase is now sealed so they never
        // permanently paralyze node-wide conservative GC.
        let mut resolved_pending = Vec::new();
        for (&rid, &(d, phase)) in &self.pending_dep_meta {
            if d == domain_id
                && let Some(allowed) = sealed_phases.get(&phase)
            {
                resolved_pending.push((rid, allowed.contains(&rid)));
            }
        }
        for (rid, is_allowed) in resolved_pending {
            self.pending_dep_meta.remove(&rid);
            if self.record_states.get(&rid) == Some(&InboundState::PendingDependency) {
                if is_allowed {
                    self.record_states.remove(&rid);
                } else {
                    self.record_states
                        .insert(rid, InboundState::DeterministicallyRejected);
                }
            }
        }
    }

    fn refresh_child_freeze_states(&mut self, updated_parent_id: AccessDomainId) {
        let Some(parent_snap) = self.domains.get(&updated_parent_id).cloned() else {
            return;
        };
        for state in self.domains.values_mut() {
            if state.genesis.parent_domain == Some(updated_parent_id) {
                state.evaluate_parent_freeze(Some(&parent_snap));
            }
        }
    }

    pub fn is_publish_blocked_by_barrier(&self, domain_id: AccessDomainId) -> bool {
        let Some(dom) = self.domains.get(&domain_id) else {
            return true;
        };
        let parent = dom
            .genesis
            .parent_domain
            .and_then(|pid| self.domains.get(&pid));
        dom.frozen || dom.has_unrotated_parent_revocation(parent)
    }

    /// Returns all currently admitted record IDs for `(domain, phase)`, used to populate
    /// explicit `HistorySeal` sets when closing a phase.
    pub fn admitted_records_in_phase(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> CanonicalSet<RecordId> {
        let mut ids = Vec::new();
        for ((d, _), obj) in &self.objects {
            if *d != domain {
                continue;
            }
            for (&rid, (signed, _, _)) in &obj.admitted_records {
                if signed.context.policy_phase == phase {
                    ids.push(rid);
                }
            }
        }
        CanonicalSet::new(ids)
    }

    /// Returns all currently admitted record IDs across EVERY unsealed phase in `domain`
    /// up to `up_to_control` (inclusive), sorted and deduplicated, for S2/D3 sealing.
    pub fn admitted_records_in_unsealed_phases(
        &self,
        domain: AccessDomainId,
        up_to_control: Option<DomainControlId>,
    ) -> Vec<RecordId> {
        let Some(dom) = self.domains.get(&domain) else {
            return Vec::new();
        };
        let max_seq = up_to_control
            .and_then(|cid| dom.seq_by_control.get(&cid).copied())
            .unwrap_or_else(|| dom.control_records.len().saturating_sub(1));
        let mut ids = Vec::new();
        for ((d, _), obj) in &self.objects {
            if *d != domain {
                continue;
            }
            for (&rid, (signed, _, _)) in &obj.admitted_records {
                let p = signed.context.policy_phase;
                if dom.sealed_phases.contains_key(&p) {
                    continue;
                }
                if dom
                    .seq_by_control
                    .get(&p)
                    .is_some_and(|&seq| seq <= max_seq)
                {
                    ids.push(rid);
                }
            }
        }
        ids.sort();
        ids.dedup();
        ids
    }

    fn check_base_write_policy(
        domain: &DomainState,
        phase: DomainControlId,
        parent: Option<&DomainState>,
        policy: BaseWritePolicy,
        author: UserId,
        creator: UserId,
    ) -> bool {
        let Some(role) = domain.effective_role_at_phase(author, phase, parent) else {
            return false;
        };
        let in_group = match policy {
            BaseWritePolicy::Group(g) => {
                let groups_at_phase = domain
                    .groups_by_control
                    .get(&phase)
                    .unwrap_or(&domain.groups);
                groups_at_phase
                    .get(&g)
                    .is_some_and(|members| members.contains(&author))
            }
            BaseWritePolicy::ManagersOnly
            | BaseWritePolicy::AuthorOnly
            | BaseWritePolicy::DomainEditors => false,
        };
        evaluate_base_write_policy(role, policy, author == creator, in_group)
    }

    /// Evaluates whether `user` is currently authorized to emit live edits (`EphemeralClass::EditDelta`)
    /// targeting `(domain, object)` under the domain's active phase, freeze/parent-block barriers,
    /// active `WriteGrant`s, and the object's immutable Genesis `WritePolicy`.
    pub fn can_user_edit_object(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        user: UserId,
    ) -> bool {
        let Some(dom) = self.domains.get(&domain) else {
            return false;
        };
        let parent = dom
            .genesis
            .parent_domain
            .and_then(|pid| self.domains.get(&pid));
        if dom.frozen || dom.has_unrotated_parent_revocation(parent) {
            return false;
        }
        let Some(role) = dom.effective_role(user, parent) else {
            return false;
        };
        if !role.can_edit() {
            return false;
        }
        let Some(obj) = self.objects.get(&(domain, object)) else {
            return false;
        };
        let genesis = &obj.genesis;
        if dom
            .write_grants
            .values()
            .any(|g| g.object == object && g.grantee == user)
        {
            return true;
        }
        let base_policy = match genesis.write_policy {
            WritePolicy::Direct(base) | WritePolicy::SubkeyAuthorOnly { base } => base,
        };
        Self::check_base_write_policy(
            dom,
            dom.head,
            parent,
            base_policy,
            user,
            genesis.creator_user,
        )
    }

    /// Unique semantic admission entry (`Kernel::accept_record`, §3.2.5 & Stage 2A.5).
    pub fn accept_record(
        &mut self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
    ) -> AcceptOutcome {
        let record_id = record.record_id();
        if self.record_states.get(&record_id) == Some(&InboundState::Admitted) {
            let scope = self
                .objects
                .get(&(record.context.domain, record.context.object))
                .and_then(|o| o.admitted_records.get(&record_id))
                .map_or(RefScope::Object, |(_, _, s)| *s);
            return AcceptOutcome::Admitted {
                record_id,
                scope,
                superseded_parents: Vec::new(),
                new_refs: Vec::new(),
                is_genesis_idempotent_replay: false,
            };
        }

        // 1. Outer signature + user existence check
        if let Err(err) = record.verify_outer_signature() {
            self.record_states
                .insert(record_id, InboundState::DeterministicallyRejected);
            return AcceptOutcome::DeterministicallyRejected(err);
        }
        let Some(user_state) = self.users.get(&record.context.author.user).cloned() else {
            self.record_states
                .insert(record_id, InboundState::DeterministicallyRejected);
            return AcceptOutcome::DeterministicallyRejected(KernelError::UnknownUser);
        };

        let Some(domain) = self.domains.get(&record.context.domain).cloned() else {
            // Do NOT pollute `record_states` for unknown domains (prevents cross-domain GC paralysis);
            // L3 stages out-of-order records in its bounded durable PendingDependency queue.
            return AcceptOutcome::PendingDependency {
                record_id,
                missing_parents: Vec::new(),
            };
        };
        let parent_domain = domain
            .genesis
            .parent_domain
            .and_then(|pid| self.domains.get(&pid))
            .cloned();

        // Ensure referenced policy_phase exists in domain control history (else PendingDependency for control backfill).
        // P1-2: Never let a non-member of `domain` poison `record_states` with an unresolvable `PendingDependency`!
        if !domain
            .members_by_control
            .contains_key(&record.context.policy_phase)
        {
            let author_known_in_domain = domain
                .members_by_control
                .values()
                .any(|m| m.contains_key(&record.context.author.user));
            if author_known_in_domain {
                self.record_states
                    .insert(record_id, InboundState::PendingDependency);
                self.pending_dep_meta.insert(
                    record_id,
                    (record.context.domain, record.context.policy_phase),
                );
            }
            return AcceptOutcome::PendingDependency {
                record_id,
                missing_parents: Vec::new(),
            };
        }

        // 2. Explicit `HistorySeal` & Frozen / Pre-Rotation Barrier adjudication (separated by Local vs Remote!)
        // D6b: Check `HistorySeal` BEFORE `is_device_active` so legitimately sealed historical
        // records remain replayable even after the author's old device was retired; unsealed
        // writes still strictly require a currently active device!
        let sealed_entry = domain.sealed_phases.get(&record.context.policy_phase);
        if let Some(allowed_set) = sealed_entry {
            if !allowed_set.contains(&record_id) {
                match origin {
                    AdmissionOrigin::Local => {
                        let entry = LocalWorkEntry {
                            domain: record.context.domain,
                            object: record.context.object,
                            reason: KernelError::ClosedPhase,
                            record,
                        };
                        self.local_works.push(entry.clone());
                        self.bump_retention_gen();
                        return AcceptOutcome::RoutedToLocalWork(Box::new(entry));
                    }
                    AdmissionOrigin::Remote => {
                        self.pending_dep_meta.remove(&record_id);
                        self.record_states
                            .insert(record_id, InboundState::DeterministicallyRejected);
                        return AcceptOutcome::DeterministicallyRejected(KernelError::ClosedPhase);
                    }
                }
            }
            if !user_state.was_device_ever_authorized(record.context.author.device) {
                self.pending_dep_meta.remove(&record_id);
                self.record_states
                    .insert(record_id, InboundState::DeterministicallyRejected);
                return AcceptOutcome::DeterministicallyRejected(KernelError::DeviceRetired);
            }
            // Record IS covered by `HistorySeal` from an ever-authorized device: allow historical catchup!
        } else {
            if !user_state.is_device_active(record.context.author.device) {
                self.pending_dep_meta.remove(&record_id);
                self.record_states
                    .insert(record_id, InboundState::DeterministicallyRejected);
                return AcceptOutcome::DeterministicallyRejected(KernelError::DeviceRetired);
            }
            // Phase is NOT sealed yet -> enforce fail-closed Frozen / pre-rotation barrier!
            let barrier_reason = if domain.frozen {
                Some(KernelError::DomainFrozen)
            } else if domain.has_unrotated_parent_revocation(parent_domain.as_ref()) {
                Some(KernelError::PreRotationBarrierActive)
            } else {
                None
            };
            if let Some(reason) = barrier_reason {
                match origin {
                    AdmissionOrigin::Local => {
                        let entry = LocalWorkEntry {
                            domain: record.context.domain,
                            object: record.context.object,
                            reason,
                            record,
                        };
                        self.local_works.push(entry.clone());
                        self.bump_retention_gen();
                        return AcceptOutcome::RoutedToLocalWork(Box::new(entry));
                    }
                    AdmissionOrigin::Remote => {
                        // First reject obviously unauthorized writers at this phase immediately.
                        if domain
                            .effective_role_at_phase(
                                record.context.author.user,
                                record.context.policy_phase,
                                parent_domain.as_ref(),
                            )
                            .is_none()
                        {
                            self.record_states
                                .insert(record_id, InboundState::DeterministicallyRejected);
                            return AcceptOutcome::DeterministicallyRejected(
                                KernelError::Unauthorized,
                            );
                        }
                        // Hold remote unsealed tainted record in PendingDependency until rotation/HistorySeal decides!
                        self.record_states
                            .insert(record_id, InboundState::PendingDependency);
                        self.pending_dep_meta.insert(
                            record_id,
                            (record.context.domain, record.context.policy_phase),
                        );
                        return AcceptOutcome::PendingDependency {
                            record_id,
                            missing_parents: Vec::new(),
                        };
                    }
                }
            }
        }

        let Some(phase_secret) = self
            .phase_secrets
            .get(&(record.context.domain, record.context.policy_phase))
        else {
            if domain
                .effective_role_at_phase(
                    record.context.author.user,
                    record.context.policy_phase,
                    parent_domain.as_ref(),
                )
                .is_some()
            {
                self.record_states
                    .insert(record_id, InboundState::PendingDependency);
                self.pending_dep_meta.insert(
                    record_id,
                    (record.context.domain, record.context.policy_phase),
                );
            }
            return AcceptOutcome::PendingDependency {
                record_id,
                missing_parents: Vec::new(),
            };
        };

        let plaintext = match record.open_plaintext(phase_secret) {
            Ok(pt) => pt,
            Err(err) => {
                self.pending_dep_meta.remove(&record_id);
                self.record_states
                    .insert(record_id, InboundState::DeterministicallyRejected);
                return AcceptOutcome::DeterministicallyRejected(err);
            }
        };
        // Clear any prior PendingDependency metadata; re-inserted below only if parked again.
        self.pending_dep_meta.remove(&record_id);

        if plaintext.retained_refs.len() > MAX_RETAINED_REFS_PER_RECORD {
            self.pending_dep_meta.remove(&record_id);
            self.record_states
                .insert(record_id, InboundState::DeterministicallyRejected);
            return AcceptOutcome::DeterministicallyRejected(
                KernelError::RetainedRefsLimitExceeded,
            );
        }

        // P1-3: Evaluate WriteGrant against the per-phase snapshot for order-independent replay!
        let grants_at_phase = domain
            .write_grants_by_control
            .get(&record.context.policy_phase)
            .unwrap_or(&domain.write_grants);
        let has_valid_grant = record.context.write_grant.is_some_and(|gid| {
            grants_at_phase.get(&gid).is_some_and(|g| {
                g.object == record.context.object && g.grantee == record.context.author.user
            })
        });

        let obj_key = (record.context.domain, record.context.object);
        let phase = record.context.policy_phase;

        match &plaintext.body {
            RecordBodyV1::Genesis {
                spec,
                initial_payload,
            } => {
                if !record.context.parents.is_empty() {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::InvalidBodyForParents,
                    );
                }
                // P0-2: Genesis MUST always have `subkey == None` (`RefScope::Object`).
                if plaintext.subkey.is_some() {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(KernelError::SubkeyForbidden);
                }
                // P0-2: SubkeyAuthorOnly objects MUST NOT smuggle un-supersedeable refs in Genesis!
                if matches!(spec.write_policy, WritePolicy::SubkeyAuthorOnly { .. })
                    && (!plaintext.retained_refs.is_empty()
                        || matches!(initial_payload, Some(RecordPayloadV1::External(_))))
                {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::SubkeyGenesisRefsForbidden,
                    );
                }
                // Immutable ObjectId derivation check (Assertion #2).
                if spec.derive_object_id(record.context.domain) != record.context.object
                    || spec.creator_user != record.context.author.user
                {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::InvalidGenesisBinding,
                    );
                }
                if let Some(payload) = initial_payload {
                    if let Err(err) = payload.validate(record.context.domain) {
                        self.record_states
                            .insert(record_id, InboundState::DeterministicallyRejected);
                        return AcceptOutcome::DeterministicallyRejected(err);
                    }
                    let root = payload.content_root();
                    if spec.initial_content_root != Some(root) || plaintext.content_root != root {
                        self.record_states
                            .insert(record_id, InboundState::DeterministicallyRejected);
                        return AcceptOutcome::DeterministicallyRejected(
                            KernelError::ContentRootMismatch,
                        );
                    }
                } else if spec.initial_content_root.is_some() {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::ContentRootMismatch,
                    );
                }
                // P1-4.1: External(blob) MUST appear in `retained_refs`.
                if let Err(err) = validate_external_payload_retention(
                    initial_payload.as_ref(),
                    &plaintext.retained_refs,
                ) {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(err);
                }
                // P1-4.3: Immutable `NO_COMPRESSION` check.
                if let Err(err) = validate_no_compression_flag(
                    spec.flags,
                    initial_payload.as_ref(),
                    &plaintext.retained_refs,
                ) {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(err);
                }

                // EffectiveAuth check at this record's `policy_phase` and locked `parent_control_anchor`.
                let Some(author_role) = domain.effective_role_at_phase(
                    record.context.author.user,
                    phase,
                    parent_domain.as_ref(),
                ) else {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized);
                };
                if !author_role.can_edit() && !has_valid_grant {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized);
                }

                // Genesis idempotence (Assertion #14): never resurrect initial retained_refs!
                if let Some(existing) = self.objects.get_mut(&obj_key) {
                    existing.genesis_record_ids.insert(record_id);
                    existing
                        .admitted_records
                        .insert(record_id, (record, plaintext, RefScope::Object));
                    existing.causal_height.insert(record_id, 0);
                    self.record_states.insert(record_id, InboundState::Admitted);
                    return AcceptOutcome::Admitted {
                        record_id,
                        scope: RefScope::Object,
                        superseded_parents: Vec::new(),
                        new_refs: Vec::new(),
                        is_genesis_idempotent_replay: true,
                    };
                }

                let same_domain_refs: Vec<RetentionRef> = plaintext
                    .retained_refs
                    .iter()
                    .filter(|r| match r {
                        RetentionRef::Object { domain: d, .. } => *d == record.context.domain,
                        RetentionRef::Blob(b) => b.domain == record.context.domain,
                    })
                    .cloned()
                    .collect();

                let mut active_refs = BTreeMap::new();
                if !same_domain_refs.is_empty() {
                    active_refs.insert((RefScope::Object, record_id), same_domain_refs.clone());
                }
                let mut admitted_records = BTreeMap::new();
                admitted_records.insert(record_id, (record, plaintext.clone(), RefScope::Object));
                let mut genesis_record_ids = BTreeSet::new();
                genesis_record_ids.insert(record_id);
                let mut tips = BTreeSet::new();
                tips.insert(record_id);
                let mut causal_height = BTreeMap::new();
                causal_height.insert(record_id, 0);

                self.objects.insert(
                    obj_key,
                    ObjectState {
                        domain: obj_key.0,
                        object: obj_key.1,
                        genesis: spec.clone(),
                        genesis_record_ids,
                        admitted_records,
                        tips,
                        causal_height,
                        active_refs,
                    },
                );
                self.record_states.insert(record_id, InboundState::Admitted);
                self.bump_retention_gen();
                AcceptOutcome::Admitted {
                    record_id,
                    scope: RefScope::Object,
                    superseded_parents: Vec::new(),
                    new_refs: same_domain_refs,
                    is_genesis_idempotent_replay: false,
                }
            }
            RecordBodyV1::Append { payload } => {
                if record.context.parents.is_empty() {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::InvalidBodyForParents,
                    );
                }
                if let Err(err) = payload.validate(record.context.domain) {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(err);
                }
                if payload.content_root() != plaintext.content_root {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::ContentRootMismatch,
                    );
                }
                // P1-4.1: External(blob) MUST appear in `retained_refs`.
                if let Err(err) =
                    validate_external_payload_retention(Some(payload), &plaintext.retained_refs)
                {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(err);
                }

                let Some(obj) = self.objects.get(&obj_key) else {
                    self.record_states
                        .insert(record_id, InboundState::PendingDependency);
                    self.pending_dep_meta.insert(
                        record_id,
                        (record.context.domain, record.context.policy_phase),
                    );
                    return AcceptOutcome::PendingDependency {
                        record_id,
                        missing_parents: record.context.parents.as_slice().to_vec(),
                    };
                };

                // P1-4.3: Immutable `NO_COMPRESSION` enforcement on every Append!
                if let Err(err) = validate_no_compression_flag(
                    obj.genesis.flags,
                    Some(payload),
                    &plaintext.retained_refs,
                ) {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(err);
                }

                if record.context.parents.len() > obj.genesis.dag_policy.max_parents() {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::InvalidParentCount,
                    );
                }

                // INV-20 / F-14: Author MUST hold an active effective role at `phase` even when
                // presenting a delegated `WriteGrant` (revocation ALWAYS subordinates WriteGrant).
                if domain
                    .effective_role_at_phase(
                        record.context.author.user,
                        phase,
                        parent_domain.as_ref(),
                    )
                    .is_none()
                {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized);
                }

                // P0-2: Strict `WritePolicy <-> subkey <-> RefScope` bijection + O(1) self-certified SubkeyClaimV1.
                let scope = match obj.genesis.write_policy {
                    WritePolicy::Direct(base) => {
                        if plaintext.subkey.is_some() {
                            self.record_states
                                .insert(record_id, InboundState::DeterministicallyRejected);
                            return AcceptOutcome::DeterministicallyRejected(
                                KernelError::SubkeyForbidden,
                            );
                        }
                        let base_ok = Self::check_base_write_policy(
                            &domain,
                            phase,
                            parent_domain.as_ref(),
                            base,
                            record.context.author.user,
                            obj.genesis.creator_user,
                        );
                        if !base_ok && !has_valid_grant {
                            self.record_states
                                .insert(record_id, InboundState::DeterministicallyRejected);
                            return AcceptOutcome::DeterministicallyRejected(
                                KernelError::Unauthorized,
                            );
                        }
                        RefScope::Object
                    }
                    WritePolicy::SubkeyAuthorOnly { base } => {
                        let Some(claim) = plaintext.subkey else {
                            self.record_states
                                .insert(record_id, InboundState::DeterministicallyRejected);
                            return AcceptOutcome::DeterministicallyRejected(
                                KernelError::SubkeyRequired,
                            );
                        };
                        let base_ok = Self::check_base_write_policy(
                            &domain,
                            phase,
                            parent_domain.as_ref(),
                            base,
                            record.context.author.user,
                            obj.genesis.creator_user,
                        );
                        let is_admin = domain
                            .effective_role_at_phase(
                                record.context.author.user,
                                phase,
                                parent_domain.as_ref(),
                            )
                            .is_some_and(crate::domain::Role::is_manager_or_owner);
                        // F-14: Delegated WriteGrant satisfies base access, NEVER another author's subkey ownership.
                        let owner_ok = record.context.author.user == claim.owner_user || is_admin;
                        if (!base_ok && !has_valid_grant) || !owner_ok {
                            self.record_states
                                .insert(record_id, InboundState::DeterministicallyRejected);
                            return AcceptOutcome::DeterministicallyRejected(
                                KernelError::SubkeyUnauthorized,
                            );
                        }
                        RefScope::Subkey(
                            claim.subkey_id(record.context.domain, record.context.object),
                        )
                    }
                };

                // Check all parents exist -> else PendingDependency (non-blocking).
                let missing_parents: Vec<RecordId> = record
                    .context
                    .parents
                    .iter()
                    .filter(|p| !obj.admitted_records.contains_key(p))
                    .copied()
                    .collect();
                if !missing_parents.is_empty() {
                    self.record_states
                        .insert(record_id, InboundState::PendingDependency);
                    self.pending_dep_meta.insert(
                        record_id,
                        (record.context.domain, record.context.policy_phase),
                    );
                    return AcceptOutcome::PendingDependency {
                        record_id,
                        missing_parents,
                    };
                }

                // Mutate ObjectState with O(1) Native Same-Scope Parent Supersession.
                let Some(obj) = self.objects.get_mut(&obj_key) else {
                    return AcceptOutcome::DeterministicallyRejected(KernelError::UnknownObject);
                };

                let mut max_parent_height = 0u64;
                let mut superseded_parents = Vec::new();
                for &p in record.context.parents.iter() {
                    obj.tips.remove(&p);
                    if let Some(&h) = obj.causal_height.get(&p) {
                        max_parent_height = max_parent_height.max(h);
                    }
                    if let Some((_, _, p_scope)) = obj.admitted_records.get(&p)
                        && *p_scope == scope
                    {
                        obj.active_refs.remove(&(scope, p));
                        superseded_parents.push(p);
                    }
                }
                // First non-genesis RefScope::Object record also supersedes canonical genesis initial ref.
                if scope == RefScope::Object {
                    for &gid in &obj.genesis_record_ids {
                        if obj.active_refs.remove(&(RefScope::Object, gid)).is_some()
                            && !superseded_parents.contains(&gid)
                        {
                            superseded_parents.push(gid);
                        }
                    }
                }

                let same_domain_refs: Vec<RetentionRef> = plaintext
                    .retained_refs
                    .iter()
                    .filter(|r| match r {
                        RetentionRef::Object { domain: d, .. } => *d == record.context.domain,
                        RetentionRef::Blob(b) => b.domain == record.context.domain,
                    })
                    .cloned()
                    .collect();

                if !same_domain_refs.is_empty() {
                    obj.active_refs
                        .insert((scope, record_id), same_domain_refs.clone());
                }
                obj.tips.insert(record_id);
                obj.causal_height
                    .insert(record_id, max_parent_height.saturating_add(1));
                obj.admitted_records
                    .insert(record_id, (record, plaintext, scope));
                self.record_states.insert(record_id, InboundState::Admitted);
                self.bump_retention_gen();

                AcceptOutcome::Admitted {
                    record_id,
                    scope,
                    superseded_parents,
                    new_refs: same_domain_refs,
                    is_genesis_idempotent_replay: false,
                }
            }
        }
    }

    // ==================== Retention Pins & Runtime Object Leases (P0-1 / P0-3 / P1-4.2) ====================

    pub fn register_retention_pin(&mut self, pin: RetentionPin) -> u64 {
        self.retention_pins.insert(pin.pin_id, pin);
        self.bump_retention_gen()
    }

    /// Registers or monotonically extends a `RetentionPin`: NEVER truncates an active pin's
    /// remaining TTL and unions protected chunk sets (prevents TTL truncation / early eviction).
    pub fn upsert_retention_pin(
        &mut self,
        mut incoming: RetentionPin,
        current_boot_epoch: u64,
        current_mono_ms: u64,
    ) -> (RetentionPin, u64) {
        if let Some(existing) = self.retention_pins.get(&incoming.pin_id) {
            let existing_rem = existing.remaining_at(current_boot_epoch, current_mono_ms);
            incoming.remaining_ttl_ms =
                merge_retention_pin_ttl(existing_rem, incoming.remaining_ttl_ms);
            if existing_rem > 0 {
                for &cid in &existing.protected_chunks {
                    incoming.protected_chunks.insert(cid);
                }
            }
        }
        incoming.checkpoint_boot_epoch = current_boot_epoch;
        incoming.checkpoint_mono_ms = current_mono_ms;
        self.retention_pins
            .insert(incoming.pin_id, incoming.clone());
        let generation = self.bump_retention_gen();
        (incoming, generation)
    }

    pub fn release_retention_pin(&mut self, pin_id: RecordId) -> bool {
        let existed = self.retention_pins.remove(&pin_id).is_some();
        if existed {
            self.bump_retention_gen();
        }
        existed
    }

    pub fn acquire_object_lease(&mut self, lease: ObjectLease) -> (LeaseId, u64) {
        self.next_lease_id = self.next_lease_id.saturating_add(1);
        let id = LeaseId(self.next_lease_id);
        self.object_leases.insert(id, lease);
        let generation = self.bump_retention_gen();
        (id, generation)
    }

    pub fn release_object_lease(&mut self, id: LeaseId) -> bool {
        let existed = self.object_leases.remove(&id).is_some();
        if existed {
            self.bump_retention_gen();
        }
        existed
    }

    /// Collects the seed object roots for conservative reachability traversal:
    /// - All `DomainRoot`s (or conservatively all domain objects if no `DomainRoot` anchored yet),
    /// - All objects referenced by active `ObjectLease`s,
    /// - All objects referenced by `LocalWorkRoot`.
    fn seed_gc_objects(&self) -> Vec<(AccessDomainId, ObjectId)> {
        let mut seeds = BTreeSet::new();
        for (&domain_id, dom) in &self.domains {
            if dom.domain_roots.is_empty() {
                // Conservative fail-closed fallback when a domain has not anchored a DomainRoot yet.
                for &(d, obj_id) in self.objects.keys() {
                    if d == domain_id {
                        seeds.insert((d, obj_id));
                    }
                }
            } else {
                for &root_obj in &dom.domain_roots {
                    seeds.insert((domain_id, root_obj));
                }
            }
        }
        for lease in self.object_leases.values() {
            for &key in &lease.objects {
                seeds.insert(key);
            }
        }
        for work in &self.local_works {
            seeds.insert((work.domain, work.object));
            if let Some(secret) = self
                .phase_secrets
                .get(&(work.domain, work.record.context.policy_phase))
                && let Ok(pt) = work.record.open_plaintext(secret)
            {
                for r in pt.retained_refs.iter() {
                    if let RetentionRef::Object { domain, object } = r
                        && *domain == work.domain
                    {
                        seeds.insert((*domain, *object));
                    }
                }
            }
        }
        seeds.into_iter().collect()
    }

    /// Computes exact protected chunk union across all 5 kernel retention roots:
    /// 1. `DomainRoot` + `LiveCausalRefRoot` (transitive same-domain closure, cycle-immune),
    /// 2. Active `RetentionPinRoot` (Fail-Closed Monotonic Clock TTL),
    /// 3. `HistoryRetentionRoot`,
    /// 4. `LocalWorkRoot`,
    /// 5. Active runtime `ObjectLease`s.
    pub fn protected_blob_chunks(&self, boot_epoch: u64, mono_ms: u64) -> BTreeSet<BlobChunkId> {
        let mut protected = BTreeSet::new();

        // 1. Transitive closure from DomainRoot + leased/local-work objects over LiveCausalRefRoot
        let mut worklist = self.seed_gc_objects();
        let mut visited = BTreeSet::new();
        while let Some(key) = worklist.pop() {
            if !visited.insert(key) {
                continue;
            }
            if let Some(obj) = self.objects.get(&key) {
                for id in obj.live_blob_chunks() {
                    protected.insert(id);
                }
                for child_obj in obj.live_same_domain_objects() {
                    let child_key = (key.0, child_obj);
                    if !visited.contains(&child_key) {
                        worklist.push(child_key);
                    }
                }
            }
        }

        // 2. Active RetentionPinRoot (strictly monotonic Fail-Closed TTL!)
        for pin in self.retention_pins.values() {
            if pin.is_active(boot_epoch, mono_ms) {
                for &id in &pin.protected_chunks {
                    protected.insert(id);
                }
            }
        }

        // 3. HistoryRetentionRoot
        for &id in &self.history_retained_chunks {
            protected.insert(id);
        }

        // 4. LocalWorkRoot
        for work in &self.local_works {
            if let Some(secret) = self
                .phase_secrets
                .get(&(work.domain, work.record.context.policy_phase))
                && let Ok(pt) = work.record.open_plaintext(secret)
            {
                for r in pt.retained_refs.iter() {
                    if let RetentionRef::Blob(blob) = r {
                        for id in blob.chunk_ids() {
                            protected.insert(id);
                        }
                    }
                }
            }
        }

        // 5. Runtime ObjectLease chunks
        for lease in self.object_leases.values() {
            for &id in &lease.chunks {
                protected.insert(id);
            }
        }

        protected
    }

    /// Re-verifies sweep candidates inside L2's Async Write/Sweep Gate (P0-1).
    /// Returns `None` if an unresolved `PendingDependency` appeared (conservative abort),
    /// otherwise filters out ANY chunk protected by concurrent commits, leases, or pins!
    pub fn filter_still_reclaimable(
        &self,
        candidates: &[BlobChunkId],
        boot_epoch: u64,
        mono_ms: u64,
    ) -> Option<Vec<BlobChunkId>> {
        let has_pending = self
            .record_states
            .values()
            .any(|s| *s == InboundState::PendingDependency);
        if has_pending {
            return None;
        }
        let protected = self.protected_blob_chunks(boot_epoch, mono_ms);
        Some(
            candidates
                .iter()
                .filter(|id| !protected.contains(id))
                .copied()
                .collect(),
        )
    }

    /// Resumable, step-bounded, cycle-immune conservative GC.
    pub fn step_conservative_gc(
        &mut self,
        stored_chunks: &BTreeSet<BlobChunkId>,
        boot_epoch: u64,
        mono_ms: u64,
        step_budget: usize,
    ) -> GcStepOutcome {
        let has_pending = self
            .record_states
            .values()
            .any(|s| *s == InboundState::PendingDependency);
        if has_pending {
            return GcStepOutcome::ConservativeAbortPendingDeps;
        }

        if self.gc_checkpoint.completed || !self.gc_checkpoint.initialized {
            self.gc_checkpoint = GcMarkCheckpoint {
                start_generation: self.retention_root_generation,
                worklist: self.seed_gc_objects(),
                visited_objects: BTreeSet::new(),
                visited_chunks: BTreeSet::new(),
                initialized: true,
                completed: false,
            };
        }

        let mut steps = 0usize;
        let max_steps = step_budget.max(1);
        while steps < max_steps
            && let Some(key) = self.gc_checkpoint.worklist.pop()
        {
            if !self.gc_checkpoint.visited_objects.insert(key) {
                continue;
            }
            steps = steps.saturating_add(1);
            if let Some(obj) = self.objects.get(&key) {
                for id in obj.live_blob_chunks() {
                    self.gc_checkpoint.visited_chunks.insert(id);
                }
                for child_obj in obj.live_same_domain_objects() {
                    let child_key = (key.0, child_obj);
                    if !self.gc_checkpoint.visited_objects.contains(&child_key) {
                        self.gc_checkpoint.worklist.push(child_key);
                    }
                }
            }
        }

        if !self.gc_checkpoint.worklist.is_empty() {
            return GcStepOutcome::BudgetPaused {
                visited: self.gc_checkpoint.visited_chunks.len(),
            };
        }

        // Mark completed! Merge all current retention roots (including any roots added since start_generation).
        for id in self.protected_blob_chunks(boot_epoch, mono_ms) {
            self.gc_checkpoint.visited_chunks.insert(id);
        }
        self.gc_checkpoint.completed = true;

        let reclaimable: Vec<BlobChunkId> = stored_chunks
            .iter()
            .filter(|id| !self.gc_checkpoint.visited_chunks.contains(id))
            .copied()
            .collect();
        GcStepOutcome::Complete {
            reclaimable,
            verified_generation: self.retention_root_generation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::ChunkDescriptor;
    use crate::domain::{
        DomainControlOp, DomainControlRecordV1, DomainGenesisV1, DomainVisibility, Role,
    };
    use crate::identity::{DeviceIdentity, UserControlOp, UserControlRecordV1, UserIdentity};
    use protocol_core::{ChunkFingerprint, DeviceId};

    #[test]
    fn evaluate_base_write_policy_enforces_rbac_matrix_and_denies_viewer_creator() {
        for policy in [
            BaseWritePolicy::ManagersOnly,
            BaseWritePolicy::AuthorOnly,
            BaseWritePolicy::DomainEditors,
            BaseWritePolicy::Group(GroupId::from_bytes([9; 32])),
        ] {
            // Viewer is NEVER authorized, even as object creator or group member.
            assert!(!evaluate_base_write_policy(
                Role::Viewer,
                policy,
                true,
                true
            ));
        }

        // ManagersOnly MUST reject Editors and allow Managers/Owners.
        assert!(!evaluate_base_write_policy(
            Role::Editor,
            BaseWritePolicy::ManagersOnly,
            true,
            true
        ));
        assert!(evaluate_base_write_policy(
            Role::Manager,
            BaseWritePolicy::ManagersOnly,
            false,
            false
        ));
        assert!(evaluate_base_write_policy(
            Role::Owner,
            BaseWritePolicy::ManagersOnly,
            false,
            false
        ));

        // AuthorOnly allows creator Editor or Manager/Owner, rejects other Editors.
        assert!(evaluate_base_write_policy(
            Role::Editor,
            BaseWritePolicy::AuthorOnly,
            true,
            false
        ));
        assert!(!evaluate_base_write_policy(
            Role::Editor,
            BaseWritePolicy::AuthorOnly,
            false,
            true
        ));
        assert!(evaluate_base_write_policy(
            Role::Manager,
            BaseWritePolicy::AuthorOnly,
            false,
            false
        ));

        // Group allows member Editor or Manager/Owner, rejects non-member Editor.
        let group = BaseWritePolicy::Group(GroupId::from_bytes([9; 32]));
        assert!(evaluate_base_write_policy(Role::Editor, group, false, true));
        assert!(!evaluate_base_write_policy(
            Role::Editor,
            group,
            true,
            false
        ));
        assert!(evaluate_base_write_policy(
            Role::Manager,
            group,
            false,
            false
        ));
    }

    #[test]
    fn validate_no_compression_flag_and_external_payload_retention_fail_closed() {
        let domain = AccessDomainId::from_bytes([0x33; 32]);
        let zstd_chunk = ChunkDescriptor {
            chunk_id: BlobChunkId::from_bytes([1; 32]),
            domain_id: domain,
            encoded_length: 128,
            key: [2; 32],
            fingerprint: ChunkFingerprint::from_bytes([3; 32]),
            logical_length: 4096,
            compression: BlobCompressionV1::Zstd,
            index_phase: DomainControlId::from_bytes([4; 32]),
        };
        let zstd_blob = BlobRef {
            domain,
            total_logical_length: 4096,
            total_physical_length: 128 + 16,
            chunks: vec![zstd_chunk],
        };
        let payload = RecordPayloadV1::External(zstd_blob.clone());
        let empty_refs = CanonicalSet::default();
        let bound_refs = CanonicalSet::singleton(RetentionRef::Blob(zstd_blob));

        assert_eq!(
            validate_external_payload_retention(Some(&payload), &empty_refs),
            Err(KernelError::MissingPayloadRetentionRef)
        );
        assert_eq!(
            validate_external_payload_retention(Some(&payload), &bound_refs),
            Ok(())
        );
        assert_eq!(
            validate_no_compression_flag(ObjectFlags::NO_COMPRESSION, Some(&payload), &bound_refs),
            Err(KernelError::CompressionForbiddenForObject)
        );
        assert_eq!(
            validate_no_compression_flag(ObjectFlags::NONE, Some(&payload), &bound_refs),
            Ok(())
        );
    }

    #[test]
    fn can_user_edit_object_blocks_frozen_and_unrotated_parent_revocation_domains() {
        let mut kernel = Kernel::default();
        let owner = UserIdentity::from_seed([1; 32]);
        let member = UserIdentity::from_seed([2; 32]);
        let owner_dev = DeviceIdentity::from_seed(owner.user_id, [11; 32]);
        let member_dev = DeviceIdentity::from_seed(member.user_id, [12; 32]);

        for (u, d) in [(&owner, &owner_dev), (&member, &member_dev)] {
            kernel
                .apply_user_control(UserControlRecordV1::sign(
                    u,
                    0,
                    UserControlOp::AuthorizeDevice {
                        device: d.device_id,
                        hpke_pubkey: d.hpke_public_key(),
                    },
                ))
                .expect("uc");
        }

        let parent_id = AccessDomainId::from_bytes([0xB0; 32]);
        let child_id = AccessDomainId::from_bytes([0xC1; 32]);
        let parent_gen = DomainControlRecordV1::sign(
            parent_id,
            None,
            0,
            0,
            None,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: parent_id,
                    visibility: DomainVisibility::PrivateEncrypted,
                    parent_domain: None,
                    parent_control_anchor: None,
                    founder: owner.user_id,
                },
                initial_members: vec![(owner.user_id, Role::Owner), (member.user_id, Role::Editor)],
            },
            &owner_dev,
        );
        let parent_anchor = parent_gen.control_id();
        kernel.apply_domain_control(parent_gen).expect("parent gen");
        let parent_secret = PhaseSecret::from_bytes([0x41; 32]);
        kernel
            .register_phase_secret(parent_id, parent_anchor, parent_secret.clone())
            .expect("parent secret");

        let child_gen = DomainControlRecordV1::sign(
            child_id,
            None,
            0,
            0,
            Some(parent_anchor),
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: child_id,
                    visibility: DomainVisibility::PrivateEncrypted,
                    parent_domain: Some(parent_id),
                    parent_control_anchor: Some(parent_anchor),
                    founder: owner.user_id,
                },
                initial_members: vec![(owner.user_id, Role::Owner), (member.user_id, Role::Editor)],
            },
            &owner_dev,
        );
        let child_phase = child_gen.control_id();
        kernel.apply_domain_control(child_gen).expect("child gen");
        let child_secret = PhaseSecret::from_bytes([0x42; 32]);
        kernel
            .register_phase_secret(child_id, child_phase, child_secret.clone())
            .expect("child secret");

        let genesis = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::Mergeable {
                max_parents_per_record: 8,
            },
            flags: ObjectFlags::NONE,
            creator_user: owner.user_id,
            creation_nonce: [7; 32],
            initial_content_root: None,
        };
        let obj_id = genesis.derive_object_id(child_id);
        let context = RecordContextV1 {
            domain: child_id,
            object: obj_id,
            author: owner_dev.device_ref(),
            policy_phase: child_phase,
            parents: CanonicalSet::default(),
            write_grant: None,
        };
        let plaintext = RecordPlaintextV1 {
            storage_epoch: StorageEpoch(0),
            subkey: None,
            content_root: derive_content_hash(b""),
            body: RecordBodyV1::Genesis {
                spec: genesis,
                initial_payload: None,
            },
            retained_refs: CanonicalSet::default(),
        };
        let signed = SignedRecordV1::seal_and_sign(
            context,
            &plaintext,
            &child_secret,
            ObjectNonce::from_bytes([9; 24]),
            &owner_dev,
        )
        .expect("seal genesis");
        assert!(matches!(
            kernel.accept_record(signed, AdmissionOrigin::Local),
            AcceptOutcome::Admitted { .. }
        ));

        // Before parent revocation, Owner CAN edit the child object.
        assert!(kernel.can_user_edit_object(child_id, obj_id, owner.user_id));

        // Revoke `member` in parent -> child MUST immediately hit the pre-rotation barrier!
        let rev = DomainControlRecordV1::sign(
            parent_id,
            Some(parent_anchor),
            1,
            0,
            None,
            DomainControlOp::RemoveMember {
                user: member.user_id,
                seal_prev_phase: true,
                sealed_records: CanonicalSet::default(),
            },
            &owner_dev,
        );
        kernel.apply_domain_control(rev).expect("revoke member");
        assert!(
            !kernel.can_user_edit_object(child_id, obj_id, owner.user_id),
            "can_user_edit_object MUST fail closed while child has unrotated parent revocation!"
        );
    }

    /// Exhaustively verifies production `ObjectState::rebuild_derived_state` same-scope supersession,
    /// Genesis replay idempotence, and `Kernel::step_conservative_gc` + `filter_still_reclaimable`
    /// across all combinations of concurrent leases, pending deps, and boot-epoch/clock changes.
    #[test]
    fn object_state_supersession_and_conservative_gc_exhaustive() {
        let domain = AccessDomainId::from_bytes([0x55; 32]);
        let obj_id = ObjectId::from_bytes([0x66; 32]);
        let phase = DomainControlId::from_bytes([0x77; 32]);
        let author = DeviceRef {
            user: UserId::from_bytes([1; 32]),
            device: DeviceId::from_bytes([2; 32]),
        };
        let dummy_sig = Ed25519Signature::from_bytes([0u8; 64]);
        let make_blob = |cid: BlobChunkId| {
            RetentionRef::Blob(BlobRef {
                domain,
                total_logical_length: 64,
                total_physical_length: 80,
                chunks: vec![ChunkDescriptor {
                    chunk_id: cid,
                    domain_id: domain,
                    encoded_length: 64,
                    key: [0; 32],
                    fingerprint: ChunkFingerprint::from_bytes([0; 32]),
                    logical_length: 64,
                    compression: BlobCompressionV1::None,
                    index_phase: phase,
                }],
            })
        };
        let make_rec = |parents: CanonicalSet<RecordId>,
                        body: RecordBodyV1,
                        refs: CanonicalSet<RetentionRef>| {
            (
                SignedRecordV1 {
                    context: RecordContextV1 {
                        domain,
                        object: obj_id,
                        author,
                        policy_phase: phase,
                        parents,
                        write_grant: None,
                    },
                    ciphertext: AeadBox {
                        nonce: ObjectNonce::from_bytes([0; 24]),
                        ciphertext: Vec::new(),
                    },
                    signature: dummy_sig,
                },
                RecordPlaintextV1 {
                    storage_epoch: StorageEpoch(0),
                    subkey: None,
                    content_root: ContentHash::from_bytes([0; 32]),
                    body,
                    retained_refs: refs,
                },
            )
        };

        let c_gen = BlobChunkId::from_bytes([1; 32]);
        let c_upd = BlobChunkId::from_bytes([2; 32]);
        let c_k1 = BlobChunkId::from_bytes([3; 32]);
        let c_k2 = BlobChunkId::from_bytes([4; 32]);
        let c_leased = BlobChunkId::from_bytes([5; 32]);
        let c_pinned = BlobChunkId::from_bytes([6; 32]);
        let c_garbage = BlobChunkId::from_bytes([7; 32]);

        let genesis_spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::Mergeable {
                max_parents_per_record: 8,
            },
            flags: ObjectFlags::NONE,
            creator_user: author.user,
            creation_nonce: [0; 32],
            initial_content_root: None,
        };
        let k1 = RefScope::Subkey(SubkeyId::from_bytes([0xA1; 32]));
        let k2 = RefScope::Subkey(SubkeyId::from_bytes([0xA2; 32]));

        for has_dup_gen in [false, true] {
            for has_obj_upd in [false, true] {
                for has_k1_sup in [false, true] {
                    for has_pending in [false, true] {
                        for concurrent_lease in [false, true] {
                            let r_ga = RecordId::from_bytes([0x10; 32]);
                            let r_gb = RecordId::from_bytes([0x11; 32]);
                            let r_o1 = RecordId::from_bytes([0x12; 32]);
                            let r_s1a = RecordId::from_bytes([0x13; 32]);
                            let r_s2a = RecordId::from_bytes([0x14; 32]);
                            let r_s1b = RecordId::from_bytes([0x15; 32]);

                            let mut admitted = BTreeMap::new();
                            let mut gen_ids = BTreeSet::from([r_ga]);
                            let (s, p) = make_rec(
                                CanonicalSet::default(),
                                RecordBodyV1::Genesis {
                                    spec: genesis_spec.clone(),
                                    initial_payload: None,
                                },
                                CanonicalSet::singleton(make_blob(c_gen)),
                            );
                            admitted.insert(r_ga, (s, p, RefScope::Object));
                            if has_dup_gen {
                                gen_ids.insert(r_gb);
                                let (s, p) = make_rec(
                                    CanonicalSet::default(),
                                    RecordBodyV1::Genesis {
                                        spec: genesis_spec.clone(),
                                        initial_payload: None,
                                    },
                                    CanonicalSet::singleton(make_blob(c_gen)),
                                );
                                admitted.insert(r_gb, (s, p, RefScope::Object));
                            }
                            if has_obj_upd {
                                let (s, p) = make_rec(
                                    CanonicalSet::singleton(r_ga),
                                    RecordBodyV1::Append {
                                        payload: RecordPayloadV1::Inline(Vec::new()),
                                    },
                                    CanonicalSet::singleton(make_blob(c_upd)),
                                );
                                admitted.insert(r_o1, (s, p, RefScope::Object));
                            }
                            let (s, p) = make_rec(
                                CanonicalSet::singleton(r_ga),
                                RecordBodyV1::Append {
                                    payload: RecordPayloadV1::Inline(Vec::new()),
                                },
                                CanonicalSet::singleton(make_blob(c_k1)),
                            );
                            admitted.insert(r_s1a, (s, p, k1));
                            let (s, p) = make_rec(
                                CanonicalSet::singleton(r_ga),
                                RecordBodyV1::Append {
                                    payload: RecordPayloadV1::Inline(Vec::new()),
                                },
                                CanonicalSet::singleton(make_blob(c_k2)),
                            );
                            admitted.insert(r_s2a, (s, p, k2));
                            if has_k1_sup {
                                let (s, p) = make_rec(
                                    CanonicalSet::new(vec![r_s1a, r_s2a]),
                                    RecordBodyV1::Append {
                                        payload: RecordPayloadV1::Inline(Vec::new()),
                                    },
                                    CanonicalSet::default(),
                                );
                                admitted.insert(r_s1b, (s, p, k1));
                            }

                            let mut obj = ObjectState {
                                domain,
                                object: obj_id,
                                genesis: genesis_spec.clone(),
                                genesis_record_ids: gen_ids,
                                admitted_records: admitted,
                                tips: BTreeSet::new(),
                                causal_height: BTreeMap::new(),
                                active_refs: BTreeMap::new(),
                            };
                            obj.rebuild_derived_state();
                            let live = obj.live_blob_chunks();
                            assert_eq!(live.contains(&c_gen), !has_obj_upd);
                            assert_eq!(live.contains(&c_upd), has_obj_upd);
                            assert_eq!(live.contains(&c_k1), !has_k1_sup);
                            assert!(live.contains(&c_k2));

                            let mut kernel = Kernel::default();
                            let mut users_map = BTreeMap::new();
                            users_map.insert(
                                author.user,
                                UserControlState {
                                    active_devices: BTreeMap::from([(author.device, true)]),
                                    ..UserControlState::default()
                                },
                            );
                            let dom_gen = DomainControlRecordV1 {
                                domain,
                                prev: None,
                                seq: 0,
                                owner_epoch: 0,
                                parent_control_anchor: None,
                                author,
                                op: DomainControlOp::Genesis {
                                    spec: DomainGenesisV1 {
                                        domain,
                                        visibility: DomainVisibility::PrivateEncrypted,
                                        parent_domain: None,
                                        parent_control_anchor: None,
                                        founder: author.user,
                                    },
                                    initial_members: vec![(author.user, Role::Owner)],
                                },
                                history_seal: None,
                                phase_secret_commit: None,
                                signature: dummy_sig,
                            };
                            let dom_state = DomainState::from_genesis_verified(
                                dom_gen, phase, &users_map, None,
                            )
                            .expect("domain state");
                            kernel.domains.insert(domain, dom_state);
                            kernel.objects.insert((domain, obj_id), obj);
                            if has_pending {
                                kernel.record_states.insert(
                                    RecordId::from_bytes([0xFE; 32]),
                                    InboundState::PendingDependency,
                                );
                            }
                            let _ = kernel.upsert_retention_pin(
                                RetentionPin {
                                    pin_id: RecordId::from_bytes([0xDD; 32]),
                                    protected_chunks: BTreeSet::from([c_pinned]),
                                    remaining_ttl_ms: 5_000,
                                    checkpoint_boot_epoch: 1,
                                    checkpoint_mono_ms: 100,
                                },
                                1,
                                100,
                            );
                            let stored = BTreeSet::from([
                                c_gen, c_upd, c_k1, c_k2, c_leased, c_pinned, c_garbage,
                            ]);
                            let out = kernel.step_conservative_gc(&stored, 1, 100, 4);
                            if has_pending {
                                assert_eq!(out, GcStepOutcome::ConservativeAbortPendingDeps);
                            } else if let GcStepOutcome::Complete { reclaimable, .. } = out {
                                if concurrent_lease {
                                    let _ = kernel.acquire_object_lease(ObjectLease {
                                        objects: BTreeSet::new(),
                                        chunks: BTreeSet::from([c_leased]),
                                    });
                                }
                                // Reboot (boot_epoch 1 -> 2) MUST fail-closed and keep pinned chunk!
                                let final_rec = kernel
                                    .filter_still_reclaimable(&reclaimable, 2, 999_999)
                                    .expect("reclaimable");
                                for c in &live {
                                    assert!(!final_rec.contains(c));
                                }
                                assert!(!final_rec.contains(&c_pinned));
                                assert_eq!(final_rec.contains(&c_leased), !concurrent_lease);
                                assert!(final_rec.contains(&c_garbage));
                            } else {
                                panic!("expected Complete or ConservativeAbortPendingDeps");
                            }
                        }
                    }
                }
            }
        }
    }
}
