//! L1 `CausalObject`, `SignedRecordV1` DAG, O(1) Self-Certified `SubkeyClaimV1`,
//! Native Same-Scope Parent Supersession, 6-State Admission (`Kernel::accept_record`),
//! and Resumable Step-Bounded Conservative GC.

use std::collections::{BTreeMap, BTreeSet};

use protocol_core::{
    AccessDomainId, AeadBox, BlobChunkId, CanonicalSet, ContentHash, DecodeError, Decoder,
    DeviceRef, DomainControlId, Ed25519Signature, Encoder, GroupId, ObjectId, ObjectNonce,
    PhaseSecret, RecordId, SchemaVersion, StorageEpoch, SubkeyId, TypeId, UserId, WireValue,
    WriteGrantId, aead_decrypt, aead_encrypt, derive_content_hash, derive_object_id,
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
    Direct(BaseWritePolicy),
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
        match self {
            Self::Inline(bytes) => derive_content_hash(bytes),
            Self::External(blob) => derive_content_hash(&blob.to_canonical_bytes()),
        }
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
        encoder.array(2);
        match self {
            Self::Inline(bytes) => {
                encoder.unsigned(0);
                encoder.bytes(bytes);
            }
            Self::External(blob) => {
                encoder.unsigned(1);
                blob.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                let bytes = decoder.bounded_bytes(MAX_INLINE_RECORD_BYTES)?;
                if bytes.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Inline(bytes))
            }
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
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedAckRootEntry {
    pub commitment_id: RecordId,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GcMarkCheckpoint {
    pub cursor_index: usize,
    pub visited_chunks: BTreeSet<BlobChunkId>,
    pub completed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GcStepOutcome {
    BudgetPaused { visited: usize },
    ConservativeAbortPendingDeps,
    Complete { reclaimable: Vec<BlobChunkId> },
}

/// 100% pure synchronous L1 Security Kernel.
#[derive(Clone, Default)]
pub struct Kernel {
    pub users: BTreeMap<UserId, UserControlState>,
    pub domains: BTreeMap<AccessDomainId, DomainState>,
    pub phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
    pub objects: BTreeMap<(AccessDomainId, ObjectId), ObjectState>,
    pub record_states: BTreeMap<RecordId, InboundState>,
    pub local_works: Vec<LocalWorkEntry>,
    pub committed_acks: BTreeMap<RecordId, CommittedAckRootEntry>,
    pub history_retained_chunks: BTreeSet<BlobChunkId>,
    pub gc_checkpoint: GcMarkCheckpoint,
}

impl Kernel {
    pub fn apply_user_control(&mut self, record: UserControlRecordV1) -> Result<(), KernelError> {
        self.users.entry(record.user).or_default().apply(record)
    }

    pub fn register_phase_secret(
        &mut self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) {
        self.phase_secrets.insert((domain, phase), secret);
    }

    pub fn apply_domain_control(
        &mut self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, KernelError> {
        let domain_id = record.domain;
        if let Some(existing) = self.domains.get(&domain_id).cloned() {
            let parent = existing
                .genesis
                .parent_domain
                .and_then(|pid| self.domains.get(&pid))
                .cloned();
            let mut updated = existing;
            let cid = updated.apply_control(record, &self.users, parent.as_ref())?;
            self.domains.insert(domain_id, updated);
            self.refresh_child_freeze_states(domain_id);
            Ok(cid)
        } else {
            let parent_id = match &record.op {
                crate::domain::DomainControlOp::Genesis { spec, .. } => spec.parent_domain,
                _ => return Err(KernelError::UnknownDomain),
            };
            let parent = parent_id.and_then(|pid| self.domains.get(&pid)).cloned();
            let state = DomainState::from_genesis(record, &self.users, parent.as_ref())?;
            let cid = state.head;
            self.domains.insert(domain_id, state);
            Ok(cid)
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

    fn check_base_write_policy(
        domain: &DomainState,
        parent: Option<&DomainState>,
        policy: BaseWritePolicy,
        author: UserId,
        creator: UserId,
    ) -> bool {
        let Some(role) = domain.effective_role(author, parent) else {
            return false;
        };
        match policy {
            BaseWritePolicy::ManagersOnly => role.is_manager_or_owner(),
            BaseWritePolicy::AuthorOnly => author == creator || role.is_manager_or_owner(),
            BaseWritePolicy::DomainEditors => role.can_edit(),
            BaseWritePolicy::Group(g) => {
                role.is_manager_or_owner()
                    || (role.can_edit()
                        && domain
                            .groups
                            .get(&g)
                            .is_some_and(|members| members.contains(&author)))
            }
        }
    }

    /// Unique semantic admission entry (`Kernel::accept_record`, §3.2.5).
    pub fn accept_record(&mut self, record: SignedRecordV1) -> AcceptOutcome {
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

        // Outer signature + device active check
        if let Err(err) = record.verify_outer_signature() {
            self.record_states
                .insert(record_id, InboundState::DeterministicallyRejected);
            return AcceptOutcome::DeterministicallyRejected(err);
        }
        let Some(user_state) = self.users.get(&record.context.author.user) else {
            self.record_states
                .insert(record_id, InboundState::DeterministicallyRejected);
            return AcceptOutcome::DeterministicallyRejected(KernelError::UnknownUser);
        };
        if !user_state.is_device_active(record.context.author.device) {
            self.record_states
                .insert(record_id, InboundState::DeterministicallyRejected);
            return AcceptOutcome::DeterministicallyRejected(KernelError::DeviceRetired);
        }

        let Some(domain) = self.domains.get(&record.context.domain).cloned() else {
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

        // Check HistorySeal closed phase & Frozen/pre-rotation barrier
        if domain.sealed_phases.contains(&record.context.policy_phase) {
            let entry = LocalWorkEntry {
                domain: record.context.domain,
                object: record.context.object,
                reason: KernelError::ClosedPhase,
                record,
            };
            self.local_works.push(entry.clone());
            return AcceptOutcome::RoutedToLocalWork(Box::new(entry));
        }
        if domain.frozen {
            let entry = LocalWorkEntry {
                domain: record.context.domain,
                object: record.context.object,
                reason: KernelError::DomainFrozen,
                record,
            };
            self.local_works.push(entry.clone());
            return AcceptOutcome::RoutedToLocalWork(Box::new(entry));
        }
        if domain.has_unrotated_parent_revocation(parent_domain.as_ref()) {
            let entry = LocalWorkEntry {
                domain: record.context.domain,
                object: record.context.object,
                reason: KernelError::PreRotationBarrierActive,
                record,
            };
            self.local_works.push(entry.clone());
            return AcceptOutcome::RoutedToLocalWork(Box::new(entry));
        }

        let Some(phase_secret) = self
            .phase_secrets
            .get(&(record.context.domain, record.context.policy_phase))
        else {
            return AcceptOutcome::PendingDependency {
                record_id,
                missing_parents: Vec::new(),
            };
        };

        let plaintext = match record.open_plaintext(phase_secret) {
            Ok(pt) => pt,
            Err(err) => {
                self.record_states
                    .insert(record_id, InboundState::DeterministicallyRejected);
                return AcceptOutcome::DeterministicallyRejected(err);
            }
        };

        if plaintext.retained_refs.len() > MAX_RETAINED_REFS_PER_RECORD {
            self.record_states
                .insert(record_id, InboundState::DeterministicallyRejected);
            return AcceptOutcome::DeterministicallyRejected(
                KernelError::RetainedRefsLimitExceeded,
            );
        }

        let has_valid_grant = record.context.write_grant.is_some_and(|gid| {
            domain.write_grants.get(&gid).is_some_and(|g| {
                g.object == record.context.object && g.grantee == record.context.author.user
            })
        });

        let obj_key = (record.context.domain, record.context.object);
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

                // EffectiveAuth check at locked parent_control_anchor.
                let Some(author_role) =
                    domain.effective_role(record.context.author.user, parent_domain.as_ref())
                else {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized);
                };
                if !author_role.can_edit() && !has_valid_grant {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized);
                }

                // Genesis idempotence (Assertion #14): if already initialized by another valid encapsulation,
                // admit idempotently and NEVER resurrect initial retained_refs!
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

                let Some(obj) = self.objects.get(&obj_key) else {
                    self.record_states
                        .insert(record_id, InboundState::PendingDependency);
                    return AcceptOutcome::PendingDependency {
                        record_id,
                        missing_parents: record.context.parents.as_slice().to_vec(),
                    };
                };

                if record.context.parents.len() > obj.genesis.dag_policy.max_parents() {
                    self.record_states
                        .insert(record_id, InboundState::DeterministicallyRejected);
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::InvalidParentCount,
                    );
                }

                // WritePolicy + O(1) self-certified SubkeyClaimV1 verification (INV-19).
                let scope = match obj.genesis.write_policy {
                    WritePolicy::Direct(base) => {
                        let base_ok = Self::check_base_write_policy(
                            &domain,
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
                        match plaintext.subkey {
                            None => RefScope::Object,
                            Some(claim) => RefScope::Subkey(
                                claim.subkey_id(record.context.domain, record.context.object),
                            ),
                        }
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
                            parent_domain.as_ref(),
                            base,
                            record.context.author.user,
                            obj.genesis.creator_user,
                        );
                        let is_admin = domain
                            .effective_role(record.context.author.user, parent_domain.as_ref())
                            .is_some_and(crate::domain::Role::is_manager_or_owner);
                        let owner_ok = record.context.author.user == claim.owner_user
                            || is_admin
                            || has_valid_grant;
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
                // First non-genesis RefScope::Object record also supersedes canonical genesis initial ref
                // regardless of which valid genesis encapsulation RecordId initialized it.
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

    /// Registers a durable `CommittedAckRoot` entry (enforcing quota priority).
    pub fn register_committed_ack(&mut self, entry: CommittedAckRootEntry) {
        self.committed_acks.insert(entry.commitment_id, entry);
    }

    /// Returns all currently protected chunks across all 4 kernel retention roots.
    pub fn protected_blob_chunks(&self, now_ms: u64) -> BTreeSet<BlobChunkId> {
        let mut protected = BTreeSet::new();
        // 1. LiveCausalRefRoot
        for obj in self.objects.values() {
            for id in obj.live_blob_chunks() {
                protected.insert(id);
            }
        }
        // 2. CommittedAckRoot (valid unexpired commitments ONLY)
        for ack in self.committed_acks.values() {
            if now_ms < ack.expires_at_ms {
                for &id in &ack.protected_chunks {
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
        protected
    }

    /// Resumable, step-bounded conservative GC:
    /// - If unresolved `PendingDependency` records exist, conservatively aborts sweep;
    /// - Processes at most `step_budget` objects per call, saving checkpoint progress;
    /// - NEVER returns unvisited objects as reclaimable until marking reaches 100% completion.
    pub fn step_conservative_gc(
        &mut self,
        stored_chunks: &BTreeSet<BlobChunkId>,
        now_ms: u64,
        step_budget: usize,
    ) -> GcStepOutcome {
        let has_pending = self
            .record_states
            .values()
            .any(|s| *s == InboundState::PendingDependency);
        if has_pending {
            return GcStepOutcome::ConservativeAbortPendingDeps;
        }

        if self.gc_checkpoint.completed {
            self.gc_checkpoint = GcMarkCheckpoint::default();
        }

        let keys: Vec<(AccessDomainId, ObjectId)> = self.objects.keys().copied().collect();
        let start = self.gc_checkpoint.cursor_index;
        let end = start.saturating_add(step_budget.max(1)).min(keys.len());

        for key in &keys[start..end] {
            if let Some(obj) = self.objects.get(key) {
                for id in obj.live_blob_chunks() {
                    self.gc_checkpoint.visited_chunks.insert(id);
                }
            }
        }
        self.gc_checkpoint.cursor_index = end;

        if end < keys.len() {
            return GcStepOutcome::BudgetPaused {
                visited: self.gc_checkpoint.visited_chunks.len(),
            };
        }

        // Mark completed! Merge all other retention roots (CommittedAckRoot, History, LocalWork).
        for id in self.protected_blob_chunks(now_ms) {
            self.gc_checkpoint.visited_chunks.insert(id);
        }
        self.gc_checkpoint.completed = true;

        let reclaimable: Vec<BlobChunkId> = stored_chunks
            .iter()
            .filter(|id| !self.gc_checkpoint.visited_chunks.contains(id))
            .copied()
            .collect();
        GcStepOutcome::Complete { reclaimable }
    }
}
