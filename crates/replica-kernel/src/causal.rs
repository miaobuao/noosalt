//! L1 `CausalObject`, `SignedRecordV1` DAG, O(1) Self-Certified `SubkeyClaimV1`,
//! Strict `WritePolicy <-> RefScope` Bijection, Immutable `NO_COMPRESSION`,
//! Native Same-Scope Parent Supersession, Admission (`Kernel::accept_record`),
//! Domain-Agnostic `RetentionPin` (Fail-Closed Monotonic TTL), `ObjectLease`,
//! and Resumable Step-Bounded Conservative GC with Generation Verification
//! (causal DAG admission, retention pins, leases, and conservative GC).

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU8, NonZeroU16};
use std::ops::Deref;

use protocol_core::{
    AccessDomainId, AeadBox, BlobChunkId, BoundedCanonicalSet, CanonicalSet, ContentHash,
    DecodeError, Decoder, DeviceRef, DomainControlId, Ed25519Signature, Encoder, GroupId, ObjectId,
    ObjectNonce, PhaseSecret, RecordId, SchemaVersion, StorageEpoch, SubkeyId, TypeId, UserId,
    WireValue, WriteGrantId, aead_decrypt, aead_encrypt, derive_content_hash,
    derive_content_hash_wire, derive_object_id_wire, derive_record_aad_wire, derive_record_id_wire,
    derive_record_sig_msg_wire, derive_subkey_id, verify_ed25519,
};

use crate::blob::{BlobRef, ManifestBranchRef};
use crate::checkpoint::{
    ColdRecordMeta, KernelCheckpointV1, ObjectCheckpointV1, cold_record_fingerprint,
    xor_digest_in_place,
};
use crate::domain::{DomainControlRecordV1, DomainState};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlRecordV1, UserControlState};

pub const MAX_INLINE_RECORD_BYTES: usize = 64 * 1024;
pub const MAX_RETAINED_REFS_PER_RECORD: usize = 64;
pub const MAX_MERGEABLE_PARENTS: u16 = 64;
pub const MAX_LOG_PARENTS: u8 = 8;

const PURPOSE_SIGNED_RECORD: &[u8] = b"spacekernel/signed-record/v1";

/// Validated object-level immutable flags (rejects unknown reserved bits on construction & decode).
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct ObjectFlags(u8);

impl ObjectFlags {
    pub const NONE: Self = Self(0);
    /// Maps to Plan 9 QTTMP / L4 `VfsNodeFlags::TMP`: excluded from automatic Custody archiving.
    pub const NO_ARCHIVE: Self = Self(0x04);
    /// Maps to L4 `VfsNodeFlags::NO_COMPRESS`: immutably forbids compressed Blob chunks on this object.
    pub const NO_COMPRESSION: Self = Self(0x08);
    pub const VALID_MASK: u8 = Self::NO_ARCHIVE.0 | Self::NO_COMPRESSION.0;

    pub const fn from_bits(bits: u8) -> Result<Self, DecodeError> {
        if bits & !Self::VALID_MASK != 0 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(bits))
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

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
        Self::from_bits(bits)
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

/// Validated parent cap (`1..=MAX_MERGEABLE_PARENTS`) for `DagPolicy::Mergeable`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MergeableParentCap(NonZeroU16);

impl MergeableParentCap {
    pub const fn new(raw: u16) -> Result<Self, DecodeError> {
        let Some(nz) = NonZeroU16::new(raw) else {
            return Err(DecodeError::InvalidValue);
        };
        if nz.get() > MAX_MERGEABLE_PARENTS {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(nz))
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// Validated parent cap (`1..=MAX_LOG_PARENTS`) for `DagPolicy::AuthorChained`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LogParentCap(NonZeroU8);

impl LogParentCap {
    pub const fn new(raw: u8) -> Result<Self, DecodeError> {
        let Some(nz) = NonZeroU8::new(raw) else {
            return Err(DecodeError::InvalidValue);
        };
        if nz.get() > MAX_LOG_PARENTS {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(nz))
    }

    pub const fn get(self) -> u8 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DagPolicy {
    Mergeable {
        max_parents_per_record: MergeableParentCap,
    },
    AuthorChained {
        max_parents: LogParentCap,
    },
}

impl DagPolicy {
    pub const fn mergeable(max_parents_per_record: u16) -> Result<Self, DecodeError> {
        match MergeableParentCap::new(max_parents_per_record) {
            Ok(cap) => Ok(Self::Mergeable {
                max_parents_per_record: cap,
            }),
            Err(e) => Err(e),
        }
    }

    pub const fn author_chained(max_parents: u8) -> Result<Self, DecodeError> {
        match LogParentCap::new(max_parents) {
            Ok(cap) => Ok(Self::AuthorChained { max_parents: cap }),
            Err(e) => Err(e),
        }
    }

    pub const fn max_parents(self) -> usize {
        match self {
            Self::Mergeable {
                max_parents_per_record,
            } => max_parents_per_record.get() as usize,
            Self::AuthorChained { max_parents } => max_parents.get() as usize,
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
                encoder.unsigned(u64::from(max_parents_per_record.get()));
            }
            Self::AuthorChained { max_parents } => {
                encoder.unsigned(1);
                encoder.unsigned(u64::from(max_parents.get()));
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                let raw = decoder.unsigned()?;
                let cap = u16::try_from(raw).map_err(|_| DecodeError::InvalidValue)?;
                Self::mergeable(cap)
            }
            1 => {
                let raw = decoder.unsigned()?;
                let cap = u8::try_from(raw).map_err(|_| DecodeError::InvalidValue)?;
                Self::author_chained(cap)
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
        derive_object_id_wire(domain, self)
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

impl WireValue for RefScope {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Object => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Subkey(sid) => {
                encoder.array(2);
                encoder.unsigned(1);
                sid.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(2)?;
        match (decoder.unsigned()?, len) {
            (0, 1) => Ok(Self::Object),
            (1, 2) => Ok(Self::Subkey(SubkeyId::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Validated non-empty inline record payload (`1..=MAX_INLINE_RECORD_BYTES`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InlinePayload(Vec<u8>);

impl InlinePayload {
    pub fn new(bytes: Vec<u8>) -> Result<Self, KernelError> {
        if bytes.is_empty() || bytes.len() > MAX_INLINE_RECORD_BYTES {
            return Err(KernelError::PayloadTooLarge);
        }
        Ok(Self(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, KernelError> {
        Self::new(bytes.to_vec())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl Deref for InlinePayload {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for InlinePayload {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordPayloadV1 {
    Inline(InlinePayload),
    External(BlobRef),
}

impl RecordPayloadV1 {
    pub fn content_root(&self) -> ContentHash {
        derive_content_hash_wire(self)
    }

    pub fn validate(&self, domain: AccessDomainId) -> Result<(), KernelError> {
        match self {
            Self::Inline(_) => Ok(()),
            Self::External(blob) => {
                if blob.domain() != domain {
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
                encoder.bytes(bytes.as_slice());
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
            0 => {
                let bytes = decoder.bounded_bytes(MAX_INLINE_RECORD_BYTES)?;
                if bytes.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Inline(InlinePayload(bytes)))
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

/// Self-consistent decrypted record plaintext: guarantees `content_root`, `subkey`,
/// `initial_content_root`, `External` payload retention, and `NO_COMPRESSION` genesis invariants
/// at construction AND wire decode time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordPlaintextV1 {
    storage_epoch: StorageEpoch,
    subkey: Option<SubkeyClaimV1>,
    content_root: ContentHash,
    body: RecordBodyV1,
    retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
}

impl RecordPlaintextV1 {
    pub fn genesis(
        storage_epoch: StorageEpoch,
        spec: ObjectGenesisV1,
        initial_payload: Option<RecordPayloadV1>,
        retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
    ) -> Result<Self, KernelError> {
        if matches!(spec.write_policy, WritePolicy::SubkeyAuthorOnly { .. })
            && (!retained_refs.is_empty()
                || matches!(initial_payload, Some(RecordPayloadV1::External(_))))
        {
            return Err(KernelError::SubkeyGenesisRefsForbidden);
        }
        let content_root = match &initial_payload {
            Some(payload) => {
                let root = payload.content_root();
                if spec.initial_content_root != Some(root) {
                    return Err(KernelError::ContentRootMismatch);
                }
                root
            }
            None => {
                if spec.initial_content_root.is_some() {
                    return Err(KernelError::ContentRootMismatch);
                }
                derive_content_hash(b"")
            }
        };
        validate_external_payload_retention(initial_payload.as_ref(), retained_refs.as_slice())?;
        validate_genesis_retention_refs(initial_payload.as_ref(), retained_refs.as_slice())?;
        validate_no_compression_flag(
            spec.flags,
            initial_payload.as_ref(),
            retained_refs.as_slice(),
        )?;
        Ok(Self {
            storage_epoch,
            subkey: None,
            content_root,
            body: RecordBodyV1::Genesis {
                spec,
                initial_payload,
            },
            retained_refs,
        })
    }

    pub fn append(
        storage_epoch: StorageEpoch,
        subkey: Option<SubkeyClaimV1>,
        payload: RecordPayloadV1,
        retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
    ) -> Result<Self, KernelError> {
        let content_root = payload.content_root();
        validate_external_payload_retention(Some(&payload), retained_refs.as_slice())?;
        Ok(Self {
            storage_epoch,
            subkey,
            content_root,
            body: RecordBodyV1::Append { payload },
            retained_refs,
        })
    }

    pub const fn storage_epoch(&self) -> StorageEpoch {
        self.storage_epoch
    }

    pub const fn subkey(&self) -> Option<SubkeyClaimV1> {
        self.subkey
    }

    pub const fn content_root(&self) -> ContentHash {
        self.content_root
    }

    pub const fn body(&self) -> &RecordBodyV1 {
        &self.body
    }

    pub const fn retained_refs(
        &self,
    ) -> &BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD> {
        &self.retained_refs
    }

    pub fn into_body(self) -> RecordBodyV1 {
        self.body
    }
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
        let storage_epoch = StorageEpoch::decode(decoder)?;
        let subkey: Option<SubkeyClaimV1> = decoder.option()?;
        let content_root = ContentHash::decode(decoder)?;
        let body = RecordBodyV1::decode(decoder)?;
        let retained_refs =
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::decode(decoder)?;
        match &body {
            RecordBodyV1::Genesis {
                spec,
                initial_payload,
            } => {
                if subkey.is_some() {
                    return Err(DecodeError::InvalidValue);
                }
                if matches!(spec.write_policy, WritePolicy::SubkeyAuthorOnly { .. })
                    && (!retained_refs.is_empty()
                        || matches!(initial_payload, Some(RecordPayloadV1::External(_))))
                {
                    return Err(DecodeError::InvalidValue);
                }
                match initial_payload {
                    Some(payload) => {
                        let expected = payload.content_root();
                        if spec.initial_content_root != Some(expected) || content_root != expected {
                            return Err(DecodeError::InvalidValue);
                        }
                    }
                    None => {
                        if spec.initial_content_root.is_some()
                            || content_root != derive_content_hash(b"")
                        {
                            return Err(DecodeError::InvalidValue);
                        }
                    }
                }
                validate_external_payload_retention(
                    initial_payload.as_ref(),
                    retained_refs.as_slice(),
                )
                .map_err(|_| DecodeError::InvalidValue)?;
                validate_genesis_retention_refs(initial_payload.as_ref(), retained_refs.as_slice())
                    .map_err(|_| DecodeError::InvalidValue)?;
                validate_no_compression_flag(
                    spec.flags,
                    initial_payload.as_ref(),
                    retained_refs.as_slice(),
                )
                .map_err(|_| DecodeError::InvalidValue)?;
            }
            RecordBodyV1::Append { payload } => {
                if payload.content_root() != content_root {
                    return Err(DecodeError::InvalidValue);
                }
                validate_external_payload_retention(Some(payload), retained_refs.as_slice())
                    .map_err(|_| DecodeError::InvalidValue)?;
            }
        }
        Ok(Self {
            storage_epoch,
            subkey,
            content_root,
            body,
            retained_refs,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordContextV1 {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub author: DeviceRef,
    pub policy_phase: DomainControlId,
    pub parents: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }>,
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
            parents: BoundedCanonicalSet::decode(decoder)?,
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
        if context.author != signer.device_ref() {
            return Err(KernelError::Unauthorized);
        }
        let aad = derive_record_aad_wire(&context);
        let plain_bytes = plaintext.to_canonical_bytes();
        let ciphertext = aead_encrypt(phase_secret.as_key(), nonce, &aad, &plain_bytes)?;
        let sig_msg = derive_record_sig_msg_wire(&context, &ciphertext);
        let signature = signer.sign(PURPOSE_SIGNED_RECORD, &sig_msg);
        Ok(Self {
            context,
            ciphertext,
            signature,
        })
    }

    pub fn record_id(&self) -> RecordId {
        derive_record_id_wire(self)
    }

    pub fn verify_outer_signature(&self) -> Result<(), KernelError> {
        let sig_msg = derive_record_sig_msg_wire(&self.context, &self.ciphertext);
        verify_ed25519(
            &self.context.author.device,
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
        let aad = derive_record_aad_wire(&self.context);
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

/// Exact kernel admission state for every tracked `RecordId`.
/// Carries `(domain, policy_phase)` inline inside `PendingDependency` so pending metadata
/// can never leak or desynchronize from admission status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordAdmissionState {
    PendingDependency {
        domain: AccessDomainId,
        policy_phase: DomainControlId,
    },
    DeterministicallyRejected,
    Admitted,
}

/// Closed set of reasons a locally-authored record is diverted to `LocalWorkRoot`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LocalWorkReason {
    ClosedPhase = 1,
    DomainFrozen = 2,
    PreRotationBarrierActive = 3,
}

impl LocalWorkReason {
    pub const fn as_kernel_error(self) -> KernelError {
        match self {
            Self::ClosedPhase => KernelError::ClosedPhase,
            Self::DomainFrozen => KernelError::DomainFrozen,
            Self::PreRotationBarrierActive => KernelError::PreRotationBarrierActive,
        }
    }

    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Result<Self, DecodeError> {
        match code {
            1 => Ok(Self::ClosedPhase),
            2 => Ok(Self::DomainFrozen),
            3 => Ok(Self::PreRotationBarrierActive),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

impl WireValue for LocalWorkReason {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.code()));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let code = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_code(code)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalWorkEntry {
    pub reason: LocalWorkReason,
    pub record: SignedRecordV1,
}

impl LocalWorkEntry {
    pub const fn domain(&self) -> AccessDomainId {
        self.record.context.domain
    }

    pub const fn object(&self) -> ObjectId {
        self.record.context.object
    }
}

impl WireValue for LocalWorkEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.reason.encode(encoder);
        self.record.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let reason = LocalWorkReason::decode(decoder)?;
        let record = SignedRecordV1::decode(decoder)?;
        Ok(Self { reason, record })
    }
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
    domain: AccessDomainId,
    object: ObjectId,
    genesis: ObjectGenesisV1,
    genesis_record_ids: BTreeSet<RecordId>,
    admitted_records: BTreeMap<RecordId, (SignedRecordV1, RecordPlaintextV1, RefScope)>,
    tips: BTreeSet<RecordId>,
    causal_height: BTreeMap<RecordId, u64>,
    /// Native Same-Scope active retained refs: `(scope, record_id) -> retained_refs`.
    active_refs: BTreeMap<(RefScope, RecordId), Vec<RetentionRef>>,
    /// Number of superseded historical records evicted from hot RAM into cold storage.
    cold_record_count: u64,
    /// Order-independent XOR-BLAKE3 digest committing to all evicted cold `RecordId`s.
    cold_records_digest: [u8; 32],
}

impl ObjectState {
    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub const fn object(&self) -> ObjectId {
        self.object
    }

    pub const fn genesis(&self) -> &ObjectGenesisV1 {
        &self.genesis
    }

    pub const fn genesis_record_ids(&self) -> &BTreeSet<RecordId> {
        &self.genesis_record_ids
    }

    pub const fn cold_record_count(&self) -> u64 {
        self.cold_record_count
    }

    pub const fn cold_records_digest(&self) -> [u8; 32] {
        self.cold_records_digest
    }

    pub const fn has_cold_records(&self) -> bool {
        self.cold_record_count > 0
    }

    pub fn total_admitted_count(&self) -> u64 {
        (self.admitted_records.len() as u64).saturating_add(self.cold_record_count)
    }

    /// Evicts oldest non-tip, non-genesis, non-active-ref records from hot RAM until
    /// `admitted_records.len() <= hot_cap` or no evictable records remain.
    /// Returns metadata of evicted records so `Kernel` can prune secondary RAM indexes.
    pub fn evict_cold_records(&mut self, hot_cap: usize) -> Vec<ColdRecordMeta> {
        if self.admitted_records.len() <= hot_cap {
            return Vec::new();
        }
        let protected_active: BTreeSet<RecordId> =
            self.active_refs.keys().map(|(_, rid)| *rid).collect();
        let mut candidates: Vec<(u64, RecordId)> = self
            .admitted_records
            .keys()
            .filter(|rid| {
                !self.tips.contains(rid)
                    && !self.genesis_record_ids.contains(rid)
                    && !protected_active.contains(rid)
            })
            .map(|&rid| (self.causal_height.get(&rid).copied().unwrap_or(0), rid))
            .collect();
        if candidates.is_empty() {
            return Vec::new();
        }
        candidates.sort_unstable();
        let to_evict = self
            .admitted_records
            .len()
            .saturating_sub(hot_cap)
            .min(candidates.len());
        let mut evicted = Vec::with_capacity(to_evict);
        for (height, rid) in candidates.into_iter().take(to_evict) {
            if let Some((rec, _pt, scope)) = self.admitted_records.remove(&rid) {
                self.causal_height.remove(&rid);
                self.cold_record_count = self.cold_record_count.saturating_add(1);
                let fp = cold_record_fingerprint(rid);
                xor_digest_in_place(&mut self.cold_records_digest, &fp);
                evicted.push(ColdRecordMeta {
                    record_id: rid,
                    scope,
                    causal_height: height,
                    author: rec.context.author,
                    policy_phase: rec.context.policy_phase,
                });
            }
        }
        evicted
    }

    pub const fn admitted_records(
        &self,
    ) -> &BTreeMap<RecordId, (SignedRecordV1, RecordPlaintextV1, RefScope)> {
        &self.admitted_records
    }

    pub fn admitted_record(
        &self,
        rid: RecordId,
    ) -> Option<&(SignedRecordV1, RecordPlaintextV1, RefScope)> {
        self.admitted_records.get(&rid)
    }

    pub const fn tips(&self) -> &BTreeSet<RecordId> {
        &self.tips
    }

    pub fn causal_height(&self, rid: RecordId) -> Option<u64> {
        self.causal_height.get(&rid).copied()
    }

    pub const fn causal_heights(&self) -> &BTreeMap<RecordId, u64> {
        &self.causal_height
    }

    pub const fn active_refs(&self) -> &BTreeMap<(RefScope, RecordId), Vec<RetentionRef>> {
        &self.active_refs
    }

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
        for refs in self.active_refs.values() {
            for r in refs {
                if let RetentionRef::Blob(blob) = r {
                    for id in blob.chunk_ids() {
                        out.insert(id);
                    }
                }
            }
        }
        out
    }

    pub fn live_manifest_roots(&self) -> Vec<ManifestBranchRef> {
        let mut out = Vec::new();
        for refs in self.active_refs.values() {
            for r in refs {
                if let RetentionRef::Blob(blob) = r
                    && let Some(root) = blob.tree_root()
                {
                    out.push(root.clone());
                }
            }
        }
        out
    }

    pub fn live_same_domain_objects(&self) -> BTreeSet<ObjectId> {
        let mut out = BTreeSet::new();
        for refs in self.active_refs.values() {
            for r in refs {
                if let RetentionRef::Object { domain, object } = r
                    && *domain == self.domain
                {
                    out.insert(*object);
                }
            }
        }
        out
    }

    /// Deterministically rebuilds `tips`, `causal_height`, and `active_refs` from the remaining
    /// `admitted_records` in canonical topological order (used after evicting out-of-seal records).
    /// Preserves prior `causal_height` for hot records whose parents live in cold storage.
    pub(crate) fn rebuild_derived_state(&mut self) {
        self.tips.clear();
        let prev_heights = std::mem::take(&mut self.causal_height);
        self.active_refs.clear();

        // Sort remaining records topologically via Kahn's algorithm in O((N + E) log N)
        // (parents before children; deterministic tie-break by smallest RecordId).
        let n = self.admitted_records.len();
        let mut in_degree: BTreeMap<RecordId, usize> = BTreeMap::new();
        let mut children: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
        for (&rid, (rec, _, _)) in &self.admitted_records {
            let mut deg = 0usize;
            for &p in rec.context.parents.iter() {
                if self.admitted_records.contains_key(&p) {
                    deg = deg.saturating_add(1);
                    children.entry(p).or_default().push(rid);
                }
            }
            in_degree.insert(rid, deg);
        }
        let mut ready: BTreeSet<RecordId> = in_degree
            .iter()
            .filter_map(|(&rid, &deg)| (deg == 0).then_some(rid))
            .collect();
        let mut ordered = Vec::with_capacity(n);
        while let Some(rid) = ready.pop_first() {
            ordered.push(rid);
            if let Some(ch) = children.get(&rid) {
                for &child in ch {
                    if let Some(deg) = in_degree.get_mut(&child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(child);
                        }
                    }
                }
            }
        }
        if ordered.len() < n {
            for (&rid, &deg) in &in_degree {
                if deg > 0 {
                    ordered.push(rid);
                }
            }
        }

        let mut canonical_genesis_refs_inserted = false;
        let has_non_genesis = self.admitted_records.len() > self.genesis_record_ids.len();
        let canonical_genesis_tip = self.genesis_record_ids.iter().next().copied();

        for rid in ordered {
            let Some((rec, pt, scope)) = self.admitted_records.get(&rid) else {
                continue;
            };
            let is_genesis = matches!(pt.body(), RecordBodyV1::Genesis { .. });
            let same_domain_refs: Vec<RetentionRef> = pt
                .retained_refs()
                .iter()
                .filter(|r| match r {
                    RetentionRef::Object { domain: d, .. } => *d == self.domain,
                    RetentionRef::Blob(b) => b.domain() == self.domain,
                })
                .cloned()
                .collect();

            if is_genesis {
                self.causal_height.insert(rid, 0);
                if !has_non_genesis && canonical_genesis_tip == Some(rid) {
                    self.tips.insert(rid);
                }
                if !canonical_genesis_refs_inserted && !same_domain_refs.is_empty() {
                    self.active_refs
                        .insert((RefScope::Object, rid), same_domain_refs);
                    canonical_genesis_refs_inserted = true;
                }
            } else {
                let mut max_parent_height = 0u64;
                let mut has_cold_parent = false;
                for &p in rec.context.parents.iter() {
                    self.tips.remove(&p);
                    if let Some(&h) = self.causal_height.get(&p) {
                        max_parent_height = max_parent_height.max(h);
                    } else if self.cold_record_count > 0 {
                        has_cold_parent = true;
                    }
                    if let Some((_, _, p_scope)) = self.admitted_records.get(&p)
                        && *p_scope == *scope
                    {
                        self.active_refs.remove(&(*scope, p));
                    }
                }
                for &gid in &self.genesis_record_ids {
                    self.tips.remove(&gid);
                    if *scope == RefScope::Object {
                        self.active_refs.remove(&(RefScope::Object, gid));
                    }
                }
                if !same_domain_refs.is_empty() {
                    self.active_refs.insert((*scope, rid), same_domain_refs);
                }
                self.tips.insert(rid);
                let mut height = max_parent_height.saturating_add(1);
                if has_cold_parent && let Some(&prev_h) = prev_heights.get(&rid) {
                    height = height.max(prev_h);
                }
                self.causal_height.insert(rid, height);
            }
        }
    }
}

/// Domain-agnostic persistent retention pin with Fail-Closed Monotonic Clock TTL.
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
/// `create_object -> link_child_in_dir`, and active streaming reads.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LeaseId(pub u64);

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObjectLease {
    pub objects: BTreeSet<(AccessDomainId, ObjectId)>,
    pub chunks: BTreeSet<BlobChunkId>,
}

/// Phase-carrying conservative GC mark state (makes `(initialized: false, completed: true)` unrepresentable).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum GcMarkState {
    #[default]
    Idle,
    Marking {
        worklist: Vec<(AccessDomainId, ObjectId)>,
        visited_objects: BTreeSet<(AccessDomainId, ObjectId)>,
        visited_chunks: BTreeSet<BlobChunkId>,
        start_generation: u64,
    },
    Completed {
        visited_chunks: BTreeSet<BlobChunkId>,
    },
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
    retained_refs: &[RetentionRef],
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

/// Exact equality binding Genesis `retained_refs` to `ObjectGenesisV1.initial_content_root`:
/// - `Genesis(None)` / `Genesis(Some(Inline(_)))` => `retained_refs == {}`
/// - `Genesis(Some(External(blob)))` => `retained_refs == { RetentionRef::Blob(blob) }`
///
/// Guarantees all legal encapsulations of the same `ObjectId` declare identical initial refs.
pub fn validate_genesis_retention_refs(
    initial_payload: Option<&RecordPayloadV1>,
    retained_refs: &[RetentionRef],
) -> Result<(), KernelError> {
    match initial_payload {
        None | Some(RecordPayloadV1::Inline(_)) => {
            if !retained_refs.is_empty() {
                return Err(KernelError::InvalidGenesisRetentionRefs);
            }
        }
        Some(RecordPayloadV1::External(blob)) => {
            if retained_refs.len() != 1
                || !matches!(&retained_refs[0], RetentionRef::Blob(b) if b == blob)
            {
                return Err(KernelError::InvalidGenesisRetentionRefs);
            }
        }
    }
    Ok(())
}

pub fn validate_no_compression_flag(
    flags: ObjectFlags,
    payload: Option<&RecordPayloadV1>,
    retained_refs: &[RetentionRef],
) -> Result<(), KernelError> {
    if !flags.contains(ObjectFlags::NO_COMPRESSION) {
        return Ok(());
    }
    if let Some(RecordPayloadV1::External(blob)) = payload
        && blob.has_compressed_chunks()
    {
        return Err(KernelError::CompressionForbiddenForObject);
    }
    for r in retained_refs.iter() {
        if let RetentionRef::Blob(blob) = r
            && blob.has_compressed_chunks()
        {
            return Err(KernelError::CompressionForbiddenForObject);
        }
    }
    Ok(())
}

/// Cold-storage lookup request emitted by pure-sync admission when an object has cold-tiered
/// historical records and needs disk metadata to verify duplicate or parent presence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ColdLookupRequest {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub record_id: RecordId,
}

/// Validated zero-clone admission plan produced by [`Kernel::prepare_accept_record`] and
/// committed atomically by [`Kernel::commit_prepared_accept`] after durable WAL persistence.
#[derive(Clone, Debug)]
pub struct PreparedRecordAccept {
    kind: PreparedAcceptKind,
}

/// Validated zero-clone batch admission plan produced by [`Kernel::prepare_accept_batch`] and
/// committed atomically by [`Kernel::commit_prepared_batch`] after a single durable WAL batch.
#[derive(Clone, Debug)]
pub struct PreparedBatchAccept {
    items: Vec<PreparedRecordAccept>,
}

impl PreparedBatchAccept {
    pub fn items(&self) -> &[PreparedRecordAccept] {
        &self.items
    }

    pub fn preview_outcomes(&self) -> Vec<AcceptOutcome> {
        self.items
            .iter()
            .map(PreparedRecordAccept::preview_outcome)
            .collect()
    }
}

/// Pure-sync result of [`Kernel::prepare_accept_batch`]: either requests batched cold metadata
/// lookups from the substrate or returns a ready-to-persist atomic batch plan.
#[derive(Clone, Debug)]
pub enum BatchPrepareOutcome {
    NeedsColdLookup(Vec<ColdLookupRequest>),
    Ready(PreparedBatchAccept),
}

#[derive(Default)]
struct StagedObjectOverlay {
    genesis: Option<ObjectGenesisV1>,
    genesis_ids: BTreeSet<RecordId>,
    records: BTreeMap<RecordId, (RefScope, u64)>,
}

#[derive(Default)]
struct BatchOverlay {
    objects: BTreeMap<(AccessDomainId, ObjectId), StagedObjectOverlay>,
    record_states: BTreeMap<RecordId, RecordAdmissionState>,
}

#[derive(Clone, Debug)]
enum PreparedAcceptKind {
    NeedsColdLookup {
        record_id: RecordId,
        requests: Vec<ColdLookupRequest>,
    },
    AlreadyAdmitted {
        record_id: RecordId,
        scope: RefScope,
    },
    PendingTransient {
        record_id: RecordId,
    },
    PendingRecorded {
        record_id: RecordId,
        domain: AccessDomainId,
        policy_phase: DomainControlId,
        missing_parents: Vec<RecordId>,
    },
    Rejected {
        record_id: RecordId,
        err: KernelError,
    },
    LocalWork(Box<LocalWorkEntry>),
    AdmitGenesisReplay {
        record_id: RecordId,
        record: Box<SignedRecordV1>,
        plaintext: Box<RecordPlaintextV1>,
    },
    AdmitGenesisNew {
        record_id: RecordId,
        record: Box<SignedRecordV1>,
        plaintext: Box<RecordPlaintextV1>,
        same_domain_refs: Vec<RetentionRef>,
    },
    AdmitAppend {
        record_id: RecordId,
        record: Box<SignedRecordV1>,
        plaintext: Box<RecordPlaintextV1>,
        scope: RefScope,
        causal_height: u64,
        superseded_parents: Vec<RecordId>,
        same_domain_refs: Vec<RetentionRef>,
    },
}

impl PreparedRecordAccept {
    /// Returns cold-storage metadata lookups required before this record can be decided.
    pub fn cold_lookup_requests(&self) -> Option<&[ColdLookupRequest]> {
        match &self.kind {
            PreparedAcceptKind::NeedsColdLookup { requests, .. } => Some(requests.as_slice()),
            _ => None,
        }
    }

    /// Returns the exact `AcceptOutcome` that [`Kernel::commit_prepared_accept`] will produce,
    /// allowing durable WAL + side-table preparation before mutating in-memory `Kernel` state.
    pub fn preview_outcome(&self) -> AcceptOutcome {
        match &self.kind {
            PreparedAcceptKind::NeedsColdLookup { record_id, .. } => {
                AcceptOutcome::PendingDependency {
                    record_id: *record_id,
                    missing_parents: Vec::new(),
                }
            }
            PreparedAcceptKind::AlreadyAdmitted { record_id, scope } => AcceptOutcome::Admitted {
                record_id: *record_id,
                scope: *scope,
                superseded_parents: Vec::new(),
                new_refs: Vec::new(),
                is_genesis_idempotent_replay: false,
            },
            PreparedAcceptKind::PendingTransient { record_id } => {
                AcceptOutcome::PendingDependency {
                    record_id: *record_id,
                    missing_parents: Vec::new(),
                }
            }
            PreparedAcceptKind::PendingRecorded {
                record_id,
                missing_parents,
                ..
            } => AcceptOutcome::PendingDependency {
                record_id: *record_id,
                missing_parents: missing_parents.clone(),
            },
            PreparedAcceptKind::Rejected { err, .. } => {
                AcceptOutcome::DeterministicallyRejected(*err)
            }
            PreparedAcceptKind::LocalWork(entry) => AcceptOutcome::RoutedToLocalWork(entry.clone()),
            PreparedAcceptKind::AdmitGenesisReplay { record_id, .. } => AcceptOutcome::Admitted {
                record_id: *record_id,
                scope: RefScope::Object,
                superseded_parents: Vec::new(),
                new_refs: Vec::new(),
                is_genesis_idempotent_replay: true,
            },
            PreparedAcceptKind::AdmitGenesisNew {
                record_id,
                same_domain_refs,
                ..
            } => AcceptOutcome::Admitted {
                record_id: *record_id,
                scope: RefScope::Object,
                superseded_parents: Vec::new(),
                new_refs: same_domain_refs.clone(),
                is_genesis_idempotent_replay: false,
            },
            PreparedAcceptKind::AdmitAppend {
                record_id,
                scope,
                superseded_parents,
                same_domain_refs,
                ..
            } => AcceptOutcome::Admitted {
                record_id: *record_id,
                scope: *scope,
                superseded_parents: superseded_parents.clone(),
                new_refs: same_domain_refs.clone(),
                is_genesis_idempotent_replay: false,
            },
        }
    }

    /// True if committing this plan admits the record into object state (including idempotent replay).
    pub const fn is_admitted(&self) -> bool {
        matches!(
            self.kind,
            PreparedAcceptKind::AlreadyAdmitted { .. }
                | PreparedAcceptKind::AdmitGenesisReplay { .. }
                | PreparedAcceptKind::AdmitGenesisNew { .. }
                | PreparedAcceptKind::AdmitAppend { .. }
        )
    }

    /// True if committing this plan mutates durable kernel state and requires WAL persistence first.
    pub const fn requires_wal_persist(&self) -> bool {
        matches!(
            self.kind,
            PreparedAcceptKind::AdmitGenesisReplay { .. }
                | PreparedAcceptKind::AdmitGenesisNew { .. }
                | PreparedAcceptKind::AdmitAppend { .. }
                | PreparedAcceptKind::LocalWork(_)
        )
    }

    /// Returns the diverted `LocalWorkEntry` when this plan routes a local write to `LocalWorkRoot`.
    pub fn local_work_entry(&self) -> Option<&LocalWorkEntry> {
        match &self.kind {
            PreparedAcceptKind::LocalWork(entry) => Some(entry),
            _ => None,
        }
    }

    /// Returns the admitted record reference when WAL persistence of `Record` is required.
    pub fn record_for_wal(&self) -> Option<&SignedRecordV1> {
        match &self.kind {
            PreparedAcceptKind::AdmitGenesisReplay { record, .. }
            | PreparedAcceptKind::AdmitGenesisNew { record, .. }
            | PreparedAcceptKind::AdmitAppend { record, .. } => Some(record),
            _ => None,
        }
    }

    /// Returns cold-tier index metadata for newly admitted records so `node-substrate` can mirror
    /// them into `NS_COLD_RECORDS` within the same atomic durability batch.
    pub fn admitted_cold_meta(&self) -> Option<(AccessDomainId, ObjectId, ColdRecordMeta)> {
        match &self.kind {
            PreparedAcceptKind::AdmitGenesisReplay {
                record_id, record, ..
            }
            | PreparedAcceptKind::AdmitGenesisNew {
                record_id, record, ..
            } => Some((
                record.context.domain,
                record.context.object,
                ColdRecordMeta {
                    record_id: *record_id,
                    scope: RefScope::Object,
                    causal_height: 0,
                    author: record.context.author,
                    policy_phase: record.context.policy_phase,
                },
            )),
            PreparedAcceptKind::AdmitAppend {
                record_id,
                record,
                scope,
                causal_height,
                ..
            } => Some((
                record.context.domain,
                record.context.object,
                ColdRecordMeta {
                    record_id: *record_id,
                    scope: *scope,
                    causal_height: *causal_height,
                    author: record.context.author,
                    policy_phase: record.context.policy_phase,
                },
            )),
            _ => None,
        }
    }
}

fn adjust_domain_blob_refs(
    refcounts: &mut BTreeMap<(AccessDomainId, BlobChunkId), u64>,
    domain: AccessDomainId,
    refs: &[RetentionRef],
    add: bool,
) {
    for r in refs {
        if let RetentionRef::Blob(blob) = r {
            for cid in blob.chunk_ids() {
                let key = (domain, cid);
                if add {
                    let count = refcounts.entry(key).or_insert(0);
                    *count = count.saturating_add(1);
                } else if let Some(count) = refcounts.get_mut(&key) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        refcounts.remove(&key);
                    }
                }
            }
        }
    }
}

/// Lightweight descriptor of a cold-tiered record supplied by the storage host when a
/// `DomainControlRecordV1` seals historical phases, enabling exact hot+cold retroactive eviction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdSealRecordMeta {
    pub object: ObjectId,
    pub record_id: RecordId,
    pub policy_phase: DomainControlId,
    pub parents: Vec<RecordId>,
}

/// 100% pure synchronous Security Kernel.
#[derive(Clone, Default)]
pub struct Kernel {
    users: BTreeMap<UserId, UserControlState>,
    domains: BTreeMap<AccessDomainId, DomainState>,
    phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
    objects: BTreeMap<(AccessDomainId, ObjectId), ObjectState>,
    /// Secondary index: `(domain, record_id) -> object_id` for O(log N) record lookup.
    record_index: BTreeMap<(AccessDomainId, RecordId), ObjectId>,
    /// Secondary refcount index of live blob chunks per domain for O(log C) ownership queries.
    domain_blob_refcounts: BTreeMap<(AccessDomainId, BlobChunkId), u64>,
    record_states: BTreeMap<RecordId, RecordAdmissionState>,
    /// Evicted `(domain, object, record_id)` cold rows deferred for atomic purge at checkpoint Barrier 2
    /// so WAL replay before compaction remains 100% crash-idempotent.
    pending_cold_deletes: BTreeSet<(AccessDomainId, ObjectId, RecordId)>,
    /// Subset of `record_states` currently in `PendingDependency` for O(1) GC gate & fast seal prune.
    pending_records: BTreeMap<RecordId, (AccessDomainId, DomainControlId)>,
    /// Tracks missing parent dependencies for `PendingDependency` records so that rejecting
    /// or `HistorySeal`-evicting a parent transitively resolves orphaned children instead of
    /// permanently wedging node-wide conservative GC.
    pending_parent_deps: BTreeMap<RecordId, Vec<RecordId>>,
    /// Reverse index `missing_parent -> waiting_children` for O(K log P) rejection cascades.
    waiting_children_by_parent: BTreeMap<RecordId, BTreeSet<RecordId>>,
    local_works: Vec<LocalWorkEntry>,
    retention_pins: BTreeMap<RecordId, RetentionPin>,
    history_retained_chunks: BTreeSet<BlobChunkId>,
    object_leases: BTreeMap<LeaseId, ObjectLease>,
    next_lease_id: u64,
    /// Monotonic generation bumped on ANY addition/mutation to retention roots.
    retention_root_generation: u64,
    gc_state: GcMarkState,
}

impl Kernel {
    pub const fn users(&self) -> &BTreeMap<UserId, UserControlState> {
        &self.users
    }

    pub fn user(&self, user: UserId) -> Option<&UserControlState> {
        self.users.get(&user)
    }

    pub const fn domains(&self) -> &BTreeMap<AccessDomainId, DomainState> {
        &self.domains
    }

    pub fn domain(&self, domain: AccessDomainId) -> Option<&DomainState> {
        self.domains.get(&domain)
    }

    pub const fn phase_secrets(&self) -> &BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret> {
        &self.phase_secrets
    }

    pub fn phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Option<&PhaseSecret> {
        self.phase_secrets.get(&(domain, phase))
    }

    pub const fn objects(&self) -> &BTreeMap<(AccessDomainId, ObjectId), ObjectState> {
        &self.objects
    }

    pub fn record_index_iter(
        &self,
    ) -> impl Iterator<Item = (&(AccessDomainId, RecordId), &ObjectId)> {
        self.record_index.iter()
    }

    pub fn object(&self, domain: AccessDomainId, object: ObjectId) -> Option<&ObjectState> {
        self.objects.get(&(domain, object))
    }

    pub fn object_id_for_record(&self, domain: AccessDomainId, rid: RecordId) -> Option<ObjectId> {
        self.record_index.get(&(domain, rid)).copied()
    }

    pub fn domain_owns_blob_chunk(&self, domain: AccessDomainId, chunk_id: BlobChunkId) -> bool {
        self.domain_blob_refcounts.contains_key(&(domain, chunk_id))
    }

    pub fn domain_live_blob_chunks(&self, domain: AccessDomainId) -> BTreeSet<BlobChunkId> {
        let start = (domain, BlobChunkId::from_bytes([0u8; 32]));
        let end = (domain, BlobChunkId::from_bytes([0xFF; 32]));
        self.domain_blob_refcounts
            .range(start..=end)
            .map(|(&(_, cid), _)| cid)
            .collect()
    }

    pub fn domain_live_manifest_roots(&self, domain: AccessDomainId) -> Vec<ManifestBranchRef> {
        let start = (domain, ObjectId::from_bytes([0u8; 32]));
        let end = (domain, ObjectId::from_bytes([0xFF; 32]));
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for (_, obj) in self.objects.range(start..=end) {
            for root in obj.live_manifest_roots() {
                if seen.insert(root.chunk_id()) {
                    out.push(root);
                }
            }
        }
        out
    }

    pub fn record_state(&self, rid: RecordId) -> Option<RecordAdmissionState> {
        self.record_states.get(&rid).copied()
    }

    pub fn has_pending_dependencies(&self) -> bool {
        !self.pending_records.is_empty()
    }

    pub fn local_works(&self) -> &[LocalWorkEntry] {
        &self.local_works
    }

    pub const fn retention_pins(&self) -> &BTreeMap<RecordId, RetentionPin> {
        &self.retention_pins
    }

    pub const fn history_retained_chunks(&self) -> &BTreeSet<BlobChunkId> {
        &self.history_retained_chunks
    }

    pub const fn object_leases(&self) -> &BTreeMap<LeaseId, ObjectLease> {
        &self.object_leases
    }

    pub const fn retention_root_generation(&self) -> u64 {
        self.retention_root_generation
    }

    pub fn restore_local_work(&mut self, entry: LocalWorkEntry) {
        self.local_works.push(entry);
        self.bump_retention_gen();
    }

    pub fn insert_history_retained_chunk(&mut self, chunk_id: BlobChunkId) {
        if self.history_retained_chunks.insert(chunk_id) {
            self.bump_retention_gen();
        }
    }

    pub fn remove_history_retained_chunk(&mut self, chunk_id: BlobChunkId) -> bool {
        let existed = self.history_retained_chunks.remove(&chunk_id);
        if existed {
            self.bump_retention_gen();
        }
        existed
    }

    /// Clears decrypted in-memory session state on `LocalNode::lock()` (zeroizes phase secrets
    /// and evicts decrypted objects, admission states, and in-progress GC mark state).
    pub fn clear_session_state(&mut self) {
        self.phase_secrets.clear();
        self.objects.clear();
        self.record_index.clear();
        self.domain_blob_refcounts.clear();
        self.record_states.clear();
        self.pending_records.clear();
        self.pending_parent_deps.clear();
        self.waiting_children_by_parent.clear();
        self.gc_state = GcMarkState::Idle;
        self.bump_retention_gen();
    }

    /// Locally removes all in-memory state associated with `domain` without emitting any
    /// domain control records or rotating keys. Returns the removed `RetentionPin` record IDs
    /// so the node substrate can durably purge corresponding pin rows.
    pub fn forget_domain(&mut self, domain: AccessDomainId) -> Vec<RecordId> {
        let mut removed_record_ids = BTreeSet::new();
        for &(d, rid) in self.record_index.keys() {
            if d == domain {
                removed_record_ids.insert(rid);
            }
        }
        for (&rid, &(d, _)) in self.pending_records.iter() {
            if d == domain {
                removed_record_ids.insert(rid);
            }
        }
        for entry in &self.local_works {
            if entry.record.context.domain == domain {
                removed_record_ids.insert(entry.record.record_id());
            }
        }

        self.domains.remove(&domain);
        self.phase_secrets.retain(|&(d, _), _| d != domain);
        self.objects.retain(|&(d, _), _| d != domain);
        self.record_index.retain(|&(d, _), _| d != domain);
        self.domain_blob_refcounts.retain(|&(d, _), _| d != domain);
        self.pending_cold_deletes.retain(|&(d, _, _)| d != domain);
        self.pending_records.retain(|_, &mut (d, _)| d != domain);
        self.local_works
            .retain(|w| w.record.context.domain != domain);
        self.object_leases.retain(|_, lease| {
            lease.objects.retain(|&(d, _)| d != domain);
            !lease.objects.is_empty() || !lease.chunks.is_empty()
        });

        let mut removed_pins = Vec::new();
        for rid in &removed_record_ids {
            self.record_states.remove(rid);
            self.pending_parent_deps.remove(rid);
            self.waiting_children_by_parent.remove(rid);
            if self.retention_pins.remove(rid).is_some() {
                removed_pins.push(*rid);
            }
        }
        self.waiting_children_by_parent.retain(|_, children| {
            children.retain(|cid| !removed_record_ids.contains(cid));
            !children.is_empty()
        });

        self.gc_state = GcMarkState::Idle;
        self.bump_retention_gen();
        removed_pins
    }

    /// Re-anchors all persisted `RetentionPin`s at `(boot_epoch, mono_ms)` and returns snapshots for durable persistence.
    pub fn reanchor_all_retention_pins(
        &mut self,
        boot_epoch: u64,
        mono_ms: u64,
    ) -> Vec<RetentionPin> {
        let mut out = Vec::with_capacity(self.retention_pins.len());
        for pin in self.retention_pins.values_mut() {
            pin.reanchor(boot_epoch, mono_ms);
            out.push(pin.clone());
        }
        out
    }

    /// Extends an existing runtime `ObjectLease` with additional chunk IDs and bumps retention generation.
    pub fn extend_object_lease_chunks(
        &mut self,
        id: LeaseId,
        chunks: impl IntoIterator<Item = BlobChunkId>,
    ) -> bool {
        let Some(lease) = self.object_leases.get_mut(&id) else {
            return false;
        };
        lease.chunks.extend(chunks);
        self.bump_retention_gen();
        true
    }

    /// Replaces the chunk set of an existing runtime `ObjectLease` and bumps retention generation.
    pub fn replace_object_lease_chunks(
        &mut self,
        id: LeaseId,
        chunks: BTreeSet<BlobChunkId>,
    ) -> bool {
        let Some(lease) = self.object_leases.get_mut(&id) else {
            return false;
        };
        lease.chunks = chunks;
        self.bump_retention_gen();
        true
    }

    fn bump_retention_gen(&mut self) -> u64 {
        self.retention_root_generation = self.retention_root_generation.saturating_add(1);
        self.retention_root_generation
    }

    fn clear_pending_entry(&mut self, rid: RecordId) {
        self.pending_records.remove(&rid);
        if let Some(parents) = self.pending_parent_deps.remove(&rid) {
            for p in parents {
                if let Some(waiters) = self.waiting_children_by_parent.get_mut(&p) {
                    waiters.remove(&rid);
                    if waiters.is_empty() {
                        self.waiting_children_by_parent.remove(&p);
                    }
                }
            }
        }
    }

    /// Marks `rid` as `DeterministicallyRejected` and transitively resolves any queued
    /// `PendingDependency` children waiting on `rid` so rejected/evicted parents can never
    /// permanently paralyze conservative GC.
    fn mark_deterministically_rejected(&mut self, rid: RecordId) {
        let mut queue = vec![rid];
        while let Some(rejected) = queue.pop() {
            self.record_states
                .insert(rejected, RecordAdmissionState::DeterministicallyRejected);
            self.clear_pending_entry(rejected);
            if let Some(dependents) = self.waiting_children_by_parent.remove(&rejected) {
                for child in dependents {
                    self.clear_pending_entry(child);
                    queue.push(child);
                }
            }
        }
    }

    fn mark_pending_dependency(
        &mut self,
        rid: RecordId,
        domain: AccessDomainId,
        policy_phase: DomainControlId,
        missing_parents: Vec<RecordId>,
    ) {
        self.clear_pending_entry(rid);
        self.record_states.insert(
            rid,
            RecordAdmissionState::PendingDependency {
                domain,
                policy_phase,
            },
        );
        self.pending_records.insert(rid, (domain, policy_phase));
        if !missing_parents.is_empty() {
            for &p in &missing_parents {
                self.waiting_children_by_parent
                    .entry(p)
                    .or_default()
                    .insert(rid);
            }
            self.pending_parent_deps.insert(rid, missing_parents);
        }
    }

    /// Read-only validation of a `UserControlRecordV1` without cloning the entire `Kernel`.
    pub fn validate_user_control(&self, record: &UserControlRecordV1) -> Result<(), KernelError> {
        let mut state = self.users.get(&record.user).cloned().unwrap_or_default();
        state.apply(record.clone())
    }

    pub fn apply_user_control(&mut self, record: UserControlRecordV1) -> Result<(), KernelError> {
        self.users.entry(record.user).or_default().apply(record)
    }

    /// Read-only validation of `(domain, phase) -> PhaseSecret` without mutating `Kernel`.
    /// Returns `Ok(true)` if the secret is new and needs persistence, `Ok(false)` if idempotent duplicate.
    pub fn validate_phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: &PhaseSecret,
    ) -> Result<bool, KernelError> {
        let dom = self
            .domains
            .get(&domain)
            .ok_or(KernelError::UnknownDomain)?;
        let ctrl_rec = dom
            .control_record_by_id(phase)
            .ok_or(KernelError::InvalidControlChain)?;
        if let Some(expected_commit) = ctrl_rec.phase_secret_commit
            && protocol_core::derive_phase_secret_commit(domain, secret) != expected_commit
        {
            return Err(KernelError::Unauthorized);
        }
        if let Some(existing) = self.phase_secrets.get(&(domain, phase)) {
            if existing.as_key() == secret.as_key() {
                return Ok(false);
            }
            return Err(KernelError::Unauthorized);
        }
        Ok(true)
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
        if !self.validate_phase_secret(domain, phase, &secret)? {
            return Ok(());
        }
        self.phase_secrets.insert((domain, phase), secret);
        Ok(())
    }

    /// Read-only validation of a `DomainControlRecordV1` returning `(control_id, seals_phases)`
    /// without cloning the entire `Kernel`.
    pub fn preview_domain_control_seal_info(
        &self,
        record: &DomainControlRecordV1,
    ) -> Result<(DomainControlId, bool), KernelError> {
        self.preview_domain_control_seal_info_mode(record, false)
    }

    pub fn preview_domain_control_seal_info_mode(
        &self,
        record: &DomainControlRecordV1,
        replay_prefix: bool,
    ) -> Result<(DomainControlId, bool), KernelError> {
        let domain_id = record.domain;
        if let Some(existing) = self.domains.get(&domain_id) {
            let parent = existing
                .genesis()
                .parent_domain()
                .and_then(|pid| self.domains.get(&pid));
            let mut preview = existing.clone();
            let (cid, seal_info) = preview.apply_control_with_seal_info_mode(
                record.clone(),
                &self.users,
                parent,
                replay_prefix,
            )?;
            Ok((cid, seal_info.is_some()))
        } else {
            let parent_id = match &record.op {
                crate::domain::DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
                _ => return Err(KernelError::UnknownDomain),
            };
            let parent = parent_id.and_then(|pid| self.domains.get(&pid));
            let state = DomainState::from_genesis_with_replay(
                record.clone(),
                &self.users,
                parent,
                replay_prefix,
            )?;
            Ok((state.head(), false))
        }
    }

    /// Read-only validation of a `DomainControlRecordV1` without cloning the entire `Kernel`.
    pub fn validate_domain_control(
        &self,
        record: &DomainControlRecordV1,
    ) -> Result<DomainControlId, KernelError> {
        let (cid, _) = self.preview_domain_control_seal_info(record)?;
        Ok(cid)
    }

    pub const fn pending_cold_deletes(&self) -> &BTreeSet<(AccessDomainId, ObjectId, RecordId)> {
        &self.pending_cold_deletes
    }

    pub fn clear_pending_cold_deletes(&mut self, purged: &[(AccessDomainId, ObjectId, RecordId)]) {
        for key in purged {
            self.pending_cold_deletes.remove(key);
        }
    }

    pub fn apply_domain_control(
        &mut self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, KernelError> {
        self.apply_domain_control_with_cold(record, &[])
    }

    /// Applies `record` and runs order-independent `HistorySeal` reconciliation across BOTH
    /// hot RAM records and `cold_records` (for objects with cold-tiered records on disk).
    pub fn apply_domain_control_with_cold(
        &mut self,
        record: DomainControlRecordV1,
        cold_records: &[ColdSealRecordMeta],
    ) -> Result<DomainControlId, KernelError> {
        self.apply_domain_control_with_cold_mode(record, cold_records, false)
    }

    /// Replays a previously admitted historical `DomainControlRecordV1` (e.g. from local WAL
    /// or authenticated checkpoint), preserving replayability after a founder/owner retires an
    /// older device.
    pub fn apply_domain_control_replay(
        &mut self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, KernelError> {
        self.apply_domain_control_with_cold_mode(record, &[], true)
    }

    /// Applies `record` with explicit `replay_prefix` control (true ONLY for already-admitted
    /// local WAL/checkpoint replay or historical prefixes certified by an active-signed tail).
    pub fn apply_domain_control_with_cold_mode(
        &mut self,
        record: DomainControlRecordV1,
        cold_records: &[ColdSealRecordMeta],
        replay_prefix: bool,
    ) -> Result<DomainControlId, KernelError> {
        let domain_id = record.domain;
        let cid = if let Some(mut existing) = self.domains.remove(&domain_id) {
            let parent = existing
                .genesis()
                .parent_domain()
                .and_then(|pid| self.domains.get(&pid));
            let res = existing.apply_control_with_seal_info_mode(
                record,
                &self.users,
                parent,
                replay_prefix,
            );
            self.domains.insert(domain_id, existing);
            let (cid, seal_info) = res?;
            if let Some((newly_sealed, seal_set)) = seal_info {
                self.reconcile_sealed_objects_with_cold(
                    domain_id,
                    &newly_sealed,
                    &seal_set,
                    cold_records,
                );
            }
            self.refresh_child_freeze_states(domain_id);
            cid
        } else {
            let parent_id = match &record.op {
                crate::domain::DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
                _ => return Err(KernelError::UnknownDomain),
            };
            let parent = parent_id.and_then(|pid| self.domains.get(&pid));
            let state =
                DomainState::from_genesis_with_replay(record, &self.users, parent, replay_prefix)?;
            let cid = state.head();
            self.domains.insert(domain_id, state);
            cid
        };
        self.bump_retention_gen();
        Ok(cid)
    }

    /// Computes the set of historical `DomainControlId`s within `records` that are strictly
    /// hash-chained ancestors (via `prev`) of a validly signed control record authored by a
    /// currently active device in `self.users`.
    ///
    /// Used during batch sync / onboarding so historical chains signed by subsequently retired
    /// devices remain replayable ONLY when certified by an active-signed successor, while any
    /// uncertified tip or lone `Genesis` signed by a retired device is rejected.
    pub fn certified_replay_prefix_ids(
        &self,
        records: &[DomainControlRecordV1],
    ) -> BTreeSet<DomainControlId> {
        let mut by_id: BTreeMap<DomainControlId, (Option<DomainControlId>, bool)> = BTreeMap::new();
        let mut active_tips: Vec<DomainControlId> = Vec::new();
        for rec in records {
            let cid = rec.control_id();
            let active_signed = self
                .users
                .get(&rec.author.user)
                .is_some_and(|u| u.is_device_active(rec.author.device))
                && rec.verify_signature().is_ok();
            by_id.insert(cid, (rec.prev, active_signed));
            if active_signed {
                active_tips.push(cid);
            }
        }
        let mut certified_ancestors = BTreeSet::new();
        for tip in active_tips {
            let mut cur = by_id.get(&tip).and_then(|(prev, _)| *prev);
            let mut steps = 0usize;
            while let Some(prev_id) = cur {
                if steps >= records.len() || !certified_ancestors.insert(prev_id) {
                    break;
                }
                steps += 1;
                cur = by_id.get(&prev_id).and_then(|(p, _)| *p);
            }
        }
        certified_ancestors
    }

    /// Order-independent seal reconciliation across BOTH hot and cold records: whenever a
    /// `DomainControlRecordV1` seals one or more historical phases, evict any already-admitted
    /// hot or cold records in those phases that are NOT covered by the authoritative `HistorySeal`
    /// (plus all hot/cold causal descendants), update `cold_record_count`/`cold_records_digest`,
    /// queue atomic cold-row deletions for the next checkpoint Barrier 2, and rebuild derived state.
    fn reconcile_sealed_objects_with_cold(
        &mut self,
        domain_id: AccessDomainId,
        newly_sealed: &[DomainControlId],
        seal_set: &BTreeSet<RecordId>,
        cold_records: &[ColdSealRecordMeta],
    ) {
        if newly_sealed.is_empty() {
            return;
        }
        let newly_sealed_set: BTreeSet<DomainControlId> = newly_sealed.iter().copied().collect();
        let mut cold_by_obj: BTreeMap<ObjectId, Vec<&ColdSealRecordMeta>> = BTreeMap::new();
        for c in cold_records {
            cold_by_obj.entry(c.object).or_default().push(c);
        }

        let range_start = (domain_id, ObjectId::from_bytes([0u8; 32]));
        let range_end = (domain_id, ObjectId::from_bytes([0xFF; 32]));
        let mut empty_objects = Vec::new();
        let mut all_evicted: Vec<(ObjectId, RecordId)> = Vec::new();
        for (&(d, obj_id), obj) in self.objects.range_mut(range_start..=range_end) {
            let obj_cold = cold_by_obj.get(&obj_id).map_or(&[][..], Vec::as_slice);
            let mut evicted: BTreeSet<RecordId> = BTreeSet::new();
            for (&rid, (rec, _, _)) in &obj.admitted_records {
                if newly_sealed_set.contains(&rec.context.policy_phase) && !seal_set.contains(&rid)
                {
                    evicted.insert(rid);
                }
            }
            for c in obj_cold {
                if newly_sealed_set.contains(&c.policy_phase) && !seal_set.contains(&c.record_id) {
                    evicted.insert(c.record_id);
                }
            }
            if evicted.is_empty() {
                continue;
            }
            // Transitively evict any hot OR cold causal descendant depending on an evicted parent.
            let mut children: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
            for (&rid, (rec, _, _)) in &obj.admitted_records {
                for &p in rec.context.parents.iter() {
                    children.entry(p).or_default().push(rid);
                }
            }
            for c in obj_cold {
                for &p in &c.parents {
                    children.entry(p).or_default().push(c.record_id);
                }
            }
            let mut stack: Vec<RecordId> = evicted.iter().copied().collect();
            while let Some(cur) = stack.pop() {
                if let Some(ch) = children.get(&cur) {
                    for &child in ch {
                        if evicted.insert(child) {
                            stack.push(child);
                        }
                    }
                }
            }
            // Decrement old domain blob refcounts before mutating/evicting `obj.active_refs`.
            for refs in obj.active_refs.values() {
                adjust_domain_blob_refs(&mut self.domain_blob_refcounts, d, refs, false);
            }
            let cold_id_set: BTreeSet<RecordId> = obj_cold.iter().map(|c| c.record_id).collect();
            let mut hot_changed = false;
            for rid in &evicted {
                if obj.admitted_records.remove(rid).is_some() {
                    hot_changed = true;
                }
                obj.genesis_record_ids.remove(rid);
                self.record_index.remove(&(d, *rid));
                if cold_id_set.contains(rid) {
                    obj.cold_record_count = obj.cold_record_count.saturating_sub(1);
                    let fp = cold_record_fingerprint(*rid);
                    xor_digest_in_place(&mut obj.cold_records_digest, &fp);
                }
                all_evicted.push((obj_id, *rid));
            }
            if obj.genesis_record_ids.is_empty()
                || (obj.admitted_records.is_empty() && obj.cold_record_count == 0)
            {
                // Object is completely evicted: also mark & queue deletion for any remaining records.
                for &rem_rid in obj.admitted_records.keys() {
                    self.record_index.remove(&(d, rem_rid));
                    all_evicted.push((obj_id, rem_rid));
                }
                for c in obj_cold {
                    if !evicted.contains(&c.record_id) {
                        all_evicted.push((obj_id, c.record_id));
                    }
                }
                empty_objects.push((d, obj_id));
            } else {
                if hot_changed {
                    obj.rebuild_derived_state();
                }
                for refs in obj.active_refs.values() {
                    adjust_domain_blob_refs(&mut self.domain_blob_refcounts, d, refs, true);
                }
            }
        }
        for key in empty_objects {
            self.objects.remove(&key);
        }
        for (obj_id, rid) in all_evicted {
            self.pending_cold_deletes.insert((domain_id, obj_id, rid));
            self.mark_deterministically_rejected(rid);
        }
        // Prune stale `PendingDependency` entries whose phase is now sealed so they never
        // permanently paralyze node-wide conservative GC.
        let mut resolved_pending = Vec::new();
        for (&rid, &(d, phase)) in &self.pending_records {
            if d == domain_id && newly_sealed_set.contains(&phase) {
                resolved_pending.push((rid, seal_set.contains(&rid)));
            }
        }
        for (rid, is_allowed) in resolved_pending {
            if is_allowed {
                self.record_states.remove(&rid);
                self.clear_pending_entry(rid);
            } else {
                self.mark_deterministically_rejected(rid);
            }
        }
        // Clear any prior pre-seal `DeterministicallyRejected` cache (e.g. `DeviceRetired` before
        // seal arrival) for records explicitly authorized by an authoritative `HistorySeal` so
        // reverse-order historical catchup (`child` before `parent`) returns `PendingDependency`
        // instead of spuriously rejecting `child`.
        for &rid in seal_set.iter() {
            if self.record_states.get(&rid)
                == Some(&RecordAdmissionState::DeterministicallyRejected)
            {
                self.record_states.remove(&rid);
            }
        }
    }

    fn refresh_child_freeze_states(&mut self, updated_parent_id: AccessDomainId) {
        let Some(parent_state) = self.domains.remove(&updated_parent_id) else {
            return;
        };
        for state in self.domains.values_mut() {
            if state.genesis().parent_domain() == Some(updated_parent_id) {
                state.evaluate_parent_freeze(Some(&parent_state));
            }
        }
        self.domains.insert(updated_parent_id, parent_state);
    }

    pub fn is_publish_blocked_by_barrier(&self, domain_id: AccessDomainId) -> bool {
        let Some(dom) = self.domains.get(&domain_id) else {
            return true;
        };
        let parent = dom
            .genesis()
            .parent_domain()
            .and_then(|pid| self.domains.get(&pid));
        dom.is_frozen() || dom.has_unrotated_parent_revocation(parent)
    }

    /// Returns all currently admitted record IDs for `(domain, phase)`, used to populate
    /// explicit `HistorySeal` sets when closing a phase.
    pub fn admitted_records_in_phase(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> CanonicalSet<RecordId> {
        let start = (domain, ObjectId::from_bytes([0u8; 32]));
        let end = (domain, ObjectId::from_bytes([0xFF; 32]));
        let mut ids = Vec::new();
        for (_, obj) in self.objects.range(start..=end) {
            for (&rid, (signed, _, _)) in &obj.admitted_records {
                if signed.context.policy_phase == phase {
                    ids.push(rid);
                }
            }
        }
        CanonicalSet::new(ids)
    }

    /// Returns all currently admitted record IDs across EVERY unsealed phase in `domain`
    /// up to `up_to_control` (inclusive), sorted and deduplicated, for phase sealing.
    pub fn admitted_records_in_unsealed_phases(
        &self,
        domain: AccessDomainId,
        up_to_control: Option<DomainControlId>,
    ) -> Vec<RecordId> {
        let Some(dom) = self.domains.get(&domain) else {
            return Vec::new();
        };
        let max_seq = up_to_control
            .and_then(|cid| dom.seq_of(cid))
            .unwrap_or_else(|| dom.control_count().saturating_sub(1));
        let start = (domain, ObjectId::from_bytes([0u8; 32]));
        let end = (domain, ObjectId::from_bytes([0xFF; 32]));
        let mut ids = Vec::new();
        for (_, obj) in self.objects.range(start..=end) {
            for (&rid, (signed, _, _)) in &obj.admitted_records {
                let p = signed.context.policy_phase;
                if dom.sealed_phases().contains_key(&p) {
                    continue;
                }
                if dom.seq_of(p).is_some_and(|seq| seq <= max_seq) {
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
            BaseWritePolicy::Group(g) => domain.is_user_in_group_at(phase, g, author),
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
            .genesis()
            .parent_domain()
            .and_then(|pid| self.domains.get(&pid));
        if dom.is_frozen() || dom.has_unrotated_parent_revocation(parent) {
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
            .write_grants()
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
            dom.head(),
            parent,
            base_policy,
            user,
            genesis.creator_user,
        )
    }

    /// Pure read-only validation phase of record admission (zero `Kernel`/`DomainState` cloning).
    /// Pair with [`Kernel::commit_prepared_accept`] after durable WAL persistence.
    pub fn prepare_accept_record(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
    ) -> PreparedRecordAccept {
        self.prepare_accept_record_internal(record, origin, None, None, false)
    }

    /// Cold-tier-aware pure read-only admission preparation.
    /// When `cold_meta` is `None` for a record or parent belonging to an object with evicted cold
    /// records, emits `NeedsColdLookup` so the substrate can resolve cold metadata via `multi_get`
    /// without breaking the synchronous, zero-I/O kernel boundary.
    pub fn prepare_accept_record_with_cold_ctx(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        cold_meta: Option<&BTreeMap<RecordId, Option<ColdRecordMeta>>>,
    ) -> PreparedRecordAccept {
        self.prepare_accept_record_internal(record, origin, None, cold_meta, true)
    }

    /// Zero-clone batch admission preparation using a lightweight per-batch overlay so causal
    /// chains within a single sync/group-commit batch validate atomically without cloning `Kernel`.
    pub fn prepare_accept_batch(
        &self,
        records: Vec<SignedRecordV1>,
        origin: AdmissionOrigin,
        cold_meta: Option<&BTreeMap<RecordId, Option<ColdRecordMeta>>>,
    ) -> BatchPrepareOutcome {
        let mut overlay = BatchOverlay::default();
        let mut items = Vec::with_capacity(records.len());
        let mut cold_requests = BTreeSet::new();

        for record in records {
            let prepared = self.prepare_accept_record_internal(
                record,
                origin,
                Some(&overlay),
                cold_meta,
                true,
            );
            match &prepared.kind {
                PreparedAcceptKind::NeedsColdLookup { requests, .. } => {
                    for &req in requests {
                        cold_requests.insert(req);
                    }
                }
                PreparedAcceptKind::AdmitGenesisNew {
                    record_id,
                    record,
                    plaintext,
                    ..
                } => {
                    if let RecordBodyV1::Genesis { spec, .. } = plaintext.body() {
                        let key = (record.context.domain, record.context.object);
                        let entry = overlay.objects.entry(key).or_default();
                        entry.genesis = Some(spec.clone());
                        entry.genesis_ids.insert(*record_id);
                        entry.records.insert(*record_id, (RefScope::Object, 0));
                        overlay
                            .record_states
                            .insert(*record_id, RecordAdmissionState::Admitted);
                    }
                }
                PreparedAcceptKind::AdmitGenesisReplay {
                    record_id, record, ..
                } => {
                    let key = (record.context.domain, record.context.object);
                    let entry = overlay.objects.entry(key).or_default();
                    entry.genesis_ids.insert(*record_id);
                    entry.records.insert(*record_id, (RefScope::Object, 0));
                    overlay
                        .record_states
                        .insert(*record_id, RecordAdmissionState::Admitted);
                }
                PreparedAcceptKind::AdmitAppend {
                    record_id,
                    record,
                    scope,
                    causal_height,
                    ..
                } => {
                    let key = (record.context.domain, record.context.object);
                    let entry = overlay.objects.entry(key).or_default();
                    entry.records.insert(*record_id, (*scope, *causal_height));
                    overlay
                        .record_states
                        .insert(*record_id, RecordAdmissionState::Admitted);
                }
                PreparedAcceptKind::Rejected { record_id, .. } => {
                    overlay
                        .record_states
                        .insert(*record_id, RecordAdmissionState::DeterministicallyRejected);
                }
                PreparedAcceptKind::PendingRecorded {
                    record_id,
                    domain,
                    policy_phase,
                    ..
                } => {
                    overlay.record_states.insert(
                        *record_id,
                        RecordAdmissionState::PendingDependency {
                            domain: *domain,
                            policy_phase: *policy_phase,
                        },
                    );
                }
                PreparedAcceptKind::AlreadyAdmitted { .. }
                | PreparedAcceptKind::PendingTransient { .. }
                | PreparedAcceptKind::LocalWork(_) => {}
            }
            items.push(prepared);
        }

        if !cold_requests.is_empty() {
            return BatchPrepareOutcome::NeedsColdLookup(cold_requests.into_iter().collect());
        }
        BatchPrepareOutcome::Ready(PreparedBatchAccept { items })
    }

    fn prepare_accept_record_internal(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        overlay: Option<&BatchOverlay>,
        cold_meta: Option<&BTreeMap<RecordId, Option<ColdRecordMeta>>>,
        allow_cold_lookup: bool,
    ) -> PreparedRecordAccept {
        let record_id = record.record_id();
        let obj_key = (record.context.domain, record.context.object);
        let state_of = |rid: RecordId| -> Option<RecordAdmissionState> {
            overlay
                .and_then(|ov| ov.record_states.get(&rid).copied())
                .or_else(|| self.record_states.get(&rid).copied())
        };
        if state_of(record_id) == Some(RecordAdmissionState::Admitted) {
            let scope = overlay
                .and_then(|ov| ov.objects.get(&obj_key))
                .and_then(|o| o.records.get(&record_id).map(|(s, _)| *s))
                .or_else(|| {
                    self.objects
                        .get(&obj_key)
                        .and_then(|o| o.admitted_records.get(&record_id))
                        .map(|(_, _, s)| *s)
                })
                .unwrap_or(RefScope::Object);
            return PreparedRecordAccept {
                kind: PreparedAcceptKind::AlreadyAdmitted { record_id, scope },
            };
        }

        // If this object has cold-tiered records, check whether `record_id` was already admitted
        // and evicted into cold storage before re-verifying or duplicating it.
        if let Some(obj) = self.objects.get(&obj_key)
            && obj.has_cold_records()
            && allow_cold_lookup
        {
            match cold_meta.and_then(|m| m.get(&record_id)) {
                Some(Some(meta)) => {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::AlreadyAdmitted {
                            record_id,
                            scope: meta.scope,
                        },
                    };
                }
                Some(None) => {}
                None => {
                    let mut reqs = vec![ColdLookupRequest {
                        domain: record.context.domain,
                        object: record.context.object,
                        record_id,
                    }];
                    for &p in record.context.parents.iter() {
                        let in_hot = obj.admitted_records.contains_key(&p)
                            || overlay
                                .and_then(|ov| ov.objects.get(&obj_key))
                                .is_some_and(|o| o.records.contains_key(&p));
                        if !in_hot && !cold_meta.is_some_and(|m| m.contains_key(&p)) {
                            reqs.push(ColdLookupRequest {
                                domain: record.context.domain,
                                object: record.context.object,
                                record_id: p,
                            });
                        }
                    }
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::NeedsColdLookup {
                            record_id,
                            requests: reqs,
                        },
                    };
                }
            }
        }

        // 1. Outer signature check
        if let Err(err) = record.verify_outer_signature() {
            return PreparedRecordAccept {
                kind: PreparedAcceptKind::Rejected { record_id, err },
            };
        }

        let Some(domain) = self.domains.get(&record.context.domain) else {
            // Do NOT pollute `record_states` for unknown domains (prevents cross-domain GC paralysis);
            // sync stages out-of-order records in its bounded durable PendingDependency queue.
            return PreparedRecordAccept {
                kind: PreparedAcceptKind::PendingTransient { record_id },
            };
        };
        let parent_domain = domain
            .genesis()
            .parent_domain()
            .and_then(|pid| self.domains.get(&pid));

        // Ensure referenced policy_phase exists in domain control history.
        // Never record `PendingRecorded` for an unknown `policy_phase`: a forged random phase
        // can never be matched by `HistorySeal` and would permanently paralyze GC.
        if !domain.has_control(record.context.policy_phase) {
            return PreparedRecordAccept {
                kind: PreparedAcceptKind::PendingTransient { record_id },
            };
        }

        let Some(user_state) = self.users.get(&record.context.author.user) else {
            if domain.was_user_ever_member(record.context.author.user) {
                // Legitimate domain member whose UserControl chain hasn't arrived yet: stage
                // as PendingDependency instead of falsely poisoning record_states with UnknownUser!
                return PreparedRecordAccept {
                    kind: PreparedAcceptKind::PendingTransient { record_id },
                };
            }
            return PreparedRecordAccept {
                kind: PreparedAcceptKind::Rejected {
                    record_id,
                    err: KernelError::UnknownUser,
                },
            };
        };

        // 2. Explicit `HistorySeal` & Frozen / Pre-Rotation Barrier adjudication (separated by Local vs Remote!)
        // Check `HistorySeal` BEFORE `is_device_active` so legitimately sealed historical
        // records remain replayable even after the author's old device was retired; unsealed
        // writes still strictly require a currently active device!
        let sealed_entry = domain.sealed_phases().get(&record.context.policy_phase);
        if let Some(allowed_set) = sealed_entry {
            if !allowed_set.contains(&record_id) {
                return match origin {
                    AdmissionOrigin::Local => PreparedRecordAccept {
                        kind: PreparedAcceptKind::LocalWork(Box::new(LocalWorkEntry {
                            reason: LocalWorkReason::ClosedPhase,
                            record,
                        })),
                    },
                    AdmissionOrigin::Remote => PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::ClosedPhase,
                        },
                    },
                };
            }
            if !user_state.was_device_ever_authorized(record.context.author.device) {
                return PreparedRecordAccept {
                    kind: PreparedAcceptKind::Rejected {
                        record_id,
                        err: KernelError::DeviceRetired,
                    },
                };
            }
            // Record IS covered by `HistorySeal` from an ever-authorized device: allow historical catchup!
        } else {
            if !user_state.is_device_active(record.context.author.device) {
                return PreparedRecordAccept {
                    kind: PreparedAcceptKind::Rejected {
                        record_id,
                        err: KernelError::DeviceRetired,
                    },
                };
            }
            // Phase is NOT sealed yet -> enforce fail-closed Frozen / pre-rotation barrier!
            let barrier_reason = if domain.is_frozen() {
                Some(LocalWorkReason::DomainFrozen)
            } else if domain.has_unrotated_parent_revocation(parent_domain) {
                Some(LocalWorkReason::PreRotationBarrierActive)
            } else {
                None
            };
            if let Some(reason) = barrier_reason {
                return match origin {
                    AdmissionOrigin::Local => PreparedRecordAccept {
                        kind: PreparedAcceptKind::LocalWork(Box::new(LocalWorkEntry {
                            reason,
                            record,
                        })),
                    },
                    AdmissionOrigin::Remote => {
                        // First reject obviously unauthorized writers at this phase immediately.
                        if domain
                            .effective_role_at_phase(
                                record.context.author.user,
                                record.context.policy_phase,
                                parent_domain,
                            )
                            .is_none()
                        {
                            return PreparedRecordAccept {
                                kind: PreparedAcceptKind::Rejected {
                                    record_id,
                                    err: KernelError::Unauthorized,
                                },
                            };
                        }
                        // Hold remote unsealed tainted record in PendingDependency until rotation/HistorySeal decides!
                        PreparedRecordAccept {
                            kind: PreparedAcceptKind::PendingRecorded {
                                record_id,
                                domain: record.context.domain,
                                policy_phase: record.context.policy_phase,
                                missing_parents: Vec::new(),
                            },
                        }
                    }
                };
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
                    parent_domain,
                )
                .is_some()
            {
                return PreparedRecordAccept {
                    kind: PreparedAcceptKind::PendingRecorded {
                        record_id,
                        domain: record.context.domain,
                        policy_phase: record.context.policy_phase,
                        missing_parents: Vec::new(),
                    },
                };
            }
            return PreparedRecordAccept {
                kind: PreparedAcceptKind::PendingTransient { record_id },
            };
        };

        let plaintext = match record.open_plaintext(phase_secret) {
            Ok(pt) => pt,
            Err(err) => {
                return PreparedRecordAccept {
                    kind: PreparedAcceptKind::Rejected { record_id, err },
                };
            }
        };

        let phase = record.context.policy_phase;

        // Evaluate WriteGrant against the per-phase snapshot for order-independent replay!
        let has_valid_grant = record.context.write_grant.is_some_and(|gid| {
            domain.write_grant_at(phase, gid).is_some_and(|g| {
                g.object == record.context.object && g.grantee == record.context.author.user
            })
        });

        let obj_exists = self.objects.contains_key(&obj_key)
            || overlay
                .and_then(|ov| ov.objects.get(&obj_key))
                .is_some_and(|o| o.genesis.is_some());

        match plaintext.body() {
            RecordBodyV1::Genesis {
                spec,
                initial_payload,
            } => {
                if !record.context.parents.is_empty() {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::InvalidBodyForParents,
                        },
                    };
                }
                // Immutable ObjectId derivation check.
                if spec.derive_object_id(record.context.domain) != record.context.object
                    || spec.creator_user != record.context.author.user
                {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::InvalidGenesisBinding,
                        },
                    };
                }
                if let Some(payload) = initial_payload
                    && let Err(err) = payload.validate(record.context.domain)
                {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected { record_id, err },
                    };
                }

                // EffectiveAuth check at this record's `policy_phase` and locked `parent_control_anchor`.
                let Some(author_role) = domain.effective_role_at_phase(
                    record.context.author.user,
                    phase,
                    parent_domain,
                ) else {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::Unauthorized,
                        },
                    };
                };
                if !author_role.can_edit() && !has_valid_grant {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::Unauthorized,
                        },
                    };
                }

                if obj_exists {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::AdmitGenesisReplay {
                            record_id,
                            record: Box::new(record),
                            plaintext: Box::new(plaintext),
                        },
                    };
                }

                let same_domain_refs: Vec<RetentionRef> = plaintext
                    .retained_refs()
                    .iter()
                    .filter(|r| match r {
                        RetentionRef::Object { domain: d, .. } => *d == record.context.domain,
                        RetentionRef::Blob(b) => b.domain() == record.context.domain,
                    })
                    .cloned()
                    .collect();

                PreparedRecordAccept {
                    kind: PreparedAcceptKind::AdmitGenesisNew {
                        record_id,
                        record: Box::new(record),
                        plaintext: Box::new(plaintext),
                        same_domain_refs,
                    },
                }
            }
            RecordBodyV1::Append { payload } => {
                if record.context.parents.is_empty() {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::InvalidBodyForParents,
                        },
                    };
                }
                if let Err(err) = payload.validate(record.context.domain) {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected { record_id, err },
                    };
                }

                // Author MUST hold an active effective role at `phase` BEFORE any object-missing
                // `PendingDependency` staging (prevents non-members from poisoning GC).
                let Some(author_role) = domain.effective_role_at_phase(
                    record.context.author.user,
                    phase,
                    parent_domain,
                ) else {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::Unauthorized,
                        },
                    };
                };

                // If ANY referenced parent is already deterministically rejected (e.g., evicted
                // by `HistorySeal` or invalid), this append can never be admitted: reject
                // fail-closed instead of wedging `PendingDependency` and paralyzing GC.
                if record
                    .context
                    .parents
                    .iter()
                    .any(|&p| state_of(p) == Some(RecordAdmissionState::DeterministicallyRejected))
                {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::ClosedPhase,
                        },
                    };
                }

                let existing_obj = self.objects.get(&obj_key);
                let overlay_obj = overlay.and_then(|ov| ov.objects.get(&obj_key));
                let Some(genesis) = existing_obj
                    .map(|o| &o.genesis)
                    .or_else(|| overlay_obj.and_then(|o| o.genesis.as_ref()))
                else {
                    // Only writers (Editors+ or valid WriteGrant holders) may record durable
                    // `PendingRecorded` dependencies for a missing object; read-only Viewers
                    // stage transiently so they cannot poison GC with fabricated ObjectIds.
                    if !author_role.can_edit() && !has_valid_grant {
                        return PreparedRecordAccept {
                            kind: PreparedAcceptKind::PendingTransient { record_id },
                        };
                    }
                    let missing = record.context.parents.as_slice().to_vec();
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::PendingRecorded {
                            record_id,
                            domain: record.context.domain,
                            policy_phase: record.context.policy_phase,
                            missing_parents: missing,
                        },
                    };
                };

                // Immutable `NO_COMPRESSION` enforcement on every Append!
                if let Err(err) = validate_no_compression_flag(
                    genesis.flags,
                    Some(payload),
                    plaintext.retained_refs().as_slice(),
                ) {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected { record_id, err },
                    };
                }

                if record.context.parents.len() > genesis.dag_policy.max_parents() {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::Rejected {
                            record_id,
                            err: KernelError::InvalidParentCount,
                        },
                    };
                }

                // Strict `WritePolicy <-> subkey <-> RefScope` bijection + O(1) self-certified SubkeyClaimV1.
                let scope = match genesis.write_policy {
                    WritePolicy::Direct(base) => {
                        if plaintext.subkey().is_some() {
                            return PreparedRecordAccept {
                                kind: PreparedAcceptKind::Rejected {
                                    record_id,
                                    err: KernelError::SubkeyForbidden,
                                },
                            };
                        }
                        let base_ok = Self::check_base_write_policy(
                            domain,
                            phase,
                            parent_domain,
                            base,
                            record.context.author.user,
                            genesis.creator_user,
                        );
                        if !base_ok && !has_valid_grant {
                            return PreparedRecordAccept {
                                kind: PreparedAcceptKind::Rejected {
                                    record_id,
                                    err: KernelError::Unauthorized,
                                },
                            };
                        }
                        RefScope::Object
                    }
                    WritePolicy::SubkeyAuthorOnly { base } => {
                        let Some(claim) = plaintext.subkey() else {
                            return PreparedRecordAccept {
                                kind: PreparedAcceptKind::Rejected {
                                    record_id,
                                    err: KernelError::SubkeyRequired,
                                },
                            };
                        };
                        let base_ok = Self::check_base_write_policy(
                            domain,
                            phase,
                            parent_domain,
                            base,
                            record.context.author.user,
                            genesis.creator_user,
                        );
                        let is_admin = domain
                            .effective_role_at_phase(
                                record.context.author.user,
                                phase,
                                parent_domain,
                            )
                            .is_some_and(crate::domain::Role::is_manager_or_owner);
                        // Delegated WriteGrant satisfies base access, NEVER another author's subkey ownership.
                        let owner_ok = record.context.author.user == claim.owner_user || is_admin;
                        if (!base_ok && !has_valid_grant) || !owner_ok {
                            return PreparedRecordAccept {
                                kind: PreparedAcceptKind::Rejected {
                                    record_id,
                                    err: KernelError::SubkeyUnauthorized,
                                },
                            };
                        }
                        RefScope::Subkey(
                            claim.subkey_id(record.context.domain, record.context.object),
                        )
                    }
                };

                // Resolve every parent across hot RAM, current batch overlay, and cold metadata.
                let has_cold = existing_obj.is_some_and(ObjectState::has_cold_records);
                let mut missing_parents = Vec::new();
                let mut need_cold_parents = Vec::new();
                let mut max_parent_height = 0u64;
                let mut superseded_parents = Vec::new();

                for &p in record.context.parents.iter() {
                    if let Some((p_scope, p_height)) = overlay_obj
                        .and_then(|o| o.records.get(&p).copied())
                        .or_else(|| {
                            existing_obj.and_then(|o| {
                                o.admitted_records.get(&p).map(|(_, _, s)| {
                                    (*s, o.causal_height.get(&p).copied().unwrap_or(0))
                                })
                            })
                        })
                    {
                        max_parent_height = max_parent_height.max(p_height);
                        if p_scope == scope {
                            superseded_parents.push(p);
                        }
                    } else if has_cold && allow_cold_lookup {
                        match cold_meta.and_then(|m| m.get(&p)) {
                            Some(Some(meta)) => {
                                max_parent_height = max_parent_height.max(meta.causal_height);
                                if meta.scope == scope {
                                    superseded_parents.push(p);
                                }
                            }
                            Some(None) => missing_parents.push(p),
                            None => need_cold_parents.push(ColdLookupRequest {
                                domain: record.context.domain,
                                object: record.context.object,
                                record_id: p,
                            }),
                        }
                    } else {
                        missing_parents.push(p);
                    }
                }

                if !need_cold_parents.is_empty() {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::NeedsColdLookup {
                            record_id,
                            requests: need_cold_parents,
                        },
                    };
                }

                if !missing_parents.is_empty() {
                    return PreparedRecordAccept {
                        kind: PreparedAcceptKind::PendingRecorded {
                            record_id,
                            domain: record.context.domain,
                            policy_phase: record.context.policy_phase,
                            missing_parents,
                        },
                    };
                }

                if scope == RefScope::Object
                    && let Some(obj) = existing_obj
                {
                    for &gid in &obj.genesis_record_ids {
                        if obj.active_refs.contains_key(&(RefScope::Object, gid))
                            && !superseded_parents.contains(&gid)
                        {
                            superseded_parents.push(gid);
                        }
                    }
                }

                let same_domain_refs: Vec<RetentionRef> = plaintext
                    .retained_refs()
                    .iter()
                    .filter(|r| match r {
                        RetentionRef::Object { domain: d, .. } => *d == record.context.domain,
                        RetentionRef::Blob(b) => b.domain() == record.context.domain,
                    })
                    .cloned()
                    .collect();

                PreparedRecordAccept {
                    kind: PreparedAcceptKind::AdmitAppend {
                        record_id,
                        record: Box::new(record),
                        plaintext: Box::new(plaintext),
                        scope,
                        causal_height: max_parent_height.saturating_add(1),
                        superseded_parents,
                        same_domain_refs,
                    },
                }
            }
        }
    }

    /// Commits a previously prepared record admission plan in-place with zero `Kernel` cloning.
    pub fn commit_prepared_accept(&mut self, prepared: PreparedRecordAccept) -> AcceptOutcome {
        match prepared.kind {
            PreparedAcceptKind::NeedsColdLookup { record_id, .. } => {
                AcceptOutcome::PendingDependency {
                    record_id,
                    missing_parents: Vec::new(),
                }
            }
            PreparedAcceptKind::AlreadyAdmitted { record_id, scope } => AcceptOutcome::Admitted {
                record_id,
                scope,
                superseded_parents: Vec::new(),
                new_refs: Vec::new(),
                is_genesis_idempotent_replay: false,
            },
            PreparedAcceptKind::PendingTransient { record_id } => {
                AcceptOutcome::PendingDependency {
                    record_id,
                    missing_parents: Vec::new(),
                }
            }
            PreparedAcceptKind::PendingRecorded {
                record_id,
                domain,
                policy_phase,
                missing_parents,
            } => {
                self.mark_pending_dependency(
                    record_id,
                    domain,
                    policy_phase,
                    missing_parents.clone(),
                );
                AcceptOutcome::PendingDependency {
                    record_id,
                    missing_parents,
                }
            }
            PreparedAcceptKind::Rejected { record_id, err } => {
                self.mark_deterministically_rejected(record_id);
                AcceptOutcome::DeterministicallyRejected(err)
            }
            PreparedAcceptKind::LocalWork(entry) => {
                self.local_works.push((*entry).clone());
                self.bump_retention_gen();
                AcceptOutcome::RoutedToLocalWork(entry)
            }
            PreparedAcceptKind::AdmitGenesisReplay {
                record_id,
                record,
                plaintext,
            } => {
                let record = *record;
                let plaintext = *plaintext;
                let obj_key = (record.context.domain, record.context.object);
                if let Some(existing) = self.objects.get_mut(&obj_key) {
                    existing.genesis_record_ids.insert(record_id);
                    existing
                        .admitted_records
                        .insert(record_id, (record, plaintext, RefScope::Object));
                    existing.causal_height.insert(record_id, 0);
                    let has_non_genesis =
                        existing.total_admitted_count() > existing.genesis_record_ids.len() as u64;
                    if !has_non_genesis {
                        existing.tips.clear();
                        if let Some(&canonical_gid) = existing.genesis_record_ids.iter().next() {
                            existing.tips.insert(canonical_gid);
                        }
                    }
                    self.record_index.insert((obj_key.0, record_id), obj_key.1);
                    self.record_states
                        .insert(record_id, RecordAdmissionState::Admitted);
                    self.clear_pending_entry(record_id);
                    AcceptOutcome::Admitted {
                        record_id,
                        scope: RefScope::Object,
                        superseded_parents: Vec::new(),
                        new_refs: Vec::new(),
                        is_genesis_idempotent_replay: true,
                    }
                } else {
                    AcceptOutcome::DeterministicallyRejected(KernelError::UnknownObject)
                }
            }
            PreparedAcceptKind::AdmitGenesisNew {
                record_id,
                record,
                plaintext,
                same_domain_refs,
            } => {
                let record = *record;
                let plaintext = *plaintext;
                let obj_key = (record.context.domain, record.context.object);
                let RecordBodyV1::Genesis { spec, .. } = plaintext.body() else {
                    return AcceptOutcome::DeterministicallyRejected(
                        KernelError::InvalidBodyForParents,
                    );
                };
                let spec_clone = spec.clone();
                let mut active_refs = BTreeMap::new();
                if !same_domain_refs.is_empty() {
                    adjust_domain_blob_refs(
                        &mut self.domain_blob_refcounts,
                        obj_key.0,
                        &same_domain_refs,
                        true,
                    );
                    active_refs.insert((RefScope::Object, record_id), same_domain_refs.clone());
                }
                let mut admitted_records = BTreeMap::new();
                admitted_records.insert(record_id, (record, plaintext, RefScope::Object));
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
                        genesis: spec_clone,
                        genesis_record_ids,
                        admitted_records,
                        tips,
                        causal_height,
                        active_refs,
                        cold_record_count: 0,
                        cold_records_digest: [0u8; 32],
                    },
                );
                self.record_index.insert((obj_key.0, record_id), obj_key.1);
                self.record_states
                    .insert(record_id, RecordAdmissionState::Admitted);
                self.clear_pending_entry(record_id);
                self.bump_retention_gen();
                AcceptOutcome::Admitted {
                    record_id,
                    scope: RefScope::Object,
                    superseded_parents: Vec::new(),
                    new_refs: same_domain_refs,
                    is_genesis_idempotent_replay: false,
                }
            }
            PreparedAcceptKind::AdmitAppend {
                record_id,
                record,
                plaintext,
                scope,
                causal_height,
                superseded_parents,
                same_domain_refs,
            } => {
                let record = *record;
                let plaintext = *plaintext;
                let obj_key = (record.context.domain, record.context.object);
                // Mutate ObjectState with O(1) Native Same-Scope Parent Supersession.
                let Some(obj) = self.objects.get_mut(&obj_key) else {
                    return AcceptOutcome::DeterministicallyRejected(KernelError::UnknownObject);
                };

                for &p in record.context.parents.iter() {
                    obj.tips.remove(&p);
                }
                let mut final_superseded = superseded_parents;
                for &p in &final_superseded {
                    if let Some(removed_refs) = obj.active_refs.remove(&(scope, p)) {
                        adjust_domain_blob_refs(
                            &mut self.domain_blob_refcounts,
                            obj_key.0,
                            &removed_refs,
                            false,
                        );
                    }
                }
                // Any non-genesis Append causally supersedes all alternate encapsulations of the
                // immutable Genesis as tips; RefScope::Object appends also supersede initial refs.
                for &gid in &obj.genesis_record_ids {
                    obj.tips.remove(&gid);
                    if scope == RefScope::Object
                        && let Some(removed_refs) = obj.active_refs.remove(&(RefScope::Object, gid))
                    {
                        adjust_domain_blob_refs(
                            &mut self.domain_blob_refcounts,
                            obj_key.0,
                            &removed_refs,
                            false,
                        );
                        if !final_superseded.contains(&gid) {
                            final_superseded.push(gid);
                        }
                    }
                }

                if !same_domain_refs.is_empty() {
                    adjust_domain_blob_refs(
                        &mut self.domain_blob_refcounts,
                        obj_key.0,
                        &same_domain_refs,
                        true,
                    );
                    obj.active_refs
                        .insert((scope, record_id), same_domain_refs.clone());
                }
                obj.tips.insert(record_id);
                obj.causal_height.insert(record_id, causal_height);
                obj.admitted_records
                    .insert(record_id, (record, plaintext, scope));
                self.record_index.insert((obj_key.0, record_id), obj_key.1);
                self.record_states
                    .insert(record_id, RecordAdmissionState::Admitted);
                self.clear_pending_entry(record_id);
                self.bump_retention_gen();

                AcceptOutcome::Admitted {
                    record_id,
                    scope,
                    superseded_parents: final_superseded,
                    new_refs: same_domain_refs,
                    is_genesis_idempotent_replay: false,
                }
            }
        }
    }

    /// Commits a previously prepared batch admission plan in exact order.
    pub fn commit_prepared_batch(&mut self, batch: PreparedBatchAccept) -> Vec<AcceptOutcome> {
        batch
            .items
            .into_iter()
            .map(|item| self.commit_prepared_accept(item))
            .collect()
    }

    /// Evicts oldest superseded non-tip, non-active-ref records from `(domain, object)` down to
    /// `hot_cap` and prunes their RAM entries from `record_index` and `record_states`.
    pub fn evict_cold_records(
        &mut self,
        domain: AccessDomainId,
        object: ObjectId,
        hot_cap: usize,
    ) -> usize {
        let Some(obj) = self.objects.get_mut(&(domain, object)) else {
            return 0;
        };
        let evicted = obj.evict_cold_records(hot_cap);
        let count = evicted.len();
        for meta in evicted {
            self.record_index.remove(&(domain, meta.record_id));
            self.record_states.remove(&meta.record_id);
        }
        count
    }

    /// Evicts excess cold records across all objects in RAM down to `hot_cap` per object.
    pub fn evict_all_cold_records(&mut self, hot_cap: usize) -> usize {
        let keys: Vec<(AccessDomainId, ObjectId)> = self
            .objects
            .iter()
            .filter_map(|(&k, obj)| (obj.admitted_records.len() > hot_cap).then_some(k))
            .collect();
        let mut total = 0usize;
        for (domain, object) in keys {
            total = total.saturating_add(self.evict_cold_records(domain, object, hot_cap));
        }
        total
    }

    /// Exports an authoritative, self-verifiable [`KernelCheckpointV1`] at `commit_seq`.
    /// Root domains are emitted strictly before child domains so restoration satisfies parent anchors.
    pub fn export_checkpoint(&self, commit_seq: u64) -> KernelCheckpointV1 {
        let mut users = Vec::new();
        for st in self.users.values() {
            users.extend(st.records().iter().cloned());
        }

        let mut domains = Vec::new();
        for dom in self.domains.values() {
            if dom.genesis().parent_domain().is_none() {
                domains.extend(dom.control_records().cloned());
            }
        }
        for dom in self.domains.values() {
            if dom.genesis().parent_domain().is_some() {
                domains.extend(dom.control_records().cloned());
            }
        }

        let mut objects = Vec::with_capacity(self.objects.len());
        for obj in self.objects.values() {
            objects.push(ObjectCheckpointV1 {
                domain: obj.domain,
                object: obj.object,
                genesis: obj.genesis.clone(),
                genesis_record_ids: obj.genesis_record_ids.iter().copied().collect(),
                hot_records: obj
                    .admitted_records
                    .values()
                    .map(|(rec, _, _)| rec.clone())
                    .collect(),
                tips: obj.tips.iter().copied().collect(),
                causal_heights: obj.causal_height.iter().map(|(&r, &h)| (r, h)).collect(),
                active_refs: obj
                    .active_refs
                    .iter()
                    .map(|(&(scope, rid), refs)| (scope, rid, refs.clone()))
                    .collect(),
                cold_record_count: obj.cold_record_count,
                cold_records_digest: obj.cold_records_digest,
            });
        }

        KernelCheckpointV1 {
            commit_seq,
            users,
            domains,
            objects,
            local_works: self.local_works.clone(),
            history_retained_chunks: self.history_retained_chunks.iter().copied().collect(),
        }
    }

    /// Restores `Kernel` from a [`KernelCheckpointV1`], cryptographically re-verifying every
    /// `UserControlRecordV1`, `DomainControlRecordV1`, `PhaseSecret` commitment, and (when
    /// `unlock_objects` is true) every hot `SignedRecordV1` signature, AEAD plaintext, genesis
    /// binding, tip membership, and active retention reference.
    pub fn restore_from_checkpoint(
        cp: KernelCheckpointV1,
        phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
        unlock_objects: bool,
    ) -> Result<Self, KernelError> {
        let mut kernel = Self::default();
        for uc in cp.users {
            kernel.apply_user_control(uc)?;
        }
        for dc in cp.domains {
            let _ = kernel.apply_domain_control_replay(dc)?;
        }
        for lw in cp.local_works {
            kernel.restore_local_work(lw);
        }
        for cid in cp.history_retained_chunks {
            kernel.insert_history_retained_chunk(cid);
        }

        if !unlock_objects {
            return Ok(kernel);
        }

        for ((domain, phase), secret) in phase_secrets {
            kernel.register_phase_secret(domain, phase, secret)?;
        }

        for ocp in cp.objects {
            let Some(domain) = kernel.domains.get(&ocp.domain) else {
                return Err(KernelError::UnknownDomain);
            };
            let parent_domain = domain
                .genesis()
                .parent_domain()
                .and_then(|pid| kernel.domains.get(&pid));
            if ocp.genesis.derive_object_id(ocp.domain) != ocp.object {
                return Err(KernelError::InvalidGenesisBinding);
            }
            if ocp.genesis_record_ids.is_empty() || ocp.hot_records.is_empty() {
                return Err(KernelError::InvalidControlChain);
            }

            let mut admitted_records = BTreeMap::new();
            for rec in ocp.hot_records {
                if rec.context.domain != ocp.domain || rec.context.object != ocp.object {
                    return Err(KernelError::InvalidControlChain);
                }
                rec.verify_outer_signature()?;
                let phase = rec.context.policy_phase;
                if !domain.has_control(phase) {
                    return Err(KernelError::InvalidControlChain);
                }
                let user_state = kernel
                    .users
                    .get(&rec.context.author.user)
                    .ok_or(KernelError::UnknownUser)?;
                let rid = rec.record_id();
                if let Some(allowed_set) = domain.sealed_phases().get(&phase) {
                    if !allowed_set.contains(&rid) {
                        return Err(KernelError::ClosedPhase);
                    }
                    if !user_state.was_device_ever_authorized(rec.context.author.device) {
                        return Err(KernelError::DeviceRetired);
                    }
                } else if !user_state.was_device_ever_authorized(rec.context.author.device) {
                    return Err(KernelError::DeviceRetired);
                }
                let secret = kernel
                    .phase_secrets
                    .get(&(ocp.domain, phase))
                    .ok_or(KernelError::MissingPhaseSecret)?;
                let pt = rec.open_plaintext(secret)?;
                let has_valid_grant = rec.context.write_grant.is_some_and(|gid| {
                    domain.write_grant_at(phase, gid).is_some_and(|g| {
                        g.object == rec.context.object && g.grantee == rec.context.author.user
                    })
                });
                let scope = match pt.body() {
                    RecordBodyV1::Genesis {
                        spec,
                        initial_payload,
                    } => {
                        if !rec.context.parents.is_empty()
                            || *spec != ocp.genesis
                            || spec.creator_user != rec.context.author.user
                        {
                            return Err(KernelError::InvalidGenesisBinding);
                        }
                        if let Some(p) = initial_payload {
                            p.validate(ocp.domain)?;
                        }
                        validate_no_compression_flag(
                            spec.flags,
                            initial_payload.as_ref(),
                            pt.retained_refs().as_slice(),
                        )?;
                        let role = domain
                            .effective_role_at_phase(rec.context.author.user, phase, parent_domain)
                            .ok_or(KernelError::Unauthorized)?;
                        if !role.can_edit() {
                            return Err(KernelError::Unauthorized);
                        }
                        if pt.subkey().is_some() {
                            return Err(KernelError::SubkeyForbidden);
                        }
                        RefScope::Object
                    }
                    RecordBodyV1::Append { payload } => {
                        if rec.context.parents.is_empty() {
                            return Err(KernelError::InvalidBodyForParents);
                        }
                        payload.validate(ocp.domain)?;
                        validate_no_compression_flag(
                            ocp.genesis.flags,
                            Some(payload),
                            pt.retained_refs().as_slice(),
                        )?;
                        if rec.context.parents.len() > ocp.genesis.dag_policy.max_parents() {
                            return Err(KernelError::InvalidParentCount);
                        }
                        match ocp.genesis.write_policy {
                            WritePolicy::Direct(base) => {
                                if pt.subkey().is_some() {
                                    return Err(KernelError::SubkeyForbidden);
                                }
                                let base_ok = Self::check_base_write_policy(
                                    domain,
                                    phase,
                                    parent_domain,
                                    base,
                                    rec.context.author.user,
                                    ocp.genesis.creator_user,
                                );
                                if !base_ok && !has_valid_grant {
                                    return Err(KernelError::Unauthorized);
                                }
                                RefScope::Object
                            }
                            WritePolicy::SubkeyAuthorOnly { base } => {
                                let claim = pt.subkey().ok_or(KernelError::SubkeyRequired)?;
                                let base_ok = Self::check_base_write_policy(
                                    domain,
                                    phase,
                                    parent_domain,
                                    base,
                                    rec.context.author.user,
                                    ocp.genesis.creator_user,
                                );
                                let is_admin = domain
                                    .effective_role_at_phase(
                                        rec.context.author.user,
                                        phase,
                                        parent_domain,
                                    )
                                    .is_some_and(crate::domain::Role::is_manager_or_owner);
                                let owner_ok =
                                    rec.context.author.user == claim.owner_user || is_admin;
                                if (!base_ok && !has_valid_grant) || !owner_ok {
                                    return Err(KernelError::SubkeyUnauthorized);
                                }
                                RefScope::Subkey(claim.subkey_id(ocp.domain, ocp.object))
                            }
                        }
                    }
                };
                kernel.record_index.insert((ocp.domain, rid), ocp.object);
                kernel
                    .record_states
                    .insert(rid, RecordAdmissionState::Admitted);
                admitted_records.insert(rid, (rec, pt, scope));
            }

            let mut genesis_record_ids = BTreeSet::new();
            for gid in ocp.genesis_record_ids {
                let Some((_, pt, _)) = admitted_records.get(&gid) else {
                    return Err(KernelError::InvalidGenesisBinding);
                };
                match pt.body() {
                    RecordBodyV1::Genesis { spec, .. } if *spec == ocp.genesis => {}
                    _ => return Err(KernelError::InvalidGenesisBinding),
                }
                genesis_record_ids.insert(gid);
            }

            let mut tips = BTreeSet::new();
            for tip in ocp.tips {
                if !admitted_records.contains_key(&tip) {
                    return Err(KernelError::InvalidControlChain);
                }
                tips.insert(tip);
            }

            let mut causal_height = BTreeMap::new();
            for (rid, h) in ocp.causal_heights {
                if !admitted_records.contains_key(&rid) {
                    return Err(KernelError::InvalidControlChain);
                }
                causal_height.insert(rid, h);
            }

            let mut active_refs = BTreeMap::new();
            for (scope, rid, refs) in ocp.active_refs {
                let Some((_, pt, actual_scope)) = admitted_records.get(&rid) else {
                    return Err(KernelError::InvalidControlChain);
                };
                if *actual_scope != scope {
                    return Err(KernelError::InvalidControlChain);
                }
                // Bind `active_refs` strictly to the authenticated plaintext's retained refs and
                // forbid duplicate `(scope, rid)` keys (which would inflate domain blob refcounts).
                if refs.as_slice() != pt.retained_refs().as_slice()
                    || active_refs.contains_key(&(scope, rid))
                {
                    return Err(KernelError::InvalidControlChain);
                }
                for r in &refs {
                    let ref_dom = match r {
                        RetentionRef::Object { domain, .. } => *domain,
                        RetentionRef::Blob(b) => b.domain(),
                    };
                    if ref_dom != ocp.domain {
                        return Err(KernelError::CrossDomainBlobForbidden);
                    }
                }
                adjust_domain_blob_refs(&mut kernel.domain_blob_refcounts, ocp.domain, &refs, true);
                active_refs.insert((scope, rid), refs);
            }

            kernel.objects.insert(
                (ocp.domain, ocp.object),
                ObjectState {
                    domain: ocp.domain,
                    object: ocp.object,
                    genesis: ocp.genesis,
                    genesis_record_ids,
                    admitted_records,
                    tips,
                    causal_height,
                    active_refs,
                    cold_record_count: ocp.cold_record_count,
                    cold_records_digest: ocp.cold_records_digest,
                },
            );
        }

        kernel.bump_retention_gen();
        Ok(kernel)
    }

    /// Unique semantic admission entry (`Kernel::accept_record`).
    pub fn accept_record(
        &mut self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
    ) -> AcceptOutcome {
        let prepared = self.prepare_accept_record(record, origin);
        self.commit_prepared_accept(prepared)
    }

    // ==================== Retention Pins & Runtime Object Leases ====================

    /// Pure read-only preview of a monotonic `RetentionPin` upsert without mutating `Kernel`.
    pub fn preview_upsert_retention_pin(
        &self,
        mut incoming: RetentionPin,
        current_boot_epoch: u64,
        current_mono_ms: u64,
    ) -> RetentionPin {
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
        incoming
    }

    /// Registers or monotonically extends a `RetentionPin`: NEVER truncates an active pin's
    /// remaining TTL and unions protected chunk sets (prevents TTL truncation / early eviction).
    pub fn upsert_retention_pin(
        &mut self,
        incoming: RetentionPin,
        current_boot_epoch: u64,
        current_mono_ms: u64,
    ) -> (RetentionPin, u64) {
        let merged =
            self.preview_upsert_retention_pin(incoming, current_boot_epoch, current_mono_ms);
        self.retention_pins.insert(merged.pin_id, merged.clone());
        let generation = self.bump_retention_gen();
        (merged, generation)
    }

    /// Restores a previously persisted `RetentionPin` verbatim during cold-boot WAL replay
    /// without resetting its checkpoint boot epoch or monotonic timestamp.
    pub fn restore_retention_pin(&mut self, pin: RetentionPin) -> u64 {
        self.retention_pins.insert(pin.pin_id, pin);
        self.bump_retention_gen()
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
            if dom.domain_roots().is_empty() {
                // Conservative fail-closed fallback when a domain has not anchored a DomainRoot yet.
                let start = (domain_id, ObjectId::from_bytes([0u8; 32]));
                let end = (domain_id, ObjectId::from_bytes([0xFF; 32]));
                for &(d, obj_id) in self.objects.range(start..=end).map(|(k, _)| k) {
                    seeds.insert((d, obj_id));
                }
            } else {
                for &root_obj in dom.domain_roots() {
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
            seeds.insert((work.domain(), work.object()));
            if let Some(secret) = self
                .phase_secrets
                .get(&(work.domain(), work.record.context.policy_phase))
                && let Ok(pt) = work.record.open_plaintext(secret)
            {
                for r in pt.retained_refs().iter() {
                    if let RetentionRef::Object { domain, object } = r
                        && *domain == work.domain()
                    {
                        seeds.insert((*domain, *object));
                    }
                }
            }
        }
        seeds.into_iter().collect()
    }

    fn collect_non_graph_protected_chunks(
        &self,
        boot_epoch: u64,
        mono_ms: u64,
        protected: &mut BTreeSet<BlobChunkId>,
    ) {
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
                .get(&(work.domain(), work.record.context.policy_phase))
                && let Ok(pt) = work.record.open_plaintext(secret)
            {
                for r in pt.retained_refs().iter() {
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

        self.collect_non_graph_protected_chunks(boot_epoch, mono_ms, &mut protected);

        protected
    }

    /// Returns all live Merkle B-tree `ManifestBranchRef` roots reachable from `DomainRoot`,
    /// `LiveCausalRefRoot`, or `LocalWorkRoot` so the storage layer can expand them fail-closed
    /// before GC sweeps any unreferenced chunks.
    pub fn protected_manifest_roots(&self) -> Vec<ManifestBranchRef> {
        let mut seen = BTreeSet::new();
        let mut roots = Vec::new();

        let mut worklist = self.seed_gc_objects();
        let mut visited = BTreeSet::new();
        while let Some(key) = worklist.pop() {
            if !visited.insert(key) {
                continue;
            }
            if let Some(obj) = self.objects.get(&key) {
                for root in obj.live_manifest_roots() {
                    if seen.insert(root.chunk_id()) {
                        roots.push(root);
                    }
                }
                for child_obj in obj.live_same_domain_objects() {
                    let child_key = (key.0, child_obj);
                    if !visited.contains(&child_key) {
                        worklist.push(child_key);
                    }
                }
            }
        }

        for work in &self.local_works {
            if let Some(secret) = self
                .phase_secrets
                .get(&(work.domain(), work.record.context.policy_phase))
                && let Ok(pt) = work.record.open_plaintext(secret)
            {
                for r in pt.retained_refs().iter() {
                    if let RetentionRef::Blob(blob) = r
                        && let Some(root) = blob.tree_root()
                        && seen.insert(root.chunk_id())
                    {
                        roots.push(root.clone());
                    }
                }
            }
        }

        roots
    }

    /// Re-verifies sweep candidates inside the Async Write/Sweep Gate.
    /// Returns `None` if an unresolved `PendingDependency` appeared (conservative abort),
    /// otherwise filters out ANY chunk protected by concurrent commits, leases, or pins!
    pub fn filter_still_reclaimable(
        &self,
        candidates: &[BlobChunkId],
        boot_epoch: u64,
        mono_ms: u64,
    ) -> Option<Vec<BlobChunkId>> {
        if self.has_pending_dependencies() {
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
        if self.has_pending_dependencies() {
            return GcStepOutcome::ConservativeAbortPendingDeps;
        }

        if !matches!(self.gc_state, GcMarkState::Marking { .. }) {
            self.gc_state = GcMarkState::Marking {
                worklist: self.seed_gc_objects(),
                visited_objects: BTreeSet::new(),
                visited_chunks: BTreeSet::new(),
                start_generation: self.retention_root_generation,
            };
        }

        let mut steps = 0usize;
        let max_steps = step_budget.max(1);
        if let GcMarkState::Marking {
            worklist,
            visited_objects,
            visited_chunks,
            ..
        } = &mut self.gc_state
        {
            while steps < max_steps
                && let Some(key) = worklist.pop()
            {
                if !visited_objects.insert(key) {
                    continue;
                }
                steps = steps.saturating_add(1);
                if let Some(obj) = self.objects.get(&key) {
                    for id in obj.live_blob_chunks() {
                        visited_chunks.insert(id);
                    }
                    for child_obj in obj.live_same_domain_objects() {
                        let child_key = (key.0, child_obj);
                        if !visited_objects.contains(&child_key) {
                            worklist.push(child_key);
                        }
                    }
                }
            }
            if !worklist.is_empty() {
                return GcStepOutcome::BudgetPaused {
                    visited: visited_chunks.len(),
                };
            }
        }

        // Mark completed! Merge all current retention roots without re-traversing the object
        // graph when `retention_root_generation` did not change during marking.
        let (mut final_visited, graph_stable) = match std::mem::take(&mut self.gc_state) {
            GcMarkState::Marking {
                visited_chunks,
                start_generation,
                ..
            } => (
                visited_chunks,
                start_generation == self.retention_root_generation,
            ),
            GcMarkState::Completed { visited_chunks } => (visited_chunks, false),
            GcMarkState::Idle => (BTreeSet::new(), false),
        };
        if graph_stable {
            self.collect_non_graph_protected_chunks(boot_epoch, mono_ms, &mut final_visited);
        } else {
            for id in self.protected_blob_chunks(boot_epoch, mono_ms) {
                final_visited.insert(id);
            }
        }

        let reclaimable: Vec<BlobChunkId> = stored_chunks
            .iter()
            .filter(|id| !final_visited.contains(id))
            .copied()
            .collect();
        self.gc_state = GcMarkState::Completed {
            visited_chunks: final_visited,
        };
        GcStepOutcome::Complete {
            reclaimable,
            verified_generation: self.retention_root_generation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::{ChunkDescriptor, ChunkEncoding, ChunkKey};
    use crate::domain::{
        DomainControlOp, DomainControlRecordV1, DomainGenesisV1, DomainTopology, DomainVisibility,
        GrantableRole, Role,
    };
    use crate::identity::{DeviceIdentity, UserControlOp, UserControlRecordV1, UserIdentity};
    use protocol_core::{ChunkFingerprint, ChunkLogicalLen, DeviceId};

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
        let encoding =
            ChunkEncoding::compressed(ChunkLogicalLen::try_from_u32(4096).expect("len"), 128)
                .expect("zstd");
        let zstd_chunk = ChunkDescriptor::new(
            BlobChunkId::from_bytes([1; 32]),
            domain,
            encoding,
            ChunkKey::from_bytes([2; 32]),
            ChunkFingerprint::from_bytes([3; 32]),
            DomainControlId::from_bytes([4; 32]),
        );
        let zstd_blob = BlobRef::new(domain, vec![zstd_chunk]).expect("blob");
        let payload = RecordPayloadV1::External(zstd_blob.clone());
        let bound_refs = [RetentionRef::Blob(zstd_blob)];

        assert_eq!(
            validate_external_payload_retention(Some(&payload), &[]),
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
        let owner_dev = DeviceIdentity::from_seed(owner.user_id(), [11; 32]);
        let member_dev = DeviceIdentity::from_seed(member.user_id(), [12; 32]);

        for (u, d) in [(&owner, &owner_dev), (&member, &member_dev)] {
            kernel
                .apply_user_control(UserControlRecordV1::sign(
                    u,
                    0,
                    UserControlOp::AuthorizeDevice {
                        device: d.device_id(),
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
                    topology: DomainTopology::Root,
                    founder: owner.user_id(),
                },
                initial_members: BTreeMap::from([(member.user_id(), GrantableRole::Editor)]),
            },
            &owner_dev,
        );
        let parent_anchor = parent_gen.control_id();
        kernel.apply_domain_control(parent_gen).expect("parent gen");
        let parent_secret = PhaseSecret::from_bytes([0x41; 32]);
        kernel
            .register_phase_secret(parent_id, parent_anchor, parent_secret)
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
                    topology: DomainTopology::ManagedChild {
                        parent_domain: parent_id,
                        parent_control_anchor: parent_anchor,
                    },
                    founder: owner.user_id(),
                },
                initial_members: BTreeMap::from([(member.user_id(), GrantableRole::Editor)]),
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
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: owner.user_id(),
            creation_nonce: [7; 32],
            initial_content_root: None,
        };
        let obj_id = genesis.derive_object_id(child_id);
        let context = RecordContextV1 {
            domain: child_id,
            object: obj_id,
            author: owner_dev.device_ref(),
            policy_phase: child_phase,
            parents: BoundedCanonicalSet::default(),
            write_grant: None,
        };
        let plaintext = RecordPlaintextV1::genesis(
            StorageEpoch(0),
            genesis,
            None,
            BoundedCanonicalSet::default(),
        )
        .expect("genesis pt");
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
        assert!(kernel.can_user_edit_object(child_id, obj_id, owner.user_id()));

        // Revoke `member` in parent -> child MUST immediately hit the pre-rotation barrier!
        let rev = DomainControlRecordV1::sign(
            parent_id,
            Some(parent_anchor),
            1,
            0,
            None,
            DomainControlOp::RemoveMember {
                user: member.user_id(),
            },
            &owner_dev,
        );
        kernel.apply_domain_control(rev).expect("revoke member");
        assert!(
            !kernel.can_user_edit_object(child_id, obj_id, owner.user_id()),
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
            let desc = ChunkDescriptor::new(
                cid,
                domain,
                ChunkEncoding::None {
                    logical_length: ChunkLogicalLen::try_from_u32(64).expect("len"),
                },
                ChunkKey::from_bytes([0; 32]),
                ChunkFingerprint::from_bytes([0; 32]),
                phase,
            );
            RetentionRef::Blob(BlobRef::new(domain, vec![desc]).expect("blob"))
        };
        let make_signed = |parents: BoundedCanonicalSet<
            RecordId,
            { MAX_MERGEABLE_PARENTS as usize },
        >| {
            SignedRecordV1 {
                context: RecordContextV1 {
                    domain,
                    object: obj_id,
                    author,
                    policy_phase: phase,
                    parents,
                    write_grant: None,
                },
                ciphertext: AeadBox::from_parts(ObjectNonce::from_bytes([0; 24]), vec![0u8; 16])
                    .expect("aead"),
                signature: dummy_sig,
            }
        };
        let dummy_inline = || RecordPayloadV1::Inline(InlinePayload::from_slice(b"x").expect("in"));

        let c_gen = BlobChunkId::from_bytes([1; 32]);
        let c_upd = BlobChunkId::from_bytes([2; 32]);
        let c_k1 = BlobChunkId::from_bytes([3; 32]);
        let c_k2 = BlobChunkId::from_bytes([4; 32]);
        let c_leased = BlobChunkId::from_bytes([5; 32]);
        let c_pinned = BlobChunkId::from_bytes([6; 32]);
        let c_garbage = BlobChunkId::from_bytes([7; 32]);

        let gen_blob = match make_blob(c_gen) {
            RetentionRef::Blob(b) => b,
            RetentionRef::Object { .. } => unreachable!(),
        };
        let gen_payload = RecordPayloadV1::External(gen_blob);
        let genesis_spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: author.user,
            creation_nonce: [0; 32],
            initial_content_root: Some(gen_payload.content_root()),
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
                            admitted.insert(
                                r_ga,
                                (
                                    make_signed(BoundedCanonicalSet::default()),
                                    RecordPlaintextV1::genesis(
                                        StorageEpoch(0),
                                        genesis_spec.clone(),
                                        Some(gen_payload.clone()),
                                        BoundedCanonicalSet::singleton(make_blob(c_gen))
                                            .expect("ref"),
                                    )
                                    .expect("pt"),
                                    RefScope::Object,
                                ),
                            );
                            if has_dup_gen {
                                gen_ids.insert(r_gb);
                                admitted.insert(
                                    r_gb,
                                    (
                                        make_signed(BoundedCanonicalSet::default()),
                                        RecordPlaintextV1::genesis(
                                            StorageEpoch(0),
                                            genesis_spec.clone(),
                                            Some(gen_payload.clone()),
                                            BoundedCanonicalSet::singleton(make_blob(c_gen))
                                                .expect("ref"),
                                        )
                                        .expect("pt"),
                                        RefScope::Object,
                                    ),
                                );
                            }
                            if has_obj_upd {
                                admitted.insert(
                                    r_o1,
                                    (
                                        make_signed(
                                            BoundedCanonicalSet::singleton(r_ga).expect("p"),
                                        ),
                                        RecordPlaintextV1::append(
                                            StorageEpoch(0),
                                            None,
                                            dummy_inline(),
                                            BoundedCanonicalSet::singleton(make_blob(c_upd))
                                                .expect("ref"),
                                        )
                                        .expect("pt"),
                                        RefScope::Object,
                                    ),
                                );
                            }
                            admitted.insert(
                                r_s1a,
                                (
                                    make_signed(BoundedCanonicalSet::singleton(r_ga).expect("p")),
                                    RecordPlaintextV1::append(
                                        StorageEpoch(0),
                                        None,
                                        dummy_inline(),
                                        BoundedCanonicalSet::singleton(make_blob(c_k1))
                                            .expect("ref"),
                                    )
                                    .expect("pt"),
                                    k1,
                                ),
                            );
                            admitted.insert(
                                r_s2a,
                                (
                                    make_signed(BoundedCanonicalSet::singleton(r_ga).expect("p")),
                                    RecordPlaintextV1::append(
                                        StorageEpoch(0),
                                        None,
                                        dummy_inline(),
                                        BoundedCanonicalSet::singleton(make_blob(c_k2))
                                            .expect("ref"),
                                    )
                                    .expect("pt"),
                                    k2,
                                ),
                            );
                            if has_k1_sup {
                                admitted.insert(
                                    r_s1b,
                                    (
                                        make_signed(
                                            BoundedCanonicalSet::try_new(vec![r_s1a, r_s2a])
                                                .expect("p"),
                                        ),
                                        RecordPlaintextV1::append(
                                            StorageEpoch(0),
                                            None,
                                            dummy_inline(),
                                            BoundedCanonicalSet::default(),
                                        )
                                        .expect("pt"),
                                        k1,
                                    ),
                                );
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
                                cold_record_count: 0,
                                cold_records_digest: [0u8; 32],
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
                                UserControlState::from_test_active_devices(
                                    author.user,
                                    &[author.device],
                                ),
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
                                        topology: DomainTopology::Root,
                                        founder: author.user,
                                    },
                                    initial_members: BTreeMap::new(),
                                },
                                history_seal: None,
                                phase_secret_commit: None,
                                key_distribution: None,
                                signature: dummy_sig,
                            };
                            let dom_state = DomainState::from_genesis_verified(
                                dom_gen, phase, &users_map, None,
                            )
                            .expect("domain state");
                            kernel.domains.insert(domain, dom_state);
                            kernel.objects.insert((domain, obj_id), obj);
                            if has_pending {
                                kernel.mark_pending_dependency(
                                    RecordId::from_bytes([0xFE; 32]),
                                    domain,
                                    phase,
                                    Vec::new(),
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

    #[test]
    fn genesis_none_payload_rejects_non_empty_content_root() {
        let user = UserIdentity::from_seed([0x43; 32]).user_id();
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(4).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: user,
            creation_nonce: [0x44; 32],
            initial_content_root: None,
        };
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        StorageEpoch(0).encode(&mut enc);
        enc.option::<SubkeyClaimV1>(None);
        derive_content_hash(b"forged-non-empty-root").encode(&mut enc);
        RecordBodyV1::Genesis {
            spec,
            initial_payload: None,
        }
        .encode(&mut enc);
        BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::empty().encode(&mut enc);
        let bytes = enc.into_bytes();
        assert_eq!(
            RecordPlaintextV1::from_canonical_bytes(&bytes),
            Err(DecodeError::InvalidValue)
        );
    }

    #[test]
    fn genesis_retained_refs_exact_equality_enforced_for_direct_and_decode() {
        let domain = AccessDomainId::from_bytes([0x55; 32]);
        let user = UserIdentity::from_seed([0x56; 32]).user_id();
        let extra_obj = RetentionRef::Object {
            domain,
            object: ObjectId::from_bytes([0x77; 32]),
        };
        let extra_set = BoundedCanonicalSet::singleton(extra_obj.clone()).expect("set");

        // 1. Direct Genesis(None) with extra Object ref MUST be rejected (constructor + CBOR decode).
        let spec_none = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(4).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: user,
            creation_nonce: [0x57; 32],
            initial_content_root: None,
        };
        assert_eq!(
            RecordPlaintextV1::genesis(StorageEpoch(0), spec_none.clone(), None, extra_set.clone()),
            Err(KernelError::InvalidGenesisRetentionRefs)
        );
        // Raw CBOR decode must also reject forged Genesis(None) with extra retained_refs.
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        StorageEpoch(0).encode(&mut enc);
        enc.option::<SubkeyClaimV1>(None);
        derive_content_hash(b"").encode(&mut enc);
        RecordBodyV1::Genesis {
            spec: spec_none,
            initial_payload: None,
        }
        .encode(&mut enc);
        extra_set.encode(&mut enc);
        assert_eq!(
            RecordPlaintextV1::from_canonical_bytes(&enc.into_bytes()),
            Err(DecodeError::InvalidValue)
        );

        // 2. Direct Genesis(Some(Inline)) with extra ref MUST be rejected; empty refs succeeds.
        let inline = RecordPayloadV1::Inline(InlinePayload::new(b"hello".to_vec()).expect("in"));
        let spec_inline = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(4).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: user,
            creation_nonce: [0x58; 32],
            initial_content_root: Some(inline.content_root()),
        };
        assert_eq!(
            RecordPlaintextV1::genesis(
                StorageEpoch(0),
                spec_inline.clone(),
                Some(inline.clone()),
                extra_set.clone(),
            ),
            Err(KernelError::InvalidGenesisRetentionRefs)
        );
        assert!(
            RecordPlaintextV1::genesis(
                StorageEpoch(0),
                spec_inline,
                Some(inline),
                BoundedCanonicalSet::empty(),
            )
            .is_ok()
        );

        // 3. Direct Genesis(Some(External(blob))) MUST have retained_refs == { Blob(blob) } exactly!
        let blob = BlobRef::new(domain, Vec::new()).expect("blob");
        let ext = RecordPayloadV1::External(blob.clone());
        let spec_ext = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(4).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: user,
            creation_nonce: [0x5A; 32],
            initial_content_root: Some(ext.content_root()),
        };
        let blob_plus_extra =
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(blob.clone()), extra_obj])
                .expect("pair");
        assert_eq!(
            RecordPlaintextV1::genesis(
                StorageEpoch(0),
                spec_ext.clone(),
                Some(ext.clone()),
                blob_plus_extra,
            ),
            Err(KernelError::InvalidGenesisRetentionRefs)
        );
        assert!(
            RecordPlaintextV1::genesis(
                StorageEpoch(0),
                spec_ext,
                Some(ext),
                BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("s"),
            )
            .is_ok()
        );
    }

    #[test]
    fn duplicate_genesis_commitment_opposite_arrival_orders_converge_identically() {
        let user = UserIdentity::from_seed([0x61; 32]);
        let dev = DeviceIdentity::from_seed(user.user_id(), [0x62; 32]);
        let uc = UserControlRecordV1::sign(
            &user,
            0,
            UserControlOp::AuthorizeDevice {
                device: dev.device_id(),
                hpke_pubkey: dev.hpke_public_key(),
            },
        );
        let dom_id = AccessDomainId::from_bytes([0x63; 32]);
        let dc = DomainControlRecordV1::sign(
            dom_id,
            None,
            0,
            0,
            None,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: dom_id,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::Root,
                    founder: user.user_id(),
                },
                initial_members: BTreeMap::new(),
            },
            &dev,
        );
        let phase = dc.control_id();
        let secret = PhaseSecret::from_bytes([0x64; 32]);

        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(4).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: user.user_id(),
            creation_nonce: [0x65; 32],
            initial_content_root: None,
        };
        let oid = spec.derive_object_id(dom_id);

        // Two distinct valid Genesis records for the SAME ObjectGenesisV1 (different nonces/timestamps)
        // MUST carry identical empty retained_refs (exact equality).
        let pt_valid_1 = RecordPlaintextV1::genesis(
            StorageEpoch(10),
            spec.clone(),
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("g1");
        let pt_valid_2 = RecordPlaintextV1::genesis(
            StorageEpoch(20),
            spec.clone(),
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("g2");
        let g1 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom_id,
                object: oid,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::empty(),
                write_grant: None,
            },
            &pt_valid_1,
            &secret,
            ObjectNonce::from_bytes([1; 24]),
            &dev,
        )
        .expect("seal g1");
        let g2 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom_id,
                object: oid,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::empty(),
                write_grant: None,
            },
            &pt_valid_2,
            &secret,
            ObjectNonce::from_bytes([2; 24]),
            &dev,
        )
        .expect("seal g2");

        // Hand-craft a forged raw CBOR Genesis carrying an extra RetentionRef::Object(X)
        // under the EXACT same ObjectGenesisV1 and validly encrypted + signed by the same author!
        let extra_ref = RetentionRef::Object {
            domain: dom_id,
            object: ObjectId::from_bytes([0xEE; 32]),
        };
        let mut forged_enc = Encoder::default();
        forged_enc.array(6);
        SchemaVersion.encode(&mut forged_enc);
        StorageEpoch(30).encode(&mut forged_enc);
        forged_enc.option::<SubkeyClaimV1>(None);
        derive_content_hash(b"").encode(&mut forged_enc);
        RecordBodyV1::Genesis {
            spec,
            initial_payload: None,
        }
        .encode(&mut forged_enc);
        BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::singleton(extra_ref)
            .expect("singleton")
            .encode(&mut forged_enc);
        let forged_plain = forged_enc.into_bytes();
        let forged_ctx = RecordContextV1 {
            domain: dom_id,
            object: oid,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::empty(),
            write_grant: None,
        };
        let forged_aad = derive_record_aad_wire(&forged_ctx);
        let forged_ct = aead_encrypt(
            secret.as_key(),
            ObjectNonce::from_bytes([3; 24]),
            &forged_aad,
            &forged_plain,
        )
        .expect("seal");
        let sig_msg = derive_record_sig_msg_wire(&forged_ctx, &forged_ct);
        let forged_sig = dev.sign(PURPOSE_SIGNED_RECORD, &sig_msg);
        let g_forged = SignedRecordV1 {
            context: forged_ctx,
            ciphertext: forged_ct,
            signature: forged_sig,
        };

        let make_kernel = || {
            let mut k = Kernel::default();
            k.apply_user_control(uc.clone()).expect("uc");
            k.apply_domain_control(dc.clone()).expect("dc");
            k.register_phase_secret(dom_id, phase, secret.clone())
                .expect("sec");
            k
        };

        // Order A: [g1, g_forged, g2]
        let mut ka = make_kernel();
        assert!(matches!(
            ka.accept_record(g1.clone(), AdmissionOrigin::Remote),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            ka.accept_record(g_forged.clone(), AdmissionOrigin::Remote),
            AcceptOutcome::DeterministicallyRejected(KernelError::Decode(_))
        ));
        assert!(matches!(
            ka.accept_record(g2.clone(), AdmissionOrigin::Remote),
            AcceptOutcome::Admitted { .. }
        ));

        // Order B: [g_forged, g2, g1]
        let mut kb = make_kernel();
        assert!(matches!(
            kb.accept_record(g_forged, AdmissionOrigin::Remote),
            AcceptOutcome::DeterministicallyRejected(KernelError::Decode(_))
        ));
        assert!(matches!(
            kb.accept_record(g2, AdmissionOrigin::Remote),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            kb.accept_record(g1, AdmissionOrigin::Remote),
            AcceptOutcome::Admitted { .. }
        ));

        // Both orders yield identical live retention edges (empty) and protected chunks (empty).
        assert_eq!(
            ka.protected_blob_chunks(0, 0),
            kb.protected_blob_chunks(0, 0)
        );
        let obj_a = ka.objects.get(&(dom_id, oid)).expect("obj a");
        let obj_b = kb.objects.get(&(dom_id, oid)).expect("obj b");
        assert_eq!(obj_a.active_refs, obj_b.active_refs);
        assert!(obj_a.active_refs.is_empty());
        assert_eq!(
            obj_a.live_same_domain_objects(),
            obj_b.live_same_domain_objects()
        );
        assert!(obj_a.live_same_domain_objects().is_empty());
    }
}
