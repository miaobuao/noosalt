//! Pure synchronous `CausalObject`, `SignedRecordV1` DAG, O(1) self-certified `SubkeyClaimV1`,
//! strict `WritePolicy <-> RefScope` bijection, immutable `NO_COMPRESSION`, native same-scope
//! parent supersession, and single-step stateless transition verification (`verify_and_plan_accept`
//! & `plan_object_eviction`).
//!
//! Zero async, zero IO, zero clocks, zero `HashMap`/`HashSet`, zero local storage/GC concepts.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU16;
use std::ops::Deref;
use std::sync::Arc;

use protocol_core::{
    AccessDomainId, AeadBox, BlobChunkId, BoundedCanonicalSet, ContentHash, DecodeError, Decoder,
    DeviceRef, DomainControlId, Ed25519Signature, Encoder, GroupId, ObjectId, ObjectNonce,
    PhaseSecret, RecordId, SchemaVersion, SubkeyId, TypeId, UserId, WireValue, aead_decrypt,
    aead_encrypt, derive_content_hash, derive_content_hash_wire, derive_object_id_wire,
    derive_phase_secret_commit, derive_record_aad_wire, derive_record_id_wire,
    derive_record_sig_msg_wire, derive_subkey_id, verify_ed25519,
};

use crate::authority::{DomainState, PhaseFrontierSeal, Role, SealedMembership};
use crate::blob::{BlobRef, ManifestBranchRef};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlState};

pub const MAX_INLINE_RECORD_BYTES: usize = 64 * 1024;
pub const MAX_RETAINED_REFS_PER_RECORD: usize = 64;
pub const MAX_MERGEABLE_PARENTS: u16 = 64;
pub const DEFAULT_LOG_MERGEABLE_PARENTS: u16 = 8;

const PURPOSE_SIGNED_RECORD: &[u8] = b"spacekernel/signed-record/v1";

/// Validated object-level immutable flags (rejects unknown reserved bits on construction & decode).
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct ObjectFlags(u8);

impl ObjectFlags {
    pub const NONE: Self = Self(0);
    /// Ephemeral/temporary object excluded from automatic remote custody archiving.
    pub const NO_ARCHIVE: Self = Self(0x04);
    /// Immutably forbids compressed Blob chunks on this object (genesis-locked).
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

impl WritePolicy {
    pub const fn base(self) -> BaseWritePolicy {
        match self {
            Self::Direct(base) | Self::SubkeyAuthorOnly { base } => base,
        }
    }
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DagPolicy {
    Mergeable {
        max_parents_per_record: MergeableParentCap,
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

    pub const fn max_parents(self) -> usize {
        match self {
            Self::Mergeable {
                max_parents_per_record,
            } => max_parents_per_record.get() as usize,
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
    subkey: Option<SubkeyClaimV1>,
    content_root: ContentHash,
    body: RecordBodyV1,
    retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
}

impl RecordPlaintextV1 {
    pub fn genesis(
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
        subkey: Option<SubkeyClaimV1>,
        payload: RecordPayloadV1,
        retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
    ) -> Result<Self, KernelError> {
        let content_root = payload.content_root();
        validate_external_payload_retention(Some(&payload), retained_refs.as_slice())?;
        Ok(Self {
            subkey,
            content_root,
            body: RecordBodyV1::Append { payload },
            retained_refs,
        })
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
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.option(self.subkey.as_ref());
        self.content_root.encode(encoder);
        self.body.encode(encoder);
        self.retained_refs.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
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
            subkey,
            content_root,
            body,
            retained_refs,
        })
    }
}

/// Authenticated outer plaintext context of a `SignedRecordV1` (strictly free of `type_id` or
/// application payload metadata).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordContextV1 {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub author: DeviceRef,
    pub policy_phase: DomainControlId,
    pub parents: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }>,
}

impl WireValue for RecordContextV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.author.encode(encoder);
        self.policy_phase.encode(encoder);
        self.parents.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            object: ObjectId::decode(decoder)?,
            author: DeviceRef::decode(decoder)?,
            policy_phase: DomainControlId::decode(decoder)?,
            parents: BoundedCanonicalSet::decode(decoder)?,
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

/// Strictly separates locally-authored writes from remote inbound records during admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionOrigin {
    Local,
    Remote,
}

/// Exact admission status for every tracked `RecordId`.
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
    PreRotationBarrierActive = 2,
}

impl LocalWorkReason {
    pub const fn as_kernel_error(self) -> KernelError {
        match self {
            Self::ClosedPhase => KernelError::ClosedPhase,
            Self::PreRotationBarrierActive => KernelError::PreRotationBarrierActive,
        }
    }

    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Result<Self, DecodeError> {
        match code {
            1 => Ok(Self::ClosedPhase),
            2 => Ok(Self::PreRotationBarrierActive),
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

// ==================== Fine-Grained Persisted Row Types ====================

/// Authenticated compact metadata stored alongside every admitted record so parent verification
/// and retroactive `HistorySeal` / preemption eviction never require re-decrypting payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordMetaV1 {
    pub record_id: RecordId,
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub author: DeviceRef,
    pub policy_phase: DomainControlId,
    pub scope: RefScope,
    pub causal_height: u64,
    pub is_genesis: bool,
    pub parents: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }>,
    pub same_domain_refs: Vec<RetentionRef>,
}

impl WireValue for RecordMetaV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(11);
        SchemaVersion.encode(encoder);
        self.record_id.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.author.encode(encoder);
        self.policy_phase.encode(encoder);
        self.scope.encode(encoder);
        encoder.unsigned(self.causal_height);
        encoder.boolean(self.is_genesis);
        self.parents.encode(encoder);
        encoder.array(self.same_domain_refs.len() as u64);
        for r in &self.same_domain_refs {
            r.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(11)?;
        SchemaVersion::decode(decoder)?;
        let record_id = RecordId::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let object = ObjectId::decode(decoder)?;
        let author = DeviceRef::decode(decoder)?;
        let policy_phase = DomainControlId::decode(decoder)?;
        let scope = RefScope::decode(decoder)?;
        let causal_height = decoder.unsigned()?;
        let is_genesis = decoder.boolean()?;
        let parents = BoundedCanonicalSet::decode(decoder)?;
        let ref_count = decoder.bounded_array_len_max(MAX_RETAINED_REFS_PER_RECORD)?;
        let mut same_domain_refs = Vec::new();
        for _ in 0..ref_count {
            same_domain_refs.push(RetentionRef::decode(decoder)?);
        }
        Ok(Self {
            record_id,
            domain,
            object,
            author,
            policy_phase,
            scope,
            causal_height,
            is_genesis,
            parents,
            same_domain_refs,
        })
    }
}

/// Compact per-object head state persisted as one independent row per `(domain, object)` in
/// Fixed-size per-object core metadata persisted in `NS_OBJECTS[(domain, object)]`.
/// Unbounded per-object sets (`genesis_record_ids`, `tips`, `active_refs`) live in dedicated
/// normalized KV sub-buckets so single-row serialization never imposes a per-object ceiling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectHeadCoreV1 {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub genesis: ObjectGenesisV1,
    pub canonical_genesis_id: RecordId,
    pub genesis_active_ref_id: Option<RecordId>,
    pub genesis_count: u64,
    pub admitted_count: u64,
}

impl ObjectHeadCoreV1 {
    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub const fn object(&self) -> ObjectId {
        self.object
    }

    pub const fn genesis(&self) -> &ObjectGenesisV1 {
        &self.genesis
    }

    pub const fn canonical_genesis_id(&self) -> RecordId {
        self.canonical_genesis_id
    }

    pub const fn genesis_active_ref_id(&self) -> Option<RecordId> {
        self.genesis_active_ref_id
    }

    pub const fn genesis_count(&self) -> u64 {
        self.genesis_count
    }

    pub const fn admitted_count(&self) -> u64 {
        self.admitted_count
    }

    pub const fn has_non_genesis(&self) -> bool {
        self.admitted_count > self.genesis_count
    }
}

impl WireValue for ObjectHeadCoreV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.genesis.encode(encoder);
        self.canonical_genesis_id.encode(encoder);
        encoder.option(self.genesis_active_ref_id.as_ref());
        encoder.unsigned(self.genesis_count);
        encoder.unsigned(self.admitted_count);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let object = ObjectId::decode(decoder)?;
        let genesis = ObjectGenesisV1::decode(decoder)?;
        let canonical_genesis_id = RecordId::decode(decoder)?;
        let genesis_active_ref_id = decoder.option()?;
        let genesis_count = decoder.unsigned()?;
        let admitted_count = decoder.unsigned()?;
        if genesis_count == 0 || admitted_count < genesis_count {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            domain,
            object,
            genesis,
            canonical_genesis_id,
            genesis_active_ref_id,
            genesis_count,
            admitted_count,
        })
    }
}

/// Assembled in-memory per-object head summary (reconstructed from normalized KV rows or
/// maintained directly in `MemoryReplica`). Never serialized into a single KV row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectHeadStateV1 {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub genesis: ObjectGenesisV1,
    pub genesis_record_ids: BTreeSet<RecordId>,
    pub tips: BTreeSet<RecordId>,
    pub active_refs: BTreeMap<(RefScope, RecordId), Vec<RetentionRef>>,
    pub admitted_count: u64,
}

impl ObjectHeadStateV1 {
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

    pub const fn tips(&self) -> &BTreeSet<RecordId> {
        &self.tips
    }

    pub const fn active_refs(&self) -> &BTreeMap<(RefScope, RecordId), Vec<RetentionRef>> {
        &self.active_refs
    }

    pub const fn admitted_count(&self) -> u64 {
        self.admitted_count
    }

    pub fn core(&self) -> ObjectHeadCoreV1 {
        let canonical_genesis_id = self
            .genesis_record_ids
            .iter()
            .next()
            .copied()
            .unwrap_or_else(|| RecordId::from_bytes([0u8; 32]));
        let genesis_active_ref_id = self
            .genesis_record_ids
            .iter()
            .copied()
            .find(|gid| self.active_refs.contains_key(&(RefScope::Object, *gid)));
        ObjectHeadCoreV1 {
            domain: self.domain,
            object: self.object,
            genesis: self.genesis.clone(),
            canonical_genesis_id,
            genesis_active_ref_id,
            genesis_count: self.genesis_record_ids.len() as u64,
            admitted_count: self.admitted_count,
        }
    }

    pub fn from_first_accept_delta(delta: &RecordAcceptDelta) -> Self {
        let mut head = Self {
            domain: delta.updated_core.domain,
            object: delta.updated_core.object,
            genesis: delta.updated_core.genesis.clone(),
            genesis_record_ids: BTreeSet::new(),
            tips: BTreeSet::new(),
            active_refs: BTreeMap::new(),
            admitted_count: 0,
        };
        head.apply_accept_delta(delta);
        head
    }

    pub fn apply_accept_delta(&mut self, delta: &RecordAcceptDelta) {
        self.admitted_count = delta.updated_core.admitted_count;
        if let Some(gid) = delta.genesis_added {
            self.genesis_record_ids.insert(gid);
        }
        for rid in &delta.tips_removed {
            self.tips.remove(rid);
        }
        for rid in &delta.tips_added {
            self.tips.insert(*rid);
        }
        for key in &delta.active_refs_removed {
            self.active_refs.remove(key);
        }
        if let Some((key, refs)) = &delta.active_refs_added {
            self.active_refs.insert(*key, refs.clone());
        }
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
}

// ==================== Pure Authorization & Validation Predicates ====================

/// Pure RBAC decision predicate for `BaseWritePolicy`.
/// Shared directly between production admission (`Genesis` AND `Append`), `can_user_edit_object`,
/// and Kani symbolic verification.
pub const fn evaluate_base_write_policy(
    role: Role,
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

pub fn check_base_write_policy(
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
        BaseWritePolicy::Group(g) => domain.is_user_in_group_at(phase, g, author, parent),
        BaseWritePolicy::ManagersOnly
        | BaseWritePolicy::AuthorOnly
        | BaseWritePolicy::DomainEditors => false,
    };
    evaluate_base_write_policy(role, policy, author == creator, in_group)
}

/// Evaluates whether `user` is currently authorized to emit live edits targeting an object
/// with `genesis` under the domain's active frontier and parent pre-rotation barriers.
pub fn can_user_edit_object(
    domain: &DomainState,
    parent: Option<&DomainState>,
    genesis: &ObjectGenesisV1,
    user: UserId,
) -> bool {
    if domain.has_unrotated_parent_revocation(parent) {
        return false;
    }
    let Some(role) = domain.effective_role(user, parent) else {
        return false;
    };
    if !role.can_edit() {
        return false;
    }
    let in_group = match genesis.write_policy.base() {
        BaseWritePolicy::Group(g) => domain.groups().get(&g).is_some_and(|m| m.contains(&user)),
        BaseWritePolicy::ManagersOnly
        | BaseWritePolicy::AuthorOnly
        | BaseWritePolicy::DomainEditors => false,
    };
    evaluate_base_write_policy(
        role,
        genesis.write_policy.base(),
        user == genesis.creator_user,
        in_group,
    )
}

/// Validates a candidate `PhaseSecret` against `domain`'s control DAG effective epoch commitment
/// and optional previously-registered secret. Fails closed if `phase` is unknown, preempted, or
/// has no effective commitment. Returns `Ok(true)` if new, `Ok(false)` if idempotent duplicate.
pub fn validate_phase_secret(
    domain: &DomainState,
    phase: DomainControlId,
    secret: &PhaseSecret,
    existing: Option<&PhaseSecret>,
) -> Result<bool, KernelError> {
    if domain.control_record_by_id(phase).is_none() {
        return Err(KernelError::InvalidControlChain);
    }
    let expected_commit = domain
        .effective_phase_secret_commit(phase)
        .ok_or(KernelError::Unauthorized)?;
    if derive_phase_secret_commit(domain.genesis().domain, secret) != expected_commit {
        return Err(KernelError::Unauthorized);
    }
    if let Some(prev) = existing {
        if prev.as_key() == secret.as_key() {
            return Ok(false);
        }
        return Err(KernelError::Unauthorized);
    }
    Ok(true)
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

// ==================== Pure Single-Step Admission & Eviction ====================

/// Minimal read-only context view supplied by the caller (`node-substrate` or test driver)
/// for O(1) single-step synchronous record admission.
pub struct AdmissionContextView<'a> {
    pub domain: Option<&'a DomainState>,
    pub parent_domain: Option<&'a DomainState>,
    pub author_user: Option<&'a UserControlState>,
    pub phase_secret: Option<&'a PhaseSecret>,
    pub object_core: Option<&'a ObjectHeadCoreV1>,
    /// Prior admission state & scope of `record_id` itself if already known.
    pub existing_record_state: Option<(RecordAdmissionState, Option<RefScope>)>,
    /// Admission state for any known parent in `record.context.parents`.
    pub parent_states: &'a BTreeMap<RecordId, RecordAdmissionState>,
    /// Metadata for admitted parents in `record.context.parents` (at most 64).
    pub parent_metas: &'a BTreeMap<RecordId, RecordMetaV1>,
    /// Current active retention refs ONLY for candidate superseded `(scope, parent_id)` entries
    /// (at most `parents.len() + 1` entries — strictly O(1) w.r.t. total object size).
    pub parent_active_refs: &'a BTreeMap<(RefScope, RecordId), Vec<RetentionRef>>,
    /// Pre-evaluated frontier-seal membership when `record.context.policy_phase` is sealed.
    /// Callers compute this via [`PhaseFrontierSeal::evaluate_object`] over locally admitted
    /// records plus authenticated witness edges from [`harvest_sealed_frontier_witnesses`].
    pub sealed_membership: Option<SealedMembership>,
}

/// Authenticates and harvests backward `(RecordId -> parents)` witness edges from `candidates`
/// strictly reachable from `seal`'s signed frontier tips for `object`.
///
/// Cryptographically DoS-immune: only records whose `RecordId` matches a frontier tip in `seal`
/// or a parent referenced by an already-authenticated witness/admitted record (and whose `object`
/// and outer Ed25519 signature verify) are ever stored. Returns the number of newly harvested
/// witness entries.
pub fn harvest_sealed_frontier_witnesses(
    seal: &PhaseFrontierSeal,
    object: ObjectId,
    admitted_parents: &BTreeMap<RecordId, Vec<RecordId>>,
    candidates: &[&SignedRecordV1],
    witness_parents: &mut BTreeMap<RecordId, Vec<RecordId>>,
) -> usize {
    if !seal.object_has_frontier(object) || candidates.is_empty() {
        return 0;
    }
    let mut by_id: BTreeMap<RecordId, &SignedRecordV1> = BTreeMap::new();
    for &rec in candidates {
        if rec.context.object == object {
            by_id.insert(rec.record_id(), rec);
        }
    }
    if by_id.is_empty() {
        return 0;
    }
    let mut stack: Vec<RecordId> = seal.frontier_tips_for_object(object).into_iter().collect();
    let mut visited = BTreeSet::new();
    let mut harvested = 0usize;
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if let Some(parents) = admitted_parents.get(&cur) {
            for &p in parents {
                if !visited.contains(&p) {
                    stack.push(p);
                }
            }
            continue;
        }
        if let Some(parents) = witness_parents.get(&cur) {
            for &p in parents {
                if !visited.contains(&p) {
                    stack.push(p);
                }
            }
            continue;
        }
        if let Some(&rec) = by_id.get(&cur)
            && rec.verify_outer_signature().is_ok()
        {
            let parents = rec.context.parents.as_slice().to_vec();
            for &p in &parents {
                if !visited.contains(&p) {
                    stack.push(p);
                }
            }
            witness_parents.insert(cur, parents);
            harvested = harvested.saturating_add(1);
        }
    }
    harvested
}

/// Structured O(1) state delta produced when a single record is admitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordAcceptDelta {
    pub record_id: RecordId,
    pub record: Box<SignedRecordV1>,
    pub plaintext: Box<RecordPlaintextV1>,
    pub meta: RecordMetaV1,
    pub updated_core: ObjectHeadCoreV1,
    pub genesis_added: Option<RecordId>,
    pub tips_removed: Vec<RecordId>,
    pub tips_added: Vec<RecordId>,
    pub active_refs_removed: Vec<(RefScope, RecordId)>,
    pub active_refs_added: Option<((RefScope, RecordId), Vec<RetentionRef>)>,
    pub superseded_parents: Vec<RecordId>,
    pub new_refs: Vec<RetentionRef>,
    /// Exact signed per-chunk refcount changes (`+1` added, `-1` superseded) for `NS_BLOB_REFCOUNTS`.
    pub blob_refcount_deltas: BTreeMap<BlobChunkId, i64>,
    pub added_tree_roots: Vec<ManifestBranchRef>,
    pub removed_tree_roots: Vec<ManifestBranchRef>,
    pub is_genesis_idempotent_replay: bool,
}

/// Pure deterministic outcome of [`verify_and_plan_accept`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcceptPlan {
    AlreadyAdmitted {
        record_id: RecordId,
        scope: RefScope,
    },
    Admit(Box<RecordAcceptDelta>),
    PendingTransient {
        record_id: RecordId,
    },
    PendingRecorded {
        record_id: RecordId,
        domain: AccessDomainId,
        policy_phase: DomainControlId,
        missing_parents: Vec<RecordId>,
    },
    LocalWork(Box<LocalWorkEntry>),
    Rejected {
        record_id: RecordId,
        err: KernelError,
    },
}

impl AcceptPlan {
    pub fn to_outcome(&self) -> AcceptOutcome {
        match self {
            Self::AlreadyAdmitted { record_id, scope } => AcceptOutcome::Admitted {
                record_id: *record_id,
                scope: *scope,
                superseded_parents: Vec::new(),
                new_refs: Vec::new(),
                is_genesis_idempotent_replay: false,
            },
            Self::Admit(delta) => AcceptOutcome::Admitted {
                record_id: delta.record_id,
                scope: delta.meta.scope,
                superseded_parents: delta.superseded_parents.clone(),
                new_refs: delta.new_refs.clone(),
                is_genesis_idempotent_replay: delta.is_genesis_idempotent_replay,
            },
            Self::PendingTransient { record_id } => AcceptOutcome::PendingDependency {
                record_id: *record_id,
                missing_parents: Vec::new(),
            },
            Self::PendingRecorded {
                record_id,
                missing_parents,
                ..
            } => AcceptOutcome::PendingDependency {
                record_id: *record_id,
                missing_parents: missing_parents.clone(),
            },
            Self::LocalWork(entry) => AcceptOutcome::RoutedToLocalWork(entry.clone()),
            Self::Rejected { err, .. } => AcceptOutcome::DeterministicallyRejected(*err),
        }
    }
}

fn add_blob_refcount_delta(
    deltas: &mut BTreeMap<BlobChunkId, i64>,
    refs: &[RetentionRef],
    sign: i64,
) {
    for r in refs {
        if let RetentionRef::Blob(blob) = r {
            for cid in blob.chunk_ids() {
                let entry = deltas.entry(cid).or_insert(0);
                *entry = entry.saturating_add(sign);
            }
        }
    }
}

/// Pure synchronous single-step record admission verifier.
/// Consumes only the minimal [`AdmissionContextView`] (object head + up to 64 parent metas +
/// domain authority view) and emits a deterministic [`AcceptPlan`].
pub fn verify_and_plan_accept(
    view: &AdmissionContextView<'_>,
    record: SignedRecordV1,
    origin: AdmissionOrigin,
) -> AcceptPlan {
    let record_id = record.record_id();

    if let Some((RecordAdmissionState::Admitted, scope)) = view.existing_record_state {
        return AcceptPlan::AlreadyAdmitted {
            record_id,
            scope: scope.unwrap_or(RefScope::Object),
        };
    }

    // 1. Outer Ed25519 signature check.
    if let Err(err) = record.verify_outer_signature() {
        return AcceptPlan::Rejected { record_id, err };
    }

    let Some(domain) = view.domain else {
        return AcceptPlan::PendingTransient { record_id };
    };
    let parent_domain = view.parent_domain;

    // Unknown policy_phase stays transient so forged phase IDs cannot pollute pending state.
    if !domain.has_control(record.context.policy_phase) {
        return AcceptPlan::PendingTransient { record_id };
    }

    let Some(user_state) = view.author_user else {
        if domain.was_user_ever_member(record.context.author.user) {
            return AcceptPlan::PendingTransient { record_id };
        }
        return AcceptPlan::Rejected {
            record_id,
            err: KernelError::UnknownUser,
        };
    };

    // 2. Preempted phase, explicit `HistorySeal`, and pre-rotation barrier adjudication.
    if domain.is_phase_preempted(record.context.policy_phase) {
        return match origin {
            AdmissionOrigin::Local => AcceptPlan::LocalWork(Box::new(LocalWorkEntry {
                reason: LocalWorkReason::ClosedPhase,
                record,
            })),
            AdmissionOrigin::Remote => AcceptPlan::Rejected {
                record_id,
                err: KernelError::ClosedPhase,
            },
        };
    }

    if let Some(seal) = domain.sealed_phases().get(&record.context.policy_phase) {
        let membership = match view.sealed_membership {
            Some(m) => m,
            None => {
                if seal.is_direct_tip_in_all_clauses(record.context.object, record_id) {
                    SealedMembership::Included
                } else if !seal.object_has_frontier(record.context.object) {
                    SealedMembership::Excluded
                } else {
                    SealedMembership::Unresolved
                }
            }
        };
        match membership {
            SealedMembership::Excluded => {
                return match origin {
                    AdmissionOrigin::Local => AcceptPlan::LocalWork(Box::new(LocalWorkEntry {
                        reason: LocalWorkReason::ClosedPhase,
                        record,
                    })),
                    AdmissionOrigin::Remote => AcceptPlan::Rejected {
                        record_id,
                        err: KernelError::ClosedPhase,
                    },
                };
            }
            SealedMembership::Unresolved => {
                return match origin {
                    AdmissionOrigin::Local => AcceptPlan::LocalWork(Box::new(LocalWorkEntry {
                        reason: LocalWorkReason::ClosedPhase,
                        record,
                    })),
                    AdmissionOrigin::Remote => AcceptPlan::PendingTransient { record_id },
                };
            }
            SealedMembership::Included => {
                if !user_state.was_device_ever_authorized(record.context.author.device) {
                    return AcceptPlan::Rejected {
                        record_id,
                        err: KernelError::DeviceRetired,
                    };
                }
            }
        }
    } else {
        if !user_state.is_device_active(record.context.author.device) {
            return AcceptPlan::Rejected {
                record_id,
                err: KernelError::DeviceRetired,
            };
        }
        if domain.has_unrotated_parent_revocation(parent_domain) {
            return match origin {
                AdmissionOrigin::Local => AcceptPlan::LocalWork(Box::new(LocalWorkEntry {
                    reason: LocalWorkReason::PreRotationBarrierActive,
                    record,
                })),
                AdmissionOrigin::Remote => {
                    if domain
                        .effective_role_at_phase(
                            record.context.author.user,
                            record.context.policy_phase,
                            parent_domain,
                        )
                        .is_none()
                    {
                        return AcceptPlan::Rejected {
                            record_id,
                            err: KernelError::Unauthorized,
                        };
                    }
                    AcceptPlan::PendingRecorded {
                        record_id,
                        domain: record.context.domain,
                        policy_phase: record.context.policy_phase,
                        missing_parents: Vec::new(),
                    }
                }
            };
        }
    }

    let Some(phase_secret) = view.phase_secret else {
        if domain
            .effective_role_at_phase(
                record.context.author.user,
                record.context.policy_phase,
                parent_domain,
            )
            .is_some()
        {
            return AcceptPlan::PendingRecorded {
                record_id,
                domain: record.context.domain,
                policy_phase: record.context.policy_phase,
                missing_parents: Vec::new(),
            };
        }
        return AcceptPlan::PendingTransient { record_id };
    };

    let plaintext = match record.open_plaintext(phase_secret) {
        Ok(pt) => pt,
        Err(err) => return AcceptPlan::Rejected { record_id, err },
    };

    let phase = record.context.policy_phase;

    match plaintext.body() {
        RecordBodyV1::Genesis {
            spec,
            initial_payload,
        } => {
            if !record.context.parents.is_empty() {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::InvalidBodyForParents,
                };
            }
            if spec.derive_object_id(record.context.domain) != record.context.object
                || spec.creator_user != record.context.author.user
            {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::InvalidGenesisBinding,
                };
            }
            if let Some(payload) = initial_payload
                && let Err(err) = payload.validate(record.context.domain)
            {
                return AcceptPlan::Rejected { record_id, err };
            }
            // Enforce full `BaseWritePolicy` on Genesis (`is_creator == true`): prevents a regular
            // Editor from forging a `ManagersOnly` or unauthorized `Group(g)` object.
            if !check_base_write_policy(
                domain,
                phase,
                parent_domain,
                spec.write_policy.base(),
                record.context.author.user,
                spec.creator_user,
            ) {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::Unauthorized,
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

            let meta = RecordMetaV1 {
                record_id,
                domain: record.context.domain,
                object: record.context.object,
                author: record.context.author,
                policy_phase: phase,
                scope: RefScope::Object,
                causal_height: 0,
                is_genesis: true,
                parents: record.context.parents.clone(),
                same_domain_refs: same_domain_refs.clone(),
            };

            if let Some(existing) = view.object_core {
                if existing.genesis != *spec {
                    return AcceptPlan::Rejected {
                        record_id,
                        err: KernelError::InvalidGenesisBinding,
                    };
                }
                let has_non_genesis = existing.has_non_genesis();
                let new_canonical = existing.canonical_genesis_id.min(record_id);
                let mut tips_removed = Vec::new();
                let mut tips_added = Vec::new();
                if !has_non_genesis && new_canonical != existing.canonical_genesis_id {
                    tips_removed.push(existing.canonical_genesis_id);
                    tips_added.push(new_canonical);
                }
                // Canonicalize genesis active refs to the minimum admitted genesis `RecordId` so
                // alternate genesis arrival permutations (`[G1, G2]` vs `[G2, G1]`) converge to
                // bit-identical `ObjectHeadCoreV1`, `active_refs`, and blob refcounts.
                let genesis_refs_still_active = !has_non_genesis
                    || matches!(
                        existing.genesis.write_policy,
                        WritePolicy::SubkeyAuthorOnly { .. }
                    );
                let mut active_refs_removed = Vec::new();
                let mut active_refs_added = None;
                let mut blob_refcount_deltas = BTreeMap::new();
                let mut removed_tree_roots = Vec::new();
                let mut added_tree_roots = Vec::new();
                let genesis_active_ref_id = if new_canonical != existing.canonical_genesis_id
                    && genesis_refs_still_active
                {
                    if let Some(old_gid) = existing.genesis_active_ref_id {
                        if let Some(old_refs) =
                            view.parent_active_refs.get(&(RefScope::Object, old_gid))
                        {
                            add_blob_refcount_delta(&mut blob_refcount_deltas, old_refs, -1);
                            for r in old_refs {
                                if let RetentionRef::Blob(blob) = r
                                    && let Some(root) = blob.tree_root()
                                {
                                    removed_tree_roots.push(root.clone());
                                }
                            }
                        }
                        active_refs_removed.push((RefScope::Object, old_gid));
                    }
                    if !same_domain_refs.is_empty() {
                        add_blob_refcount_delta(&mut blob_refcount_deltas, &same_domain_refs, 1);
                        for r in &same_domain_refs {
                            if let RetentionRef::Blob(blob) = r
                                && let Some(root) = blob.tree_root()
                            {
                                added_tree_roots.push(root.clone());
                            }
                        }
                        active_refs_added =
                            Some(((RefScope::Object, record_id), same_domain_refs.clone()));
                        Some(record_id)
                    } else {
                        None
                    }
                } else {
                    existing.genesis_active_ref_id
                };
                blob_refcount_deltas.retain(|_, v| *v != 0);
                let new_refs = if active_refs_added.is_some() {
                    same_domain_refs
                } else {
                    Vec::new()
                };
                let updated_core = ObjectHeadCoreV1 {
                    domain: existing.domain,
                    object: existing.object,
                    genesis: existing.genesis.clone(),
                    canonical_genesis_id: new_canonical,
                    genesis_active_ref_id,
                    genesis_count: existing.genesis_count.saturating_add(1),
                    admitted_count: existing.admitted_count.saturating_add(1),
                };
                return AcceptPlan::Admit(Box::new(RecordAcceptDelta {
                    record_id,
                    record: Box::new(record),
                    plaintext: Box::new(plaintext),
                    meta,
                    updated_core,
                    genesis_added: Some(record_id),
                    tips_removed,
                    tips_added,
                    active_refs_removed,
                    active_refs_added,
                    superseded_parents: Vec::new(),
                    new_refs,
                    blob_refcount_deltas,
                    added_tree_roots,
                    removed_tree_roots,
                    is_genesis_idempotent_replay: true,
                }));
            }

            let mut blob_refcount_deltas = BTreeMap::new();
            let mut added_tree_roots = Vec::new();
            let mut active_refs_added = None;
            let genesis_active_ref_id = if !same_domain_refs.is_empty() {
                add_blob_refcount_delta(&mut blob_refcount_deltas, &same_domain_refs, 1);
                blob_refcount_deltas.retain(|_, v| *v != 0);
                for r in &same_domain_refs {
                    if let RetentionRef::Blob(blob) = r
                        && let Some(root) = blob.tree_root()
                    {
                        added_tree_roots.push(root.clone());
                    }
                }
                active_refs_added = Some(((RefScope::Object, record_id), same_domain_refs.clone()));
                Some(record_id)
            } else {
                None
            };
            let updated_core = ObjectHeadCoreV1 {
                domain: record.context.domain,
                object: record.context.object,
                genesis: spec.clone(),
                canonical_genesis_id: record_id,
                genesis_active_ref_id,
                genesis_count: 1,
                admitted_count: 1,
            };
            AcceptPlan::Admit(Box::new(RecordAcceptDelta {
                record_id,
                record: Box::new(record),
                plaintext: Box::new(plaintext),
                meta,
                updated_core,
                genesis_added: Some(record_id),
                tips_removed: Vec::new(),
                tips_added: vec![record_id],
                active_refs_removed: Vec::new(),
                active_refs_added,
                superseded_parents: Vec::new(),
                new_refs: same_domain_refs,
                blob_refcount_deltas,
                added_tree_roots,
                removed_tree_roots: Vec::new(),
                is_genesis_idempotent_replay: false,
            }))
        }
        RecordBodyV1::Append { payload } => {
            if record.context.parents.is_empty() {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::InvalidBodyForParents,
                };
            }
            if let Err(err) = payload.validate(record.context.domain) {
                return AcceptPlan::Rejected { record_id, err };
            }

            let Some(author_role) =
                domain.effective_role_at_phase(record.context.author.user, phase, parent_domain)
            else {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::Unauthorized,
                };
            };

            if record.context.parents.iter().any(|p| {
                view.parent_states.get(p) == Some(&RecordAdmissionState::DeterministicallyRejected)
            }) {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::ClosedPhase,
                };
            }

            let Some(existing_core) = view.object_core else {
                if !author_role.can_edit() {
                    return AcceptPlan::PendingTransient { record_id };
                }
                return AcceptPlan::PendingRecorded {
                    record_id,
                    domain: record.context.domain,
                    policy_phase: phase,
                    missing_parents: record.context.parents.as_slice().to_vec(),
                };
            };

            let genesis = &existing_core.genesis;
            if let Err(err) = validate_no_compression_flag(
                genesis.flags,
                Some(payload),
                plaintext.retained_refs().as_slice(),
            ) {
                return AcceptPlan::Rejected { record_id, err };
            }
            if record.context.parents.len() > genesis.dag_policy.max_parents() {
                return AcceptPlan::Rejected {
                    record_id,
                    err: KernelError::InvalidParentCount,
                };
            }

            let scope = match genesis.write_policy {
                WritePolicy::Direct(base) => {
                    if plaintext.subkey().is_some() {
                        return AcceptPlan::Rejected {
                            record_id,
                            err: KernelError::SubkeyForbidden,
                        };
                    }
                    if !check_base_write_policy(
                        domain,
                        phase,
                        parent_domain,
                        base,
                        record.context.author.user,
                        genesis.creator_user,
                    ) {
                        return AcceptPlan::Rejected {
                            record_id,
                            err: KernelError::Unauthorized,
                        };
                    }
                    RefScope::Object
                }
                WritePolicy::SubkeyAuthorOnly { base } => {
                    let Some(claim) = plaintext.subkey() else {
                        return AcceptPlan::Rejected {
                            record_id,
                            err: KernelError::SubkeyRequired,
                        };
                    };
                    let base_ok = check_base_write_policy(
                        domain,
                        phase,
                        parent_domain,
                        base,
                        record.context.author.user,
                        genesis.creator_user,
                    );
                    let owner_ok = record.context.author.user == claim.owner_user
                        || author_role.is_manager_or_owner();
                    if !base_ok || !owner_ok {
                        return AcceptPlan::Rejected {
                            record_id,
                            err: KernelError::SubkeyUnauthorized,
                        };
                    }
                    RefScope::Subkey(claim.subkey_id(record.context.domain, record.context.object))
                }
            };

            let mut missing_parents = Vec::new();
            let mut max_parent_height = 0u64;
            let mut superseded_parents = Vec::new();
            for &p in record.context.parents.iter() {
                if let Some(p_meta) = view.parent_metas.get(&p) {
                    if p_meta.domain != record.context.domain
                        || p_meta.object != record.context.object
                        || !domain.is_ancestor_or_eq(p_meta.policy_phase, phase)
                    {
                        return AcceptPlan::Rejected {
                            record_id,
                            err: KernelError::InvalidBodyForParents,
                        };
                    }
                    max_parent_height = max_parent_height.max(p_meta.causal_height);
                    if p_meta.scope == scope {
                        superseded_parents.push(p);
                    }
                } else {
                    missing_parents.push(p);
                }
            }
            if !missing_parents.is_empty() {
                return AcceptPlan::PendingRecorded {
                    record_id,
                    domain: record.context.domain,
                    policy_phase: phase,
                    missing_parents,
                };
            }

            if scope == RefScope::Object
                && let Some(gid) = existing_core.genesis_active_ref_id
                && !superseded_parents.contains(&gid)
            {
                superseded_parents.push(gid);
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

            let mut tips_removed: Vec<RecordId> = record.context.parents.iter().copied().collect();
            if !tips_removed.contains(&existing_core.canonical_genesis_id) {
                tips_removed.push(existing_core.canonical_genesis_id);
            }

            let mut blob_refcount_deltas = BTreeMap::new();
            let mut active_refs_removed = Vec::new();
            let mut removed_tree_roots = Vec::new();
            for &sup in &superseded_parents {
                if let Some(old_refs) = view.parent_active_refs.get(&(scope, sup)) {
                    add_blob_refcount_delta(&mut blob_refcount_deltas, old_refs, -1);
                    for r in old_refs {
                        if let RetentionRef::Blob(blob) = r
                            && let Some(root) = blob.tree_root()
                        {
                            removed_tree_roots.push(root.clone());
                        }
                    }
                    active_refs_removed.push((scope, sup));
                }
            }
            let mut added_tree_roots = Vec::new();
            let active_refs_added = if !same_domain_refs.is_empty() {
                add_blob_refcount_delta(&mut blob_refcount_deltas, &same_domain_refs, 1);
                for r in &same_domain_refs {
                    if let RetentionRef::Blob(blob) = r
                        && let Some(root) = blob.tree_root()
                    {
                        added_tree_roots.push(root.clone());
                    }
                }
                Some(((scope, record_id), same_domain_refs.clone()))
            } else {
                None
            };
            blob_refcount_deltas.retain(|_, v| *v != 0);

            let updated_core = ObjectHeadCoreV1 {
                domain: existing_core.domain,
                object: existing_core.object,
                genesis: existing_core.genesis.clone(),
                canonical_genesis_id: existing_core.canonical_genesis_id,
                genesis_active_ref_id: if scope == RefScope::Object {
                    None
                } else {
                    existing_core.genesis_active_ref_id
                },
                genesis_count: existing_core.genesis_count,
                admitted_count: existing_core.admitted_count.saturating_add(1),
            };

            let meta = RecordMetaV1 {
                record_id,
                domain: record.context.domain,
                object: record.context.object,
                author: record.context.author,
                policy_phase: phase,
                scope,
                causal_height: max_parent_height.saturating_add(1),
                is_genesis: false,
                parents: record.context.parents.clone(),
                same_domain_refs: same_domain_refs.clone(),
            };

            AcceptPlan::Admit(Box::new(RecordAcceptDelta {
                record_id,
                record: Box::new(record),
                plaintext: Box::new(plaintext),
                meta,
                updated_core,
                genesis_added: None,
                tips_removed,
                tips_added: vec![record_id],
                active_refs_removed,
                active_refs_added,
                superseded_parents,
                new_refs: same_domain_refs,
                blob_refcount_deltas,
                added_tree_roots,
                removed_tree_roots,
                is_genesis_idempotent_replay: false,
            }))
        }
    }
}

/// Deterministic delta emitted when retroactive `HistorySeal` or phase preemption evicts one or
/// more records from an object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectEvictionDelta {
    pub evicted_record_ids: BTreeSet<RecordId>,
    /// `None` when the object has no surviving genesis or admitted records and must be deleted.
    pub updated_head: Option<ObjectHeadStateV1>,
    /// Exact signed per-chunk refcount deltas (`new_active - old_active`) for `NS_BLOB_REFCOUNTS`.
    pub blob_refcount_deltas: BTreeMap<BlobChunkId, i64>,
}

/// Pure deterministic retroactive eviction for a single object when phases are sealed or preempted.
/// Recomputes `ObjectHeadStateV1` (`tips`, `active_refs`, `genesis_record_ids`, `admitted_count`)
/// in canonical Kahn topological order and outputs exact `blob_refcount_deltas`.
pub fn plan_object_eviction(
    current_head: &ObjectHeadStateV1,
    all_object_records: &BTreeMap<RecordId, RecordMetaV1>,
    witness_parents: &BTreeMap<RecordId, Vec<RecordId>>,
    invalidated_phases: &BTreeSet<DomainControlId>,
    updated_sealed_phases: &BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>>,
) -> Option<ObjectEvictionDelta> {
    let mut seal_evals = BTreeMap::new();
    for meta in all_object_records.values() {
        let phase = meta.policy_phase;
        if let Some(seal) = updated_sealed_phases.get(&phase)
            && !seal_evals.contains_key(&phase)
        {
            let eval = seal.evaluate_object(current_head.object, |rid| {
                all_object_records
                    .get(&rid)
                    .map(|m| m.parents.as_slice())
                    .or_else(|| witness_parents.get(&rid).map(Vec::as_slice))
            });
            seal_evals.insert(phase, eval);
        }
    }

    let mut evicted = BTreeSet::new();
    for (&rid, meta) in all_object_records {
        let phase_preempted = invalidated_phases.contains(&meta.policy_phase);
        let excluded_by_seal = seal_evals
            .get(&meta.policy_phase)
            .is_some_and(|eval| eval.membership(rid) == SealedMembership::Excluded);
        if phase_preempted || excluded_by_seal {
            evicted.insert(rid);
        }
    }
    if evicted.is_empty() {
        return None;
    }

    // Transitively evict every causal descendant depending on an evicted parent.
    let mut children: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
    for (&rid, meta) in all_object_records {
        for &p in meta.parents.iter() {
            children.entry(p).or_default().push(rid);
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

    let mut blob_refcount_deltas: BTreeMap<BlobChunkId, i64> = BTreeMap::new();
    for refs in current_head.active_refs.values() {
        add_blob_refcount_delta(&mut blob_refcount_deltas, refs, -1);
    }

    let surviving_genesis: BTreeSet<RecordId> = current_head
        .genesis_record_ids
        .iter()
        .copied()
        .filter(|gid| !evicted.contains(gid) && all_object_records.contains_key(gid))
        .collect();

    if surviving_genesis.is_empty() || evicted.len() >= all_object_records.len() {
        let all_rids: BTreeSet<RecordId> = all_object_records.keys().copied().collect();
        blob_refcount_deltas.retain(|_, v| *v != 0);
        return Some(ObjectEvictionDelta {
            evicted_record_ids: all_rids,
            updated_head: None,
            blob_refcount_deltas,
        });
    }

    // Rebuild derived head state over surviving records in deterministic Kahn topological order.
    let surviving: BTreeMap<RecordId, &RecordMetaV1> = all_object_records
        .iter()
        .filter(|(rid, _)| !evicted.contains(rid))
        .map(|(&rid, m)| (rid, m))
        .collect();

    let mut in_degree: BTreeMap<RecordId, usize> = BTreeMap::new();
    let mut surv_children: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
    for (&rid, meta) in &surviving {
        let mut deg = 0usize;
        for &p in meta.parents.iter() {
            if surviving.contains_key(&p) {
                deg = deg.saturating_add(1);
                surv_children.entry(p).or_default().push(rid);
            }
        }
        in_degree.insert(rid, deg);
    }
    let mut ready: BTreeSet<RecordId> = in_degree
        .iter()
        .filter_map(|(&rid, &deg)| (deg == 0).then_some(rid))
        .collect();
    let mut ordered = Vec::with_capacity(surviving.len());
    while let Some(rid) = ready.pop_first() {
        ordered.push(rid);
        if let Some(ch) = surv_children.get(&rid) {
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
    if ordered.len() < surviving.len() {
        for (&rid, &deg) in &in_degree {
            if deg > 0 {
                ordered.push(rid);
            }
        }
    }

    let mut tips = BTreeSet::new();
    let mut active_refs: BTreeMap<(RefScope, RecordId), Vec<RetentionRef>> = BTreeMap::new();
    let has_non_genesis = surviving.len() > surviving_genesis.len();
    let canonical_genesis_tip = surviving_genesis.iter().next().copied();

    for rid in ordered {
        let Some(&meta) = surviving.get(&rid) else {
            continue;
        };
        if meta.is_genesis {
            if !has_non_genesis && canonical_genesis_tip == Some(rid) {
                tips.insert(rid);
            }
            if canonical_genesis_tip == Some(rid) && !meta.same_domain_refs.is_empty() {
                active_refs.insert((RefScope::Object, rid), meta.same_domain_refs.clone());
            }
        } else {
            for &p in meta.parents.iter() {
                tips.remove(&p);
                if let Some(&p_meta) = surviving.get(&p)
                    && p_meta.scope == meta.scope
                {
                    active_refs.remove(&(meta.scope, p));
                }
            }
            for &gid in &surviving_genesis {
                tips.remove(&gid);
                if meta.scope == RefScope::Object {
                    active_refs.remove(&(RefScope::Object, gid));
                }
            }
            if !meta.same_domain_refs.is_empty() {
                active_refs.insert((meta.scope, rid), meta.same_domain_refs.clone());
            }
            tips.insert(rid);
        }
    }

    for refs in active_refs.values() {
        add_blob_refcount_delta(&mut blob_refcount_deltas, refs, 1);
    }
    blob_refcount_deltas.retain(|_, v| *v != 0);

    let updated_head = ObjectHeadStateV1 {
        domain: current_head.domain,
        object: current_head.object,
        genesis: current_head.genesis.clone(),
        genesis_record_ids: surviving_genesis,
        tips,
        active_refs,
        admitted_count: surviving.len() as u64,
    };

    Some(ObjectEvictionDelta {
        evicted_record_ids: evicted,
        updated_head: Some(updated_head),
        blob_refcount_deltas,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{
        DomainControlOp, DomainControlRecordV1, DomainGenesisV1, DomainTopology, GrantableRole,
    };
    use crate::identity::{UserControlOp, UserControlRecordV1, UserIdentity};
    use crate::memory_replica::MemoryReplica;

    #[test]
    fn genesis_enforces_base_write_policy_rejects_editor_managers_only_and_unauthorized_group() {
        let owner = UserIdentity::from_seed([0x01; 32]);
        let editor = UserIdentity::from_seed([0x02; 32]);
        let viewer = UserIdentity::from_seed([0x03; 32]);
        let o_dev = DeviceIdentity::from_seed(owner.user_id(), [0x11; 32]);
        let e_dev = DeviceIdentity::from_seed(editor.user_id(), [0x12; 32]);
        let v_dev = DeviceIdentity::from_seed(viewer.user_id(), [0x13; 32]);

        let mut replica = MemoryReplica::default();
        for (u, d) in [(&owner, &o_dev), (&editor, &e_dev), (&viewer, &v_dev)] {
            replica
                .apply_user_control(UserControlRecordV1::sign_genesis(
                    u,
                    UserControlOp::AuthorizeDevice {
                        device: d.device_id(),
                        hpke_pubkey: d.hpke_public_key(),
                    },
                ))
                .expect("uc");
        }

        let dom = AccessDomainId::from_bytes([0x55; 32]);
        let secret0 = PhaseSecret::from_bytes([0x66; 32]);
        let commit0 = derive_phase_secret_commit(dom, &secret0);
        let dc_gen = DomainControlRecordV1::sign_genesis(
            DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            BTreeMap::from([
                (editor.user_id(), GrantableRole::Editor),
                (viewer.user_id(), GrantableRole::Viewer),
            ]),
            commit0,
            None,
            &o_dev,
        );
        let phase0 = replica
            .apply_domain_control(dc_gen)
            .expect("gen")
            .control_id;
        replica
            .register_phase_secret(dom, phase0, secret0.clone())
            .expect("sec");

        let grp = GroupId::from_bytes([0x77; 32]);
        let attempt = |rep: &mut MemoryReplica,
                       signer: &DeviceIdentity,
                       wp: WritePolicy,
                       nonce_tag: u8|
         -> AcceptOutcome {
            let spec = ObjectGenesisV1 {
                type_id: TypeId::new("core.dir@1").expect("tid"),
                write_policy: wp,
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: signer.user_id(),
                creation_nonce: [nonce_tag; 32],
                initial_content_root: None,
            };
            let oid = spec.derive_object_id(dom);
            let pt =
                RecordPlaintextV1::genesis(spec, None, BoundedCanonicalSet::empty()).expect("pt");
            let rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain: dom,
                    object: oid,
                    author: signer.device_ref(),
                    policy_phase: phase0,
                    parents: BoundedCanonicalSet::empty(),
                },
                &pt,
                &secret0,
                ObjectNonce::from_bytes([nonce_tag; 24]),
                signer,
            )
            .expect("seal");
            rep.accept_record(rec, AdmissionOrigin::Remote)
        };

        // Editor MUST NOT create ManagersOnly or Group(grp) without being in `grp`.
        assert_eq!(
            attempt(
                &mut replica,
                &e_dev,
                WritePolicy::Direct(BaseWritePolicy::ManagersOnly),
                1
            ),
            AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized)
        );
        assert_eq!(
            attempt(
                &mut replica,
                &e_dev,
                WritePolicy::Direct(BaseWritePolicy::Group(grp)),
                2
            ),
            AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized)
        );
        // Viewer MUST NOT create DomainEditors or AuthorOnly.
        assert_eq!(
            attempt(
                &mut replica,
                &v_dev,
                WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                3
            ),
            AcceptOutcome::DeterministicallyRejected(KernelError::Unauthorized)
        );
        // Editor CAN create DomainEditors & AuthorOnly; Owner CAN create ManagersOnly.
        assert!(matches!(
            attempt(
                &mut replica,
                &e_dev,
                WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                4
            ),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            attempt(
                &mut replica,
                &e_dev,
                WritePolicy::Direct(BaseWritePolicy::AuthorOnly),
                5
            ),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            attempt(
                &mut replica,
                &o_dev,
                WritePolicy::Direct(BaseWritePolicy::ManagersOnly),
                6
            ),
            AcceptOutcome::Admitted { .. }
        ));
    }

    #[test]
    fn object_head_and_record_meta_canonical_roundtrip() {
        let dom = AccessDomainId::from_bytes([1; 32]);
        let oid = ObjectId::from_bytes([2; 32]);
        let rid = RecordId::from_bytes([3; 32]);
        let phase = DomainControlId::from_bytes([4; 32]);
        let user = UserId::from_bytes([5; 32]);
        let dev = protocol_core::DeviceId::from_bytes([6; 32]);
        let meta = RecordMetaV1 {
            record_id: rid,
            domain: dom,
            object: oid,
            author: DeviceRef { user, device: dev },
            policy_phase: phase,
            scope: RefScope::Object,
            causal_height: 7,
            is_genesis: false,
            parents: BoundedCanonicalSet::singleton(RecordId::from_bytes([8; 32])).expect("p"),
            same_domain_refs: vec![RetentionRef::Object {
                domain: dom,
                object: ObjectId::from_bytes([9; 32]),
            }],
        };
        let bytes = meta.to_canonical_bytes();
        assert_eq!(
            RecordMetaV1::from_canonical_bytes(&bytes).expect("decode meta"),
            meta
        );

        let core = ObjectHeadCoreV1 {
            domain: dom,
            object: oid,
            genesis: ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: user,
                creation_nonce: [0xAA; 32],
                initial_content_root: None,
            },
            canonical_genesis_id: rid,
            genesis_active_ref_id: Some(rid),
            genesis_count: 1,
            admitted_count: 1,
        };
        let hbytes = core.to_canonical_bytes();
        assert_eq!(
            ObjectHeadCoreV1::from_canonical_bytes(&hbytes).expect("decode core"),
            core
        );
    }

    #[test]
    fn verify_and_plan_accept_rejects_policy_phase_older_than_parent_phase() {
        let owner = UserIdentity::from_seed([0x61; 32]);
        let owner_d = DeviceIdentity::from_seed(owner.user_id(), [0x62; 32]);
        let uc = UserControlRecordV1::sign_genesis(
            &owner,
            UserControlOp::AuthorizeDevice {
                device: owner_d.device_id(),
                hpke_pubkey: owner_d.hpke_public_key(),
            },
        );
        let mut u_state = UserControlState::default();
        u_state.apply(uc).expect("uc");
        let users = BTreeMap::from([(owner.user_id(), u_state)]);

        let dom_id = AccessDomainId::from_bytes([0x63; 32]);
        let sec = PhaseSecret::from_bytes([0x64; 32]);
        let commit0 = derive_phase_secret_commit(dom_id, &sec);
        let dc0 = DomainControlRecordV1::sign_genesis(
            DomainGenesisV1 {
                domain: dom_id,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            BTreeMap::new(),
            commit0,
            None,
            &owner_d,
        );
        let phase0 = dc0.control_id();
        let mut domain = DomainState::from_genesis(dc0, &users, None).expect("gen");
        // Advance control DAG with a non-sealing metadata op so phase0 remains unsealed.
        let dc1 = DomainControlRecordV1::sign(
            dom_id,
            BoundedCanonicalSet::singleton(phase0).expect("p"),
            1,
            0,
            None,
            DomainControlOp::SetDomainMeta {
                label: Some("v2".into()),
                app_tag: None,
            },
            &owner_d,
        );
        let phase1 = dc1.control_id();
        domain.apply_control(dc1, &users, None).expect("dc1");

        // validate_phase_secret MUST fail closed on non-rotating Inherit phases too!
        let wrong_sec = PhaseSecret::from_bytes([0x99; 32]);
        assert_eq!(
            validate_phase_secret(&domain, phase1, &wrong_sec, None),
            Err(KernelError::Unauthorized)
        );
        assert_eq!(validate_phase_secret(&domain, phase1, &sec, None), Ok(true));

        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: owner.user_id(),
            creation_nonce: [0x65; 32],
            initial_content_root: None,
        };
        let oid = spec.derive_object_id(dom_id);
        let r0 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom_id,
                object: oid,
                author: owner_d.device_ref(),
                policy_phase: phase0,
                parents: BoundedCanonicalSet::empty(),
            },
            &RecordPlaintextV1::genesis(spec.clone(), None, BoundedCanonicalSet::empty())
                .expect("pt0"),
            &sec,
            ObjectNonce::from_bytes([1; 24]),
            &owner_d,
        )
        .expect("r0");
        let r1 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom_id,
                object: oid,
                author: owner_d.device_ref(),
                policy_phase: phase1,
                parents: BoundedCanonicalSet::singleton(r0.record_id()).expect("p"),
            },
            &RecordPlaintextV1::append(
                None,
                RecordPayloadV1::Inline(InlinePayload::from_slice(b"at-phase1").expect("in")),
                BoundedCanonicalSet::empty(),
            )
            .expect("pt1"),
            &sec,
            ObjectNonce::from_bytes([2; 24]),
            &owner_d,
        )
        .expect("r1");
        // Malicious child record cites `r1` (at `phase1`) as parent while claiming older `phase0`!
        let r2_inverted = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom_id,
                object: oid,
                author: owner_d.device_ref(),
                policy_phase: phase0,
                parents: BoundedCanonicalSet::singleton(r1.record_id()).expect("p"),
            },
            &RecordPlaintextV1::append(
                None,
                RecordPayloadV1::Inline(InlinePayload::from_slice(b"inverted").expect("in")),
                BoundedCanonicalSet::empty(),
            )
            .expect("pt2"),
            &sec,
            ObjectNonce::from_bytes([3; 24]),
            &owner_d,
        )
        .expect("r2");

        let core = ObjectHeadCoreV1 {
            domain: dom_id,
            object: oid,
            genesis: spec,
            canonical_genesis_id: r0.record_id(),
            genesis_active_ref_id: None,
            genesis_count: 1,
            admitted_count: 2,
        };
        let r1_meta = RecordMetaV1 {
            record_id: r1.record_id(),
            domain: dom_id,
            object: oid,
            author: owner_d.device_ref(),
            policy_phase: phase1,
            scope: RefScope::Object,
            causal_height: 1,
            is_genesis: false,
            parents: BoundedCanonicalSet::singleton(r0.record_id()).expect("p"),
            same_domain_refs: Vec::new(),
        };
        let parent_states = BTreeMap::from([(r1.record_id(), RecordAdmissionState::Admitted)]);
        let parent_metas = BTreeMap::from([(r1.record_id(), r1_meta)]);
        let parent_active_refs = BTreeMap::new();
        let view = AdmissionContextView {
            domain: Some(&domain),
            parent_domain: None,
            author_user: users.get(&owner.user_id()),
            phase_secret: Some(&sec),
            object_core: Some(&core),
            existing_record_state: None,
            parent_states: &parent_states,
            parent_metas: &parent_metas,
            parent_active_refs: &parent_active_refs,
            sealed_membership: None,
        };
        let plan = verify_and_plan_accept(&view, r2_inverted, AdmissionOrigin::Remote);
        assert!(matches!(
            plan,
            AcceptPlan::Rejected {
                err: KernelError::InvalidBodyForParents,
                ..
            }
        ));
    }

    #[test]
    fn alternate_genesis_arrival_orders_converge_to_bit_identical_active_ref_and_head() {
        let owner = UserIdentity::from_seed([0x71; 32]);
        let d1 = DeviceIdentity::from_seed(owner.user_id(), [0x72; 32]);
        let d2 = DeviceIdentity::from_seed(owner.user_id(), [0x73; 32]);
        let uc0 = UserControlRecordV1::sign_genesis(
            &owner,
            UserControlOp::AuthorizeDevice {
                device: d1.device_id(),
                hpke_pubkey: d1.hpke_public_key(),
            },
        );
        let uc1 = UserControlRecordV1::sign_next(
            &owner,
            &uc0,
            UserControlOp::AuthorizeDevice {
                device: d2.device_id(),
                hpke_pubkey: d2.hpke_public_key(),
            },
        );
        let dom = AccessDomainId::from_bytes([0x74; 32]);
        let sec = PhaseSecret::from_bytes([0x75; 32]);
        let commit0 = derive_phase_secret_commit(dom, &sec);
        let dc0 = DomainControlRecordV1::sign_genesis(
            DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            BTreeMap::new(),
            commit0,
            None,
            &d1,
        );
        let phase0 = dc0.control_id();

        let desc = crate::blob::ChunkDescriptor::new(
            BlobChunkId::from_bytes([0x76; 32]),
            dom,
            crate::blob::ChunkEncoding::none(
                protocol_core::ChunkLogicalLen::try_from_u32(32).expect("len"),
            ),
            crate::blob::ChunkKey::from_bytes([0x77; 32]),
            ContentHash::from_bytes([0x78; 32]),
        );
        let blob = BlobRef::new(dom, vec![desc]).expect("blob");
        let payload = RecordPayloadV1::External(blob.clone());
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: owner.user_id(),
            creation_nonce: [0x79; 32],
            initial_content_root: Some(payload.content_root()),
        };
        let oid = spec.derive_object_id(dom);
        let refs = BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("refs");
        let pt = RecordPlaintextV1::genesis(spec, Some(payload), refs).expect("pt");
        let g1 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom,
                object: oid,
                author: d1.device_ref(),
                policy_phase: phase0,
                parents: BoundedCanonicalSet::empty(),
            },
            &pt,
            &sec,
            ObjectNonce::from_bytes([0x11; 24]),
            &d1,
        )
        .expect("g1");
        let g2 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom,
                object: oid,
                author: d2.device_ref(),
                policy_phase: phase0,
                parents: BoundedCanonicalSet::empty(),
            },
            &pt,
            &sec,
            ObjectNonce::from_bytes([0x22; 24]),
            &d2,
        )
        .expect("g2");
        assert_ne!(g1.record_id(), g2.record_id());

        let run = |first: SignedRecordV1, second: SignedRecordV1| -> MemoryReplica {
            let mut r = MemoryReplica::default();
            r.apply_user_control(uc0.clone()).expect("uc0");
            r.apply_user_control(uc1.clone()).expect("uc1");
            r.apply_domain_control(dc0.clone()).expect("dc0");
            r.register_phase_secret(dom, phase0, sec.clone())
                .expect("sec");
            assert!(matches!(
                r.accept_record(first, AdmissionOrigin::Remote),
                AcceptOutcome::Admitted { .. }
            ));
            assert!(matches!(
                r.accept_record(second, AdmissionOrigin::Remote),
                AcceptOutcome::Admitted { .. }
            ));
            r
        };

        let rep_a = run(g1.clone(), g2.clone());
        let rep_b = run(g2.clone(), g1.clone());
        let head_a = rep_a.object_head(dom, oid).expect("head a");
        let head_b = rep_b.object_head(dom, oid).expect("head b");
        assert_eq!(
            head_a, head_b,
            "[G1, G2] and [G2, G1] must be bit-identical"
        );
        assert_eq!(head_a.core(), head_b.core());
        let expected_min = g1.record_id().min(g2.record_id());
        assert_eq!(head_a.core().canonical_genesis_id, expected_min);
        assert_eq!(head_a.core().genesis_active_ref_id, Some(expected_min));
        assert_eq!(
            rep_a.domain_live_blob_chunks(dom),
            rep_b.domain_live_blob_chunks(dom)
        );
    }

    #[test]
    fn managed_child_group_write_policy_fails_closed_when_parent_missing() {
        let owner = UserIdentity::from_seed([0x81; 32]);
        let editor = UserIdentity::from_seed([0x82; 32]);
        let o_dev = DeviceIdentity::from_seed(owner.user_id(), [0x83; 32]);
        let e_dev = DeviceIdentity::from_seed(editor.user_id(), [0x84; 32]);
        let mut users = BTreeMap::new();
        for (u, d) in [(&owner, &o_dev), (&editor, &e_dev)] {
            let mut st = UserControlState::default();
            st.apply(UserControlRecordV1::sign_genesis(
                u,
                UserControlOp::AuthorizeDevice {
                    device: d.device_id(),
                    hpke_pubkey: d.hpke_public_key(),
                },
            ))
            .expect("uc");
            users.insert(u.user_id(), st);
        }

        let parent_id = AccessDomainId::from_bytes([0x85; 32]);
        let p_sec = PhaseSecret::from_bytes([0x86; 32]);
        let p_dc0 = DomainControlRecordV1::sign_genesis(
            DomainGenesisV1 {
                domain: parent_id,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            BTreeMap::from([(editor.user_id(), GrantableRole::Editor)]),
            derive_phase_secret_commit(parent_id, &p_sec),
            None,
            &o_dev,
        );
        let parent_anchor = p_dc0.control_id();
        let parent_dom = DomainState::from_genesis(p_dc0, &users, None).expect("parent");

        let child_id = AccessDomainId::from_bytes([0x87; 32]);
        let c_sec = PhaseSecret::from_bytes([0x88; 32]);
        let c_dc0 = DomainControlRecordV1::sign_genesis(
            DomainGenesisV1 {
                domain: child_id,
                topology: DomainTopology::ManagedChild {
                    parent_domain: parent_id,
                    parent_control_anchor: parent_anchor,
                },
                founder: owner.user_id(),
            },
            BTreeMap::from([(editor.user_id(), GrantableRole::Editor)]),
            derive_phase_secret_commit(child_id, &c_sec),
            None,
            &o_dev,
        );
        let c_phase0 = c_dc0.control_id();
        let mut child_dom =
            DomainState::from_genesis(c_dc0, &users, Some(&parent_dom)).expect("child");
        let grp = GroupId::from_bytes([0x89; 32]);
        let c_dc1 = DomainControlRecordV1::sign(
            child_id,
            BoundedCanonicalSet::singleton(c_phase0).expect("p"),
            1,
            0,
            Some(parent_anchor),
            DomainControlOp::SetGroupMember {
                group: grp,
                user: editor.user_id(),
                present: true,
            },
            &o_dev,
        );
        let c_phase1 = c_dc1.control_id();
        child_dom
            .apply_control(c_dc1, &users, Some(&parent_dom))
            .expect("group add");

        assert!(check_base_write_policy(
            &child_dom,
            c_phase1,
            Some(&parent_dom),
            BaseWritePolicy::Group(grp),
            editor.user_id(),
            owner.user_id(),
        ));
        assert!(!check_base_write_policy(
            &child_dom,
            c_phase1,
            None,
            BaseWritePolicy::Group(grp),
            editor.user_id(),
            owner.user_id(),
        ));
        assert!(!child_dom.is_user_in_group_at(c_phase1, grp, editor.user_id(), None));
    }
}
