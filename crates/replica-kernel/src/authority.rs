//! Pure synchronous strict-hierarchy two-tier causal control DAG (`AccessDomain`).
//!
//! Governance invariants:
//! - Strict role ordering: `Viewer(0) < Editor(1) < Manager(2) < Owner(3)`.
//! - Every domain has a unique sovereign `Owner`; `Root` domains support explicit
//!   `TransferOwnership` (monotonically advancing `owner_epoch`), while `ManagedChild`
//!   private channels inherit sovereignty dynamically from their parent `Root` `Owner`.
//! - Strict subordination law (`can_manage_role_transition`): an actor may only create,
//!   modify, or remove roles strictly below their own rank (`rank(actor) > rank(before)` and
//!   `rank(actor) > rank(after)`). `Manager`s can offline manage `Editor`/`Viewer` members,
//!   groups, and invitations without touching `Owner` or peer `Manager`s.
//! - Deterministic order-independent two-tier DAG evaluation:
//!   1. Tier 1 (`Owner` spine): resolves `owner_epoch` transfers, `DomainFeatureFlags`, and
//!      `Owner` revocations/demotions of `Manager`s. A Tier-2 (`Manager`) control record
//!      concurrent with a Tier-1 event revoking/demoting its author is deterministically
//!      preempted (invalidating its phase without rollback patches).
//!   2. Tier 2 (non-preempted `Manager` ops): concurrent same-tier conflicts converge by
//!      minimum-privilege / revocation-wins (`Removed < Viewer < Editor`), while Tier-1 tips
//!      always dominate concurrent Tier-2 tips on the same target.
//! - Decoupled from key distribution: emits pure-value `RotationContext` consumed by
//!   `key_distribution` and exposes `EnableFeature(DomainFeatureFlags)` for gated upgrades.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use protocol_core::{
    AccessDomainId, BoundedCanonicalSet, ContentHash, DecodeError, Decoder, DeviceRef,
    DomainControlId, Ed25519Signature, Encoder, GroupId, HpkeBox, InvitationId, ObjectId, RecordId,
    SchemaVersion, UserId, WireValue, derive_content_hash_wire, domain_separated_hash,
    verify_ed25519,
};

use crate::ceremony::{JoinGrantSpec, JoinGrantState};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlState};
use crate::key_distribution::{
    KeyDistributionPayloadV1, RotationContext, derive_parents_digest,
    validate_key_distribution_payload,
};

const PURPOSE_DOMAIN_CONTROL: &[u8] = b"spacekernel/domain-control/v1";
const PURPOSE_HISTORY_SEAL_ROOT: &[u8] = b"spacekernel/history-seal-root/v1";
const PURPOSE_TRANSFER_TIEBREAK: &[u8] = b"spacekernel/domain-transfer-tiebreak/v1";

/// Maximum causal parent references in a single `DomainControlRecordV1`.
pub const MAX_DOMAIN_CONTROL_PARENTS: usize = 16;
/// Maximum `ObjectFrontierTipV1` entries encoded inline in a single `DomainControlRecordV1` or
/// `SealHistoryChunk` frame. Because each entry covers an entire causal ancestor cone of an object
/// via `RecordContextV1.parents`, one 64-byte tip seals an unbounded number of historical records.
pub const MAX_INLINE_SEAL_RECORDS: usize = 4096;
/// Hard bound on number of seal chunks in one sharded `HistorySealV1::Chunked` commitment.
pub const MAX_HISTORY_SEAL_CHUNKS: u32 = 1024;
/// Maximum initial non-founder members in a `DomainControlOp::Genesis`.
pub const MAX_INITIAL_MEMBERS: usize = 256;
/// Maximum UTF-8 byte length for `DomainControlOp::SetDomainMeta.label`.
pub const MAX_DOMAIN_LABEL_BYTES: usize = 256;
/// Maximum UTF-8 byte length for `DomainControlOp::SetDomainMeta.app_tag`.
pub const MAX_DOMAIN_APP_TAG_BYTES: usize = 256;
/// Maximum ciphertext length for `DomainControlOp::GrantPhaseAccess.envelope`.
pub const MAX_GRANT_PHASE_ACCESS_ENVELOPE_BYTES: usize = 128;

/// Validated total chunk count (`1..=MAX_HISTORY_SEAL_CHUNKS`) for sharded history seals.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SealChunkCount(NonZeroU32);

impl SealChunkCount {
    pub fn new(raw: u32) -> Result<Self, DecodeError> {
        let nz = NonZeroU32::new(raw).ok_or(DecodeError::InvalidValue)?;
        if nz.get() > MAX_HISTORY_SEAL_CHUNKS {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(nz))
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl WireValue for SealChunkCount {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0.get()));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        Self::new(raw)
    }
}

/// Validated `(index, total)` coordinate for a `SealHistoryChunk`, guaranteeing `index < total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealChunkCoord {
    index: u32,
    total: SealChunkCount,
}

impl SealChunkCoord {
    pub fn new(index: u32, total: SealChunkCount) -> Result<Self, DecodeError> {
        if index >= total.get() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { index, total })
    }

    pub const fn index(self) -> u32 {
        self.index
    }

    pub const fn total(self) -> SealChunkCount {
        self.total
    }
}

/// One causal frontier tip inside a `HistorySealV1`: commits to `tip` and, transitively through
/// cryptographic `RecordContextV1.parents` hashes, to the entire causal ancestor cone of `object`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ObjectFrontierTipV1 {
    pub object: ObjectId,
    pub tip: RecordId,
}

impl WireValue for ObjectFrontierTipV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.object.encode(encoder);
        self.tip.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            object: ObjectId::decode(decoder)?,
            tip: RecordId::decode(decoder)?,
        })
    }
}

/// Computes the deterministic commitment root over ordered `SealHistoryChunk` frontier slices.
pub fn derive_history_seal_root(chunks: &[Vec<ObjectFrontierTipV1>]) -> ContentHash {
    let total_tips: usize = chunks.iter().map(Vec::len).sum();
    let est_bytes = total_tips
        .saturating_mul(69)
        .saturating_add(chunks.len().saturating_mul(9))
        .saturating_add(9);
    let mut enc = Encoder::with_capacity(est_bytes);
    enc.array(chunks.len() as u64);
    for chunk in chunks {
        enc.array(chunk.len() as u64);
        for tip in chunk {
            tip.encode(&mut enc);
        }
    }
    let bytes = enc.into_bytes();
    ContentHash::from_bytes(domain_separated_hash(PURPOSE_HISTORY_SEAL_ROOT, &[&bytes]))
}

/// Verifiable, per-object causal frontier seal attached to a `DomainControlRecordV1`.
/// Every causal ancestor reachable from a sealed tip via `RecordContextV1.parents` is
/// cryptographically covered without enumerating historical records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HistorySealV1 {
    /// Compact inline frontier set (`<= MAX_INLINE_SEAL_RECORDS` tips).
    Inline(BoundedCanonicalSet<ObjectFrontierTipV1, MAX_INLINE_SEAL_RECORDS>),
    /// Sharded frontier seal (`> MAX_INLINE_SEAL_RECORDS` concurrent tips across objects):
    /// commits to `total_chunks` ancestor `DomainControlOp::SealHistoryChunk` records whose root
    /// equals `seal_root`.
    Chunked {
        seal_root: ContentHash,
        total_chunks: SealChunkCount,
    },
}

impl HistorySealV1 {
    pub fn empty() -> Self {
        Self::Inline(BoundedCanonicalSet::empty())
    }
}

impl WireValue for HistorySealV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Inline(set) => {
                encoder.array(2);
                encoder.unsigned(0);
                set.encode(encoder);
            }
            Self::Chunked {
                seal_root,
                total_chunks,
            } => {
                encoder.array(3);
                encoder.unsigned(1);
                seal_root.encode(encoder);
                total_chunks.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        match (decoder.unsigned()?, len) {
            (0, 2) => Ok(Self::Inline(BoundedCanonicalSet::decode(decoder)?)),
            (1, 3) => {
                let seal_root = ContentHash::decode(decoder)?;
                let total_chunks = SealChunkCount::decode(decoder)?;
                Ok(Self::Chunked {
                    seal_root,
                    total_chunks,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Result of evaluating whether a candidate record of an object belongs to the intersection of
/// causal ancestor cones committed by a `PhaseFrontierSeal`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SealedMembership {
    /// Cryptographically proven to lie in `⋂_i past(F_i[object])`.
    Included,
    /// Cryptographically proven to lie outside at least one complete clause `past(F_i[object])`
    /// (including when `object` has no frontier entry in the seal at all).
    Excluded,
    /// At least one clause still has missing frontier tips or intermediate ancestor headers.
    Unresolved,
}

/// Resolved membership evaluation of a `PhaseFrontierSeal` for a single object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectFrontierEvaluation {
    /// True iff EVERY clause for this object had its entire ancestor closure resolved back to
    /// genesis (so any non-member is provably `Excluded`).
    pub complete: bool,
    /// Exact set of record IDs proven to lie in EVERY clause `⋂_i past(F_i[object])`.
    pub included: BTreeSet<RecordId>,
    /// Union of records proven excluded by at least one complete clause (for quick lookup via
    /// `!complete_clauses_allow`). Specifically, `complete_clause_union_missing` holds the exact
    /// intersection across all *complete* clauses (if at least one clause is complete).
    complete_clauses_intersection: Option<BTreeSet<RecordId>>,
    /// Missing frontier tip / intermediate ancestor `RecordId`s needed to complete unresolved clauses.
    pub missing_witnesses: BTreeSet<RecordId>,
}

impl ObjectFrontierEvaluation {
    pub fn membership(&self, record_id: RecordId) -> SealedMembership {
        if self.included.contains(&record_id) {
            return SealedMembership::Included;
        }
        if let Some(ref allowed_by_complete) = self.complete_clauses_intersection
            && !allowed_by_complete.contains(&record_id)
        {
            return SealedMembership::Excluded;
        }
        if self.complete {
            SealedMembership::Excluded
        } else {
            SealedMembership::Unresolved
        }
    }
}

/// Compact in-memory per-object causal frontier seal covering a sealed `policy_phase`.
/// Holds only frontier tips (`ObjectId -> BTreeSet<RecordId>`) per causal-minimal sealer clause,
/// eliminating unbounded flat `RecordId` set retention in RAM and preserving exact causal-cone
/// intersection `⋂_i past(F_i[object])` when concurrent sealers seal the same phase.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PhaseFrontierSeal {
    /// Canonically sorted, deduplicated list of per-object frontier tip maps (length 1 in the
    /// normal non-concurrent-sealer case). Objects absent from ANY clause are pruned immediately.
    clauses: Vec<BTreeMap<ObjectId, BTreeSet<RecordId>>>,
}

impl PhaseFrontierSeal {
    pub fn empty() -> Self {
        Self {
            clauses: vec![BTreeMap::new()],
        }
    }

    pub fn from_tips(tips: impl IntoIterator<Item = ObjectFrontierTipV1>) -> Self {
        let mut map: BTreeMap<ObjectId, BTreeSet<RecordId>> = BTreeMap::new();
        for entry in tips {
            map.entry(entry.object).or_default().insert(entry.tip);
        }
        Self { clauses: vec![map] }
    }

    pub fn intersect(seals: impl IntoIterator<Item = Arc<Self>>) -> Self {
        let mut raw_clauses: Vec<BTreeMap<ObjectId, BTreeSet<RecordId>>> = Vec::new();
        for seal in seals {
            if seal.clauses.is_empty() {
                return Self::empty();
            }
            for clause in &seal.clauses {
                raw_clauses.push(clause.clone());
            }
        }
        if raw_clauses.is_empty() {
            return Self::empty();
        }
        // Any object absent from ANY clause has empty causal intersection (`past(∅) = ∅`);
        // prune it from every clause immediately so object rejection is O(log |objects|).
        let mut common_objects: BTreeSet<ObjectId> = raw_clauses[0].keys().copied().collect();
        for clause in &raw_clauses[1..] {
            common_objects.retain(|oid| clause.contains_key(oid));
        }
        if common_objects.is_empty() {
            return Self::empty();
        }
        for clause in &mut raw_clauses {
            clause.retain(|oid, tips| common_objects.contains(oid) && !tips.is_empty());
        }
        raw_clauses.sort();
        raw_clauses.dedup();
        Self {
            clauses: raw_clauses,
        }
    }

    pub fn clauses(&self) -> &[BTreeMap<ObjectId, BTreeSet<RecordId>>] {
        &self.clauses
    }

    pub fn is_empty(&self) -> bool {
        self.clauses.is_empty() || self.clauses.iter().any(BTreeMap::is_empty)
    }

    pub fn object_has_frontier(&self, object: ObjectId) -> bool {
        !self.clauses.is_empty()
            && self
                .clauses
                .iter()
                .all(|c| c.get(&object).is_some_and(|t| !t.is_empty()))
    }

    pub fn frontier_tips_for_object(&self, object: ObjectId) -> BTreeSet<RecordId> {
        let mut tips = BTreeSet::new();
        if !self.object_has_frontier(object) {
            return tips;
        }
        for clause in &self.clauses {
            if let Some(set) = clause.get(&object) {
                tips.extend(set.iter().copied());
            }
        }
        tips
    }

    pub fn is_direct_tip_in_all_clauses(&self, object: ObjectId, record_id: RecordId) -> bool {
        !self.clauses.is_empty()
            && self
                .clauses
                .iter()
                .all(|c| c.get(&object).is_some_and(|t| t.contains(&record_id)))
    }

    pub fn is_direct_tip_in_any_clause(&self, object: ObjectId, record_id: RecordId) -> bool {
        self.clauses
            .iter()
            .any(|c| c.get(&object).is_some_and(|t| t.contains(&record_id)))
    }

    /// Evaluates exact causal-cone intersection membership for `object` using `parents_of(rid)`
    /// (covering locally admitted records plus authenticated sealed-witness headers).
    pub fn evaluate_object<'a, F>(
        &self,
        object: ObjectId,
        mut parents_of: F,
    ) -> ObjectFrontierEvaluation
    where
        F: FnMut(RecordId) -> Option<&'a [RecordId]>,
    {
        if !self.object_has_frontier(object) {
            return ObjectFrontierEvaluation {
                complete: true,
                included: BTreeSet::new(),
                complete_clauses_intersection: Some(BTreeSet::new()),
                missing_witnesses: BTreeSet::new(),
            };
        }

        let mut all_complete = true;
        let mut missing_witnesses = BTreeSet::new();
        let mut included_acc: Option<BTreeSet<RecordId>> = None;
        let mut complete_acc: Option<BTreeSet<RecordId>> = None;

        for clause in &self.clauses {
            let Some(tips) = clause.get(&object) else {
                return ObjectFrontierEvaluation {
                    complete: true,
                    included: BTreeSet::new(),
                    complete_clauses_intersection: Some(BTreeSet::new()),
                    missing_witnesses: BTreeSet::new(),
                };
            };
            let mut visited = BTreeSet::new();
            let mut stack: Vec<RecordId> = tips.iter().copied().collect();
            let mut clause_complete = true;
            while let Some(cur) = stack.pop() {
                if !visited.insert(cur) {
                    continue;
                }
                if let Some(parents) = parents_of(cur) {
                    for &p in parents {
                        if !visited.contains(&p) {
                            stack.push(p);
                        }
                    }
                } else {
                    clause_complete = false;
                    missing_witnesses.insert(cur);
                }
            }
            if !clause_complete {
                all_complete = false;
            } else {
                match &mut complete_acc {
                    None => complete_acc = Some(visited.clone()),
                    Some(acc) => acc.retain(|rid| visited.contains(rid)),
                }
            }
            match &mut included_acc {
                None => included_acc = Some(visited),
                Some(acc) => acc.retain(|rid| visited.contains(rid)),
            }
        }

        ObjectFrontierEvaluation {
            complete: all_complete,
            included: included_acc.unwrap_or_default(),
            complete_clauses_intersection: complete_acc,
            missing_witnesses,
        }
    }
}

/// Closed key-epoch transition carried by every `DomainControlRecordV1`.
/// Structurally prevents non-rotating control records from specifying an arbitrary or rolled-back
/// `phase_secret_commit` at both the Rust type boundary and canonical CBOR decode boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyEpochTransition {
    /// Non-rotating transition: inherits the unique active unsealed epoch commitment from causal
    /// parents (forbidden on `Genesis` and forbidden on mandatory key-rotation ops).
    Inherit,
    /// Initial epoch establishment (`Genesis` only): binds a non-zero initial
    /// `phase_secret_commit` with optional initial `KeyDistributionPayloadV1`.
    Establish {
        commit: ContentHash,
        distribution: Option<Box<KeyDistributionPayloadV1>>,
    },
    /// Key-epoch rotation (non-`Genesis` only): establishes a fresh non-zero
    /// `phase_secret_commit` (never reused from any causal ancestor) together with mandatory
    /// `KeyDistributionPayloadV1`.
    Rotate {
        commit: ContentHash,
        distribution: Box<KeyDistributionPayloadV1>,
    },
}

impl KeyEpochTransition {
    pub fn commit(&self) -> Option<ContentHash> {
        match self {
            Self::Inherit => None,
            Self::Establish { commit, .. } | Self::Rotate { commit, .. } => Some(*commit),
        }
    }

    pub fn distribution(&self) -> Option<&KeyDistributionPayloadV1> {
        match self {
            Self::Inherit => None,
            Self::Establish { distribution, .. } => distribution.as_deref(),
            Self::Rotate { distribution, .. } => Some(distribution.as_ref()),
        }
    }

    pub const fn is_inherit(&self) -> bool {
        matches!(self, Self::Inherit)
    }

    pub const fn is_establish(&self) -> bool {
        matches!(self, Self::Establish { .. })
    }

    pub const fn is_rotate(&self) -> bool {
        matches!(self, Self::Rotate { .. })
    }
}

impl WireValue for KeyEpochTransition {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Inherit => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Establish {
                commit,
                distribution,
            } => {
                encoder.array(3);
                encoder.unsigned(1);
                commit.encode(encoder);
                encoder.option(distribution.as_deref());
            }
            Self::Rotate {
                commit,
                distribution,
            } => {
                encoder.array(3);
                encoder.unsigned(2);
                commit.encode(encoder);
                distribution.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        let zero = ContentHash::from_bytes([0u8; 32]);
        match (decoder.unsigned()?, len) {
            (0, 1) => Ok(Self::Inherit),
            (1, 3) => {
                let commit = ContentHash::decode(decoder)?;
                if commit == zero {
                    return Err(DecodeError::InvalidValue);
                }
                let distribution = decoder.option::<KeyDistributionPayloadV1>()?.map(Box::new);
                Ok(Self::Establish {
                    commit,
                    distribution,
                })
            }
            (2, 3) => {
                let commit = ContentHash::decode(decoder)?;
                if commit == zero {
                    return Err(DecodeError::InvalidValue);
                }
                let distribution = Box::new(KeyDistributionPayloadV1::decode(decoder)?);
                Ok(Self::Rotate {
                    commit,
                    distribution,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Strictly ordered domain authority roles.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Role {
    Viewer = 0,
    Editor = 1,
    Manager = 2,
    Owner = 3,
}

impl Role {
    pub const fn can_edit(self) -> bool {
        !matches!(self, Self::Viewer)
    }

    pub const fn is_manager_or_owner(self) -> bool {
        matches!(self, Self::Manager | Self::Owner)
    }

    pub const fn intersect(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

impl WireValue for Role {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Viewer),
            1 => Ok(Self::Editor),
            2 => Ok(Self::Manager),
            3 => Ok(Self::Owner),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Non-owner role valid for `Genesis` non-founder members, `SetMemberRole`, and `JoinGrantSpec`.
/// Makes granting or assigning `Role::Owner` outside `Genesis` / `TransferOwnership` unrepresentable.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum GrantableRole {
    Viewer = 0,
    Editor = 1,
    Manager = 2,
}

impl GrantableRole {
    pub const fn as_role(self) -> Role {
        match self {
            Self::Viewer => Role::Viewer,
            Self::Editor => Role::Editor,
            Self::Manager => Role::Manager,
        }
    }
}

impl From<GrantableRole> for Role {
    fn from(role: GrantableRole) -> Self {
        role.as_role()
    }
}

impl TryFrom<Role> for GrantableRole {
    type Error = KernelError;

    fn try_from(role: Role) -> Result<Self, Self::Error> {
        match role {
            Role::Viewer => Ok(Self::Viewer),
            Role::Editor => Ok(Self::Editor),
            Role::Manager => Ok(Self::Manager),
            Role::Owner => Err(KernelError::Unauthorized),
        }
    }
}

impl WireValue for GrantableRole {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Viewer),
            1 => Ok(Self::Editor),
            2 => Ok(Self::Manager),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Pure strict-hierarchy authorization law shared directly between production admission and Kani:
/// an actor may only manage role transitions strictly below their own rank
/// (`rank(actor) > rank(target_before)` AND `rank(actor) > rank(target_after)`).
pub const fn can_manage_role_transition(
    actor: Role,
    target_before: Option<Role>,
    target_after: Option<Role>,
) -> bool {
    if !actor.is_manager_or_owner() {
        return false;
    }
    let actor_rank = actor as u8;
    let before_ok = match target_before {
        Some(r) => actor_rank > (r as u8),
        None => true,
    };
    let after_ok = match target_after {
        Some(r) => actor_rank > (r as u8),
        None => true,
    };
    before_ok && after_ok
}

/// Validated monotonically-activatable domain protocol feature flags.
/// Unknown bits fail closed at construction and wire decode time.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct DomainFeatureFlags(u64);

impl DomainFeatureFlags {
    pub const NONE: Self = Self(0);
    pub const SHARDED_HPKE_V1: Self = Self(1 << 0);
    pub const ZSTD_BLOBS_V1: Self = Self(1 << 1);
    pub const VALID_MASK: u64 = Self::SHARDED_HPKE_V1.0 | Self::ZSTD_BLOBS_V1.0;

    pub const fn from_bits(bits: u64) -> Result<Self, DecodeError> {
        if bits & !Self::VALID_MASK != 0 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(bits))
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

impl WireValue for DomainFeatureFlags {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Self::from_bits(decoder.unsigned()?)
    }
}

/// Single-level managed topology for `DomainGenesisV1`: makes mismatched
/// `(Some(parent_domain), None)` or `(None, Some(parent_control_anchor))` unrepresentable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainTopology {
    Root,
    ManagedChild {
        parent_domain: AccessDomainId,
        parent_control_anchor: DomainControlId,
    },
}

impl DomainTopology {
    pub const fn parent_domain(self) -> Option<AccessDomainId> {
        match self {
            Self::Root => None,
            Self::ManagedChild { parent_domain, .. } => Some(parent_domain),
        }
    }

    pub const fn parent_control_anchor(self) -> Option<DomainControlId> {
        match self {
            Self::Root => None,
            Self::ManagedChild {
                parent_control_anchor,
                ..
            } => Some(parent_control_anchor),
        }
    }

    pub const fn is_managed_child(self) -> bool {
        matches!(self, Self::ManagedChild { .. })
    }
}

impl WireValue for DomainTopology {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Root => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::ManagedChild {
                parent_domain,
                parent_control_anchor,
            } => {
                encoder.array(3);
                encoder.unsigned(1);
                parent_domain.encode(encoder);
                parent_control_anchor.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        match (decoder.unsigned()?, len) {
            (0, 1) => Ok(Self::Root),
            (1, 3) => Ok(Self::ManagedChild {
                parent_domain: AccessDomainId::decode(decoder)?,
                parent_control_anchor: DomainControlId::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Immutable genesis specification for an encrypted private `AccessDomain`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainGenesisV1 {
    pub domain: AccessDomainId,
    pub topology: DomainTopology,
    pub founder: UserId,
}

impl DomainGenesisV1 {
    pub const fn parent_domain(&self) -> Option<AccessDomainId> {
        self.topology.parent_domain()
    }

    pub const fn parent_control_anchor(&self) -> Option<DomainControlId> {
        self.topology.parent_control_anchor()
    }

    pub const fn is_managed_child(&self) -> bool {
        self.topology.is_managed_child()
    }
}

impl WireValue for DomainGenesisV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.topology.encode(encoder);
        self.founder.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let topology = DomainTopology::decode(decoder)?;
        if topology.parent_domain() == Some(domain) {
            return Err(DecodeError::InvalidValue);
        }
        let founder = UserId::decode(decoder)?;
        Ok(Self {
            domain,
            topology,
            founder,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainControlOp {
    /// Domain creation: on `Root`, founder is `Owner`; on `ManagedChild`, parent's sovereign
    /// `Owner` is always `Owner`, while a parent `Manager` founder starts as `Manager`.
    Genesis {
        spec: DomainGenesisV1,
        initial_members: BTreeMap<UserId, GrantableRole>,
    },
    /// Assigns a strictly subordinate role (`rank(actor) > rank(before)` and `rank(actor) > rank(after)`).
    SetMemberRole { user: UserId, role: GrantableRole },
    /// Removes a strictly subordinate member and seals all unsealed ancestor phases.
    RemoveMember { user: UserId },
    /// Advances a managed child domain's `parent_control_anchor`, cascading parent revocations.
    AdvanceParentAnchor,
    /// Adds or removes a member from a custom permission `Group` (zero key rotation on add).
    SetGroupMember {
        group: GroupId,
        user: UserId,
        present: bool,
    },
    /// Registers a permanent `DomainRoot` object anchor for GC reachability.
    SetDomainRoot { root_object: ObjectId },
    /// Registers an invitation join grant on a domain.
    IssueJoinGrant { grant: JoinGrantSpec },
    /// Revokes a previously issued join grant.
    RevokeJoinGrant { grant_id: InvitationId },
    /// Admits a member under a valid join grant (incrementing use count).
    AdmitByGrant {
        grant_id: InvitationId,
        user: UserId,
    },
    /// Sets optional human label and write-once `app_tag` on a domain.
    SetDomainMeta {
        label: Option<String>,
        app_tag: Option<String>,
    },
    /// Bounded shard of a large `HistorySealV1::Chunked` frontier commitment
    /// (`<= MAX_INLINE_SEAL_RECORDS` per-object frontier tips).
    SealHistoryChunk {
        seal_root: ContentHash,
        coord: SealChunkCoord,
        frontiers: BoundedCanonicalSet<ObjectFrontierTipV1, MAX_INLINE_SEAL_RECORDS>,
    },
    /// Explicit phase rotation & history seal (device retirement, manual rotation, or tip merge).
    RotatePhase,
    /// Non-blocking O(1) incremental device admission: grants a newly authorized active device
    /// of an existing member access to `target_phase` via a single HPKE envelope.
    GrantPhaseAccess {
        target_phase: DomainControlId,
        recipient: DeviceRef,
        envelope: HpkeBox,
    },
    /// Explicit sovereign ownership transfer on a `Root` domain (advances `owner_epoch` by 1
    /// and seals all unsealed ancestor phases; previous Owner becomes `Manager`).
    TransferOwnership { new_owner: UserId },
    /// Monotonically activates validated domain protocol feature flags (`Owner` only).
    EnableFeature { flags: DomainFeatureFlags },
}

impl WireValue for DomainControlOp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Genesis {
                spec,
                initial_members,
            } => {
                encoder.array(3);
                encoder.unsigned(0);
                spec.encode(encoder);
                encoder.array(initial_members.len() as u64);
                for (u, r) in initial_members {
                    encoder.array(2);
                    u.encode(encoder);
                    r.encode(encoder);
                }
            }
            Self::SetMemberRole { user, role } => {
                encoder.array(3);
                encoder.unsigned(1);
                user.encode(encoder);
                role.encode(encoder);
            }
            Self::RemoveMember { user } => {
                encoder.array(2);
                encoder.unsigned(2);
                user.encode(encoder);
            }
            Self::AdvanceParentAnchor => {
                encoder.array(1);
                encoder.unsigned(3);
            }
            Self::SetGroupMember {
                group,
                user,
                present,
            } => {
                encoder.array(4);
                encoder.unsigned(4);
                group.encode(encoder);
                user.encode(encoder);
                encoder.boolean(*present);
            }
            Self::SetDomainRoot { root_object } => {
                encoder.array(2);
                encoder.unsigned(5);
                root_object.encode(encoder);
            }
            Self::IssueJoinGrant { grant } => {
                encoder.array(2);
                encoder.unsigned(6);
                grant.encode(encoder);
            }
            Self::RevokeJoinGrant { grant_id } => {
                encoder.array(2);
                encoder.unsigned(7);
                grant_id.encode(encoder);
            }
            Self::AdmitByGrant { grant_id, user } => {
                encoder.array(3);
                encoder.unsigned(8);
                grant_id.encode(encoder);
                user.encode(encoder);
            }
            Self::SetDomainMeta { label, app_tag } => {
                encoder.array(3);
                encoder.unsigned(9);
                match label {
                    Some(s) => encoder.text(s),
                    None => encoder.null(),
                }
                match app_tag {
                    Some(s) => encoder.text(s),
                    None => encoder.null(),
                }
            }
            Self::SealHistoryChunk {
                seal_root,
                coord,
                frontiers,
            } => {
                encoder.array(5);
                encoder.unsigned(10);
                seal_root.encode(encoder);
                encoder.unsigned(u64::from(coord.index()));
                coord.total().encode(encoder);
                frontiers.encode(encoder);
            }
            Self::RotatePhase => {
                encoder.array(1);
                encoder.unsigned(11);
            }
            Self::GrantPhaseAccess {
                target_phase,
                recipient,
                envelope,
            } => {
                encoder.array(4);
                encoder.unsigned(12);
                target_phase.encode(encoder);
                recipient.encode(encoder);
                envelope.encode(encoder);
            }
            Self::TransferOwnership { new_owner } => {
                encoder.array(2);
                encoder.unsigned(13);
                new_owner.encode(encoder);
            }
            Self::EnableFeature { flags } => {
                encoder.array(2);
                encoder.unsigned(14);
                flags.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => {
                let spec = DomainGenesisV1::decode(decoder)?;
                let n = decoder.bounded_array_len_max(MAX_INITIAL_MEMBERS)?;
                let mut initial_members = BTreeMap::new();
                let mut last_user: Option<UserId> = None;
                for _ in 0..n {
                    decoder.array(2)?;
                    let u = UserId::decode(decoder)?;
                    if u == spec.founder {
                        return Err(DecodeError::InvalidValue);
                    }
                    if last_user.is_some_and(|prev| prev >= u) {
                        return Err(DecodeError::NonCanonical);
                    }
                    last_user = Some(u);
                    let r = GrantableRole::decode(decoder)?;
                    initial_members.insert(u, r);
                }
                Ok(Self::Genesis {
                    spec,
                    initial_members,
                })
            }
            (1, 3) => Ok(Self::SetMemberRole {
                user: UserId::decode(decoder)?,
                role: GrantableRole::decode(decoder)?,
            }),
            (2, 2) => Ok(Self::RemoveMember {
                user: UserId::decode(decoder)?,
            }),
            (3, 1) => Ok(Self::AdvanceParentAnchor),
            (4, 4) => Ok(Self::SetGroupMember {
                group: GroupId::decode(decoder)?,
                user: UserId::decode(decoder)?,
                present: decoder.boolean()?,
            }),
            (5, 2) => Ok(Self::SetDomainRoot {
                root_object: ObjectId::decode(decoder)?,
            }),
            (6, 2) => Ok(Self::IssueJoinGrant {
                grant: JoinGrantSpec::decode(decoder)?,
            }),
            (7, 2) => Ok(Self::RevokeJoinGrant {
                grant_id: InvitationId::decode(decoder)?,
            }),
            (8, 3) => Ok(Self::AdmitByGrant {
                grant_id: InvitationId::decode(decoder)?,
                user: UserId::decode(decoder)?,
            }),
            (9, 3) => {
                let label = decoder.optional_text(MAX_DOMAIN_LABEL_BYTES)?;
                let app_tag = decoder.optional_text(MAX_DOMAIN_APP_TAG_BYTES)?;
                if app_tag.as_deref() == Some("") {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::SetDomainMeta { label, app_tag })
            }
            (10, 5) => {
                let seal_root = ContentHash::decode(decoder)?;
                let chunk_index =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                let total_chunks = SealChunkCount::decode(decoder)?;
                let coord = SealChunkCoord::new(chunk_index, total_chunks)?;
                let frontiers = BoundedCanonicalSet::decode(decoder)?;
                Ok(Self::SealHistoryChunk {
                    seal_root,
                    coord,
                    frontiers,
                })
            }
            (11, 1) => Ok(Self::RotatePhase),
            (12, 4) => {
                let target_phase = DomainControlId::decode(decoder)?;
                let recipient = DeviceRef::decode(decoder)?;
                let envelope = HpkeBox::decode(decoder)?;
                if envelope.ciphertext().len() > MAX_GRANT_PHASE_ACCESS_ENVELOPE_BYTES {
                    return Err(DecodeError::LimitExceeded);
                }
                Ok(Self::GrantPhaseAccess {
                    target_phase,
                    recipient,
                    envelope,
                })
            }
            (13, 2) => Ok(Self::TransferOwnership {
                new_owner: UserId::decode(decoder)?,
            }),
            (14, 2) => Ok(Self::EnableFeature {
                flags: DomainFeatureFlags::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Signed causal control DAG vertex for an `AccessDomain`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainControlRecordV1 {
    pub domain: AccessDomainId,
    pub parents: BoundedCanonicalSet<DomainControlId, MAX_DOMAIN_CONTROL_PARENTS>,
    pub depth: u64,
    pub owner_epoch: u64,
    pub parent_control_anchor: Option<DomainControlId>,
    pub op: DomainControlOp,
    pub history_seal: Option<HistorySealV1>,
    pub key_epoch: KeyEpochTransition,
    pub author: DeviceRef,
    pub signature: Ed25519Signature,
}

impl DomainControlRecordV1 {
    #[allow(
        clippy::too_many_arguments,
        reason = "domain control signable payload takes full canonical DAG header"
    )]
    fn signable_bytes(
        domain: AccessDomainId,
        parents: &BoundedCanonicalSet<DomainControlId, MAX_DOMAIN_CONTROL_PARENTS>,
        depth: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: &DomainControlOp,
        history_seal: Option<&HistorySealV1>,
        key_epoch: &KeyEpochTransition,
        author: DeviceRef,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(10);
        SchemaVersion.encode(&mut enc);
        domain.encode(&mut enc);
        parents.encode(&mut enc);
        enc.unsigned(depth);
        enc.unsigned(owner_epoch);
        enc.option(parent_control_anchor.as_ref());
        op.encode(&mut enc);
        enc.option(history_seal);
        key_epoch.encode(&mut enc);
        author.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn phase_secret_commit(&self) -> Option<ContentHash> {
        self.key_epoch.commit()
    }

    pub fn key_distribution(&self) -> Option<&KeyDistributionPayloadV1> {
        self.key_epoch.distribution()
    }

    /// Signs a `Genesis` control record establishing the initial non-zero `phase_secret_commit`
    /// and optional initial `KeyDistributionPayloadV1`.
    pub fn sign_genesis(
        spec: DomainGenesisV1,
        initial_members: BTreeMap<UserId, GrantableRole>,
        phase_secret_commit: ContentHash,
        key_distribution: Option<KeyDistributionPayloadV1>,
        signer: &DeviceIdentity,
    ) -> Self {
        let domain = spec.domain;
        let parent_control_anchor = spec.parent_control_anchor();
        Self::sign_with_epoch(
            domain,
            BoundedCanonicalSet::empty(),
            0,
            0,
            parent_control_anchor,
            DomainControlOp::Genesis {
                spec,
                initial_members,
            },
            None,
            KeyEpochTransition::Establish {
                commit: phase_secret_commit,
                distribution: key_distribution.map(Box::new),
            },
            signer,
        )
    }

    /// Signs a non-rotating control record (`KeyEpochTransition::Inherit`, no `HistorySealV1`).
    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing takes full canonical DAG header"
    )]
    pub fn sign(
        domain: AccessDomainId,
        parents: BoundedCanonicalSet<DomainControlId, MAX_DOMAIN_CONTROL_PARENTS>,
        depth: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        signer: &DeviceIdentity,
    ) -> Self {
        Self::sign_with_epoch(
            domain,
            parents,
            depth,
            owner_epoch,
            parent_control_anchor,
            op,
            None,
            KeyEpochTransition::Inherit,
            signer,
        )
    }

    /// Signs a non-rotating control record (`KeyEpochTransition::Inherit`) with an optional `HistorySealV1`.
    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing takes full canonical DAG header plus optional HistorySealV1"
    )]
    pub fn sign_with_seal(
        domain: AccessDomainId,
        parents: BoundedCanonicalSet<DomainControlId, MAX_DOMAIN_CONTROL_PARENTS>,
        depth: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        history_seal: Option<HistorySealV1>,
        signer: &DeviceIdentity,
    ) -> Self {
        Self::sign_with_epoch(
            domain,
            parents,
            depth,
            owner_epoch,
            parent_control_anchor,
            op,
            history_seal,
            KeyEpochTransition::Inherit,
            signer,
        )
    }

    /// Signs a rotating control record (`KeyEpochTransition::Rotate`) with `phase_secret_commit`
    /// and mandatory `KeyDistributionPayloadV1`.
    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing binds full canonical DAG header, seal, commit, and key distribution"
    )]
    pub fn sign_rotation(
        domain: AccessDomainId,
        parents: BoundedCanonicalSet<DomainControlId, MAX_DOMAIN_CONTROL_PARENTS>,
        depth: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        history_seal: Option<HistorySealV1>,
        phase_secret_commit: ContentHash,
        key_distribution: KeyDistributionPayloadV1,
        signer: &DeviceIdentity,
    ) -> Self {
        Self::sign_with_epoch(
            domain,
            parents,
            depth,
            owner_epoch,
            parent_control_anchor,
            op,
            history_seal,
            KeyEpochTransition::Rotate {
                commit: phase_secret_commit,
                distribution: Box::new(key_distribution),
            },
            signer,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "domain control record signing binds full canonical DAG header, seal, and KeyEpochTransition"
    )]
    pub fn sign_with_epoch(
        domain: AccessDomainId,
        parents: BoundedCanonicalSet<DomainControlId, MAX_DOMAIN_CONTROL_PARENTS>,
        depth: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        op: DomainControlOp,
        history_seal: Option<HistorySealV1>,
        key_epoch: KeyEpochTransition,
        signer: &DeviceIdentity,
    ) -> Self {
        let author = signer.device_ref();
        let bytes = Self::signable_bytes(
            domain,
            &parents,
            depth,
            owner_epoch,
            parent_control_anchor,
            &op,
            history_seal.as_ref(),
            &key_epoch,
            author,
        );
        let signature = signer.sign(PURPOSE_DOMAIN_CONTROL, &bytes);
        Self {
            domain,
            parents,
            depth,
            owner_epoch,
            parent_control_anchor,
            op,
            history_seal,
            key_epoch,
            author,
            signature,
        }
    }

    pub fn control_id(&self) -> DomainControlId {
        let content = derive_content_hash_wire(self);
        DomainControlId::from_bytes(*content.as_bytes())
    }

    pub fn parents_digest(&self) -> ContentHash {
        derive_parents_digest(self.parents.as_slice())
    }

    pub fn verify_signature(&self) -> Result<(), KernelError> {
        let bytes = Self::signable_bytes(
            self.domain,
            &self.parents,
            self.depth,
            self.owner_epoch,
            self.parent_control_anchor,
            &self.op,
            self.history_seal.as_ref(),
            &self.key_epoch,
            self.author,
        );
        verify_ed25519(
            &self.author.device,
            PURPOSE_DOMAIN_CONTROL,
            &bytes,
            &self.signature,
        )?;
        Ok(())
    }

    pub(crate) fn validate_local_structure(&self) -> Result<(), DecodeError> {
        let zero = ContentHash::from_bytes([0u8; 32]);
        if let Some(commit) = self.key_epoch.commit()
            && commit == zero
        {
            return Err(DecodeError::InvalidValue);
        }
        match &self.op {
            DomainControlOp::Genesis {
                spec,
                initial_members,
            } => {
                if !self.key_epoch.is_establish() {
                    return Err(DecodeError::InvalidValue);
                }
                if spec.topology.parent_domain() == Some(spec.domain) {
                    return Err(DecodeError::InvalidValue);
                }
                if !self.parents.is_empty()
                    || self.depth != 0
                    || self.owner_epoch != 0
                    || self.domain != spec.domain
                    || self.author.user != spec.founder
                    || self.parent_control_anchor != spec.parent_control_anchor()
                    || self.history_seal.is_some()
                    || initial_members.len() > MAX_INITIAL_MEMBERS
                    || initial_members.contains_key(&spec.founder)
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            DomainControlOp::TransferOwnership { new_owner } => {
                if self.key_epoch.is_establish() {
                    return Err(DecodeError::InvalidValue);
                }
                if self.parents.is_empty()
                    || self.depth == 0
                    || self.owner_epoch == 0
                    || *new_owner == self.author.user
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            DomainControlOp::SetDomainMeta { label, app_tag } => {
                if self.key_epoch.is_establish() {
                    return Err(DecodeError::InvalidValue);
                }
                if self.parents.is_empty() || self.depth == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                if label
                    .as_ref()
                    .is_some_and(|s| s.len() > MAX_DOMAIN_LABEL_BYTES)
                {
                    return Err(DecodeError::LimitExceeded);
                }
                if app_tag
                    .as_ref()
                    .is_some_and(|s| s.is_empty() || s.len() > MAX_DOMAIN_APP_TAG_BYTES)
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            DomainControlOp::GrantPhaseAccess { envelope, .. } => {
                if self.key_epoch.is_establish() {
                    return Err(DecodeError::InvalidValue);
                }
                if self.parents.is_empty() || self.depth == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                if envelope.ciphertext().len() > MAX_GRANT_PHASE_ACCESS_ENVELOPE_BYTES {
                    return Err(DecodeError::LimitExceeded);
                }
            }
            _ => {
                if self.key_epoch.is_establish() {
                    return Err(DecodeError::InvalidValue);
                }
                if self.parents.is_empty() || self.depth == 0 {
                    return Err(DecodeError::InvalidValue);
                }
            }
        }
        Ok(())
    }
}

impl WireValue for DomainControlRecordV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(11);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.parents.encode(encoder);
        encoder.unsigned(self.depth);
        encoder.unsigned(self.owner_epoch);
        encoder.option(self.parent_control_anchor.as_ref());
        self.op.encode(encoder);
        encoder.option(self.history_seal.as_ref());
        self.key_epoch.encode(encoder);
        self.author.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(11)?;
        SchemaVersion::decode(decoder)?;
        let record = Self {
            domain: AccessDomainId::decode(decoder)?,
            parents: BoundedCanonicalSet::decode(decoder)?,
            depth: decoder.unsigned()?,
            owner_epoch: decoder.unsigned()?,
            parent_control_anchor: decoder.option()?,
            op: DomainControlOp::decode(decoder)?,
            history_seal: decoder.option()?,
            key_epoch: KeyEpochTransition::decode(decoder)?,
            author: DeviceRef::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        };
        record.validate_local_structure()?;
        Ok(record)
    }
}

/// Structured delta returned whenever a control DAG node is admitted into `DomainState`.
/// Drives atomic retroactive eviction of unsealed/preempted data records in `node-substrate`
/// and supplies `RotationContext` to `key_distribution`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlApplyDelta {
    pub control_id: DomainControlId,
    /// Phases newly marked preempted (e.g., concurrent `Manager` branch invalidated by `Owner`).
    /// ALL records referencing these phases MUST be retroactively evicted.
    pub newly_invalidated_phases: Vec<DomainControlId>,
    /// Phases newly sealed OR whose `PhaseFrontierSeal` narrowed due to a concurrent sealer.
    pub updated_sealed_phases: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>>,
    /// Pure-value key-rotation context emitted for `key_distribution`.
    pub rotation_context: RotationContext,
}

impl ControlApplyDelta {
    pub fn requires_record_reconciliation(&self) -> bool {
        !self.newly_invalidated_phases.is_empty() || !self.updated_sealed_phases.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControlTier {
    Owner = 1,
    Manager = 2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParentAnchorCascade {
    /// Users stripped via parent-anchor advancement when this `ManagedChild` node was applied.
    stripped: BTreeSet<UserId>,
    /// Child `Manager`s whose parent role dropped below `Manager` across parent-anchor advancement.
    demoted_managers: BTreeSet<UserId>,
}

impl ParentAnchorCascade {
    fn from_sets(
        stripped: BTreeSet<UserId>,
        demoted_managers: BTreeSet<UserId>,
    ) -> Option<Box<Self>> {
        if stripped.is_empty() && demoted_managers.is_empty() {
            None
        } else {
            Some(Box::new(Self {
                stripped,
                demoted_managers,
            }))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DagNode {
    id: DomainControlId,
    record: Arc<DomainControlRecordV1>,
    parent_anchor_cascade: Option<Box<ParentAnchorCascade>>,
    /// Resolved compact per-object causal frontier seal (for `Inline` or `Chunked` seals).
    resolved_seal: Option<Arc<PhaseFrontierSeal>>,
    /// True iff this node seals all unsealed causal ancestors (revocation, downgrade, rotation, etc.).
    seals_ancestors: bool,
    /// Deterministic effective key-epoch commitment resolved strictly against this node's
    /// immutable causal past at admission time.
    admitted_effective_commit: ContentHash,
}

impl DagNode {
    fn stripped_by_parent_anchor(&self) -> impl Iterator<Item = UserId> + '_ {
        self.parent_anchor_cascade
            .iter()
            .flat_map(|c| c.stripped.iter().copied())
    }

    fn demoted_managers_by_parent_anchor(&self) -> impl Iterator<Item = UserId> + '_ {
        self.parent_anchor_cascade
            .iter()
            .flat_map(|c| c.demoted_managers.iter().copied())
    }
}

/// Compact per-user sorted `(depth, role_opt)` history avoiding heap allocations for the
/// overwhelmingly common single-transition member case.
#[derive(Clone, Debug, Eq, PartialEq)]
enum LinearRoleHistory {
    Single(u64, Option<Role>),
    Multi(Vec<(u64, Option<Role>)>),
}

impl LinearRoleHistory {
    fn push(&mut self, depth: u64, role: Option<Role>) {
        match self {
            Self::Single(d0, r0) => {
                *self = Self::Multi(vec![(*d0, *r0), (depth, role)]);
            }
            Self::Multi(v) => v.push((depth, role)),
        }
    }

    fn role_at_or_before(&self, depth: u64) -> Option<Option<Role>> {
        match self {
            Self::Single(d0, r0) => (*d0 <= depth).then_some(*r0),
            Self::Multi(v) => {
                let pos = v.partition_point(|&(d, _)| d <= depth);
                let &(_, role_opt) = v.get(pos.checked_sub(1)?)?;
                Some(role_opt)
            }
        }
    }

    /// Retains only transitions at `depth <= max_depth`. Returns `false` if empty.
    fn retain_up_to(&mut self, max_depth: u64) -> bool {
        match self {
            Self::Single(d0, _) => *d0 <= max_depth,
            Self::Multi(v) => {
                v.retain(|&(d, _)| d <= max_depth);
                match v.len() {
                    0 => false,
                    1 => {
                        let (d0, r0) = v[0];
                        *self = Self::Single(d0, r0);
                        true
                    }
                    _ => true,
                }
            }
        }
    }
}

fn push_linear_role_history(
    map: &mut BTreeMap<UserId, LinearRoleHistory>,
    user: UserId,
    depth: u64,
    role: Option<Role>,
) {
    match map.get_mut(&user) {
        Some(hist) => hist.push(depth, role),
        None => {
            map.insert(user, LinearRoleHistory::Single(depth, role));
        }
    }
}

/// Materialized projection of a downward-closed cone of the domain control DAG.
#[derive(Clone, Debug, Eq, PartialEq)]
struct EvaluatedCone {
    current_owner: UserId,
    owner_epoch: u64,
    features: DomainFeatureFlags,
    domain_roots: BTreeSet<ObjectId>,
    members: BTreeMap<UserId, Role>,
    groups: BTreeMap<GroupId, BTreeSet<UserId>>,
    /// Raw `(group, user)` pairs whose causal-maximal group event in this cone is `present = true`
    /// (before filtering by current `members`), preserving exact incremental dominator evaluation
    /// if a previously non-member user is later added.
    raw_group_presence: BTreeSet<(GroupId, UserId)>,
    join_grants: BTreeMap<InvitationId, JoinGrantState>,
    /// All non-preempted `RevokeJoinGrant` IDs observed in this cone.
    revoked_grant_ids: BTreeSet<InvitationId>,
    label: Option<String>,
    app_tag: Option<String>,
    sealed_phases: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>>,
    preempted_phases: BTreeSet<DomainControlId>,
    /// Deterministic effective non-zero key-epoch commitment for every non-preempted phase.
    effective_commits: BTreeMap<DomainControlId, ContentHash>,
    pending_seal_chunks:
        BTreeMap<ContentHash, (SealChunkCount, BTreeMap<u32, Vec<ObjectFrontierTipV1>>)>,
    /// Non-preempted nodes in this cone that removed a user (used for parent-anchor cascade checks).
    effective_removals: BTreeMap<DomainControlId, BTreeSet<UserId>>,
    /// Per-node effective tier for non-preempted nodes in this cone.
    node_tiers: BTreeMap<DomainControlId, ControlTier>,
    /// Causal-maximal parent anchors observed across tips of this cone (for `ManagedChild`).
    tip_parent_anchors: BTreeSet<DomainControlId>,
}

/// Materialized dominator checkpoint captured whenever the control DAG merges to a single tip.
/// Allows subsequent reachability and cone evaluation to scan ONLY the active post-dominator
/// segment rather than degrading to $O(S^2)$ from genesis after the first fork.
#[derive(Clone, Debug)]
struct DominatorSnapshot {
    eval: EvaluatedCone,
    /// Non-preempted phases in `past(dominator)` that were still unsealed at the dominator.
    unsealed_non_preempted: Vec<DomainControlId>,
}

/// Pure derived acceleration cache for segmented reachability & incremental post-dominator
/// cone evaluation. Never affects semantic protocol state or `DomainState` equality.
#[derive(Clone, Debug, Default)]
struct DominatorCache {
    /// Ordered global dominator node IDs `D_0 < D_1 < ...`.
    boundaries: Vec<DomainControlId>,
    /// Maps each admitted node to its segment `0..=boundaries.len()`:
    /// segment `k` contains nodes in `past(D_k) \ past(D_{k-1})`, and `boundaries.len()` is the
    /// active post-dominator segment above `boundaries.last()`.
    segment_of: BTreeMap<DomainControlId, u32>,
    /// Active post-dominator node IDs (nodes strictly descending from `latest_snapshot.id`).
    active_segment_ids: BTreeSet<DomainControlId>,
    /// Materialized `EvaluatedCone` at `boundaries.last()`.
    latest_snapshot: Option<DominatorSnapshot>,
}

impl DominatorCache {
    fn from_genesis(
        genesis_id: DomainControlId,
        is_managed_child: bool,
        eval: &EvaluatedCone,
    ) -> Self {
        let mut segment_of = BTreeMap::new();
        segment_of.insert(genesis_id, 0);
        if is_managed_child {
            Self {
                boundaries: Vec::new(),
                segment_of,
                active_segment_ids: BTreeSet::from([genesis_id]),
                latest_snapshot: None,
            }
        } else {
            Self {
                boundaries: vec![genesis_id],
                segment_of,
                active_segment_ids: BTreeSet::new(),
                latest_snapshot: Some(DominatorSnapshot {
                    eval: eval.clone(),
                    unsealed_non_preempted: vec![genesis_id],
                }),
            }
        }
    }

    /// Updates segment assignments when admitting `cid` with `parents`. If any parent bypasses
    /// one or more previously recorded global dominator boundaries (late-arriving historical
    /// fork), truncates `boundaries` losslessly to the latest boundary dominating ALL parents.
    fn on_admit_node(&mut self, cid: DomainControlId, parents: &[DomainControlId]) {
        let mut keep = self.boundaries.len();
        while keep > 0 {
            let boundary_id = self.boundaries[keep - 1];
            let boundary_seg = u32::try_from(keep).unwrap_or(u32::MAX);
            let all_dominated = parents.iter().all(|p| {
                *p == boundary_id
                    || self
                        .segment_of
                        .get(p)
                        .is_some_and(|&seg| seg >= boundary_seg)
            });
            if all_dominated {
                break;
            }
            keep -= 1;
        }
        if keep < self.boundaries.len() {
            self.boundaries.truncate(keep);
            let new_active_seg = u32::try_from(keep).unwrap_or(u32::MAX);
            for seg in self.segment_of.values_mut() {
                if *seg > new_active_seg {
                    *seg = new_active_seg;
                }
            }
            self.latest_snapshot = None;
            self.active_segment_ids.clear();
        }
        let active_seg = u32::try_from(self.boundaries.len()).unwrap_or(u32::MAX);
        self.segment_of.insert(cid, active_seg);
        if self.latest_snapshot.is_some() {
            self.active_segment_ids.insert(cid);
        }
    }

    /// Materializes a fresh global dominator snapshot at sole tip `tip_id` (clearing the active
    /// segment so subsequent forks evaluate only against `tip_id`).
    fn materialize_dominator(
        &mut self,
        tip_id: DomainControlId,
        nodes: &BTreeMap<DomainControlId, DagNode>,
        head_eval: &EvaluatedCone,
    ) {
        if self.boundaries.last() == Some(&tip_id) && self.latest_snapshot.is_some() {
            return;
        }
        let unsealed_non_preempted: Vec<DomainControlId> = nodes
            .keys()
            .copied()
            .filter(|cid| {
                !head_eval.preempted_phases.contains(cid)
                    && !head_eval.sealed_phases.contains_key(cid)
            })
            .collect();
        if self.boundaries.last() != Some(&tip_id) {
            self.boundaries.push(tip_id);
        }
        self.active_segment_ids.clear();
        self.latest_snapshot = Some(DominatorSnapshot {
            eval: head_eval.clone(),
            unsealed_non_preempted,
        });
    }

    fn clear_snapshot(&mut self) {
        self.latest_snapshot = None;
        self.active_segment_ids.clear();
    }
}

/// Pure deterministic two-tier strict-hierarchy causal control DAG state for one `AccessDomain`.
#[derive(Clone, Debug)]
pub struct DomainState {
    genesis: DomainGenesisV1,
    genesis_id: DomainControlId,
    nodes: BTreeMap<DomainControlId, DagNode>,
    /// Current causal frontier (non-empty).
    tips: BTreeSet<DomainControlId>,
    /// Deterministic order-independent projection of the entire DAG `nodes`.
    head_eval: EvaluatedCone,
    /// Cached ever-member set across all admitted nodes (monotonic grow-only).
    ever_members: BTreeSet<UserId>,
    /// Cached set of users ever targeted by a `SetGroupMember` op (monotonic grow-only,
    /// order-independent). Guards fast-path member additions so any user with historical
    /// group assignments falls back to full `evaluate_cone`.
    ever_group_touched_users: BTreeSet<UserId>,
    /// Highest depth `E` of the unbranched, non-preempted `Root` linear spine `0..=E` such that
    /// every node of depth `> E` descends through `spine[E]` with no back-edge skipping past `E`.
    /// Clamps monotonically downward on branches, preserving $O(1)$ historical owner/role &
    /// reachability queries for the entire linear prefix across arbitrary arrival orders.
    linear_prefix_end_depth: Option<u64>,
    /// Sorted `(depth, owner_epoch, owner)` transitions for `depth <= linear_prefix_end_depth`.
    linear_owner_history: Vec<(u64, u64, UserId)>,
    /// Per-user sorted `(depth, role_opt)` transitions for `depth <= linear_prefix_end_depth`.
    linear_user_role_history: BTreeMap<UserId, LinearRoleHistory>,
    /// Derived single-tip dominator snapshot & segment reachability acceleration cache.
    dominator_cache: DominatorCache,
}

impl PartialEq for DomainState {
    fn eq(&self, other: &Self) -> bool {
        self.genesis == other.genesis
            && self.genesis_id == other.genesis_id
            && self.nodes == other.nodes
            && self.tips == other.tips
            && self.head_eval == other.head_eval
            && self.ever_members == other.ever_members
            && self.ever_group_touched_users == other.ever_group_touched_users
    }
}

impl Eq for DomainState {}

/// Computes all ancestors (inclusive) of `seeds` within `nodes`.
fn collect_past(
    nodes: &BTreeMap<DomainControlId, DagNode>,
    seeds: impl IntoIterator<Item = DomainControlId>,
) -> BTreeSet<DomainControlId> {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<DomainControlId> = seeds.into_iter().collect();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        if let Some(node) = nodes.get(&id) {
            for &p in node.record.parents.iter() {
                if !visited.contains(&p) {
                    stack.push(p);
                }
            }
        }
    }
    visited
}

/// Computes exact ancestor reachability for all `u` in `cone` in $O(1)$ per query.
/// Identifies the maximal linear spine prefix `ordered[0..spine_len]` (zero bitset storage)
/// and allocates a compact dense bitset ONLY for the branching suffix `ordered[spine_len..n]`.
struct ConeDagIndex {
    ordered: Vec<DomainControlId>,
    id_to_idx: BTreeMap<DomainControlId, usize>,
    spine_len: usize,
    words_per_node: usize,
    anc_bits: Vec<u64>,
}

impl ConeDagIndex {
    fn build(nodes: &BTreeMap<DomainControlId, DagNode>, cone: &BTreeSet<DomainControlId>) -> Self {
        let mut ordered: Vec<(u64, DomainControlId)> = cone
            .iter()
            .filter_map(|id| nodes.get(id).map(|n| (n.record.depth, *id)))
            .collect();
        ordered.sort_unstable();
        let ordered_ids: Vec<DomainControlId> = ordered.into_iter().map(|(_, id)| id).collect();
        let n = ordered_ids.len();
        let mut id_to_idx = BTreeMap::new();
        for (i, &id) in ordered_ids.iter().enumerate() {
            id_to_idx.insert(id, i);
        }

        // Compute the longest linear prefix `ordered[0..linear_len]` where each `i` is the unique
        // node at depth `i` and has sole parent `ordered[i - 1]`.
        let mut linear_len = 0usize;
        while linear_len < n {
            let Some(node) = nodes.get(&ordered_ids[linear_len]) else {
                break;
            };
            if node.record.depth != linear_len as u64 {
                break;
            }
            if linear_len + 1 < n
                && nodes
                    .get(&ordered_ids[linear_len + 1])
                    .is_none_or(|next| next.record.depth <= linear_len as u64)
            {
                break;
            }
            let parent_ok = if linear_len == 0 {
                node.record.parents.is_empty()
            } else {
                node.record.parents.len() == 1
                    && node.record.parents.as_slice()[0] == ordered_ids[linear_len - 1]
            };
            if !parent_ok {
                break;
            }
            linear_len += 1;
        }

        if linear_len == n {
            return Self {
                ordered: ordered_ids,
                id_to_idx,
                spine_len: n,
                words_per_node: 0,
                anc_bits: Vec::new(),
            };
        }

        // Clamp `spine_len` so NO suffix node `j >= spine_len` has any parent `< spine_len - 1`.
        // By induction on `j`, every suffix node `j >= spine_len` then strictly descends from
        // `ordered[spine_len - 1]` (and therefore every `a < spine_len`).
        let mut spine_len = linear_len;
        for &id in &ordered_ids[linear_len..] {
            let Some(node) = nodes.get(&id) else {
                spine_len = 0;
                break;
            };
            if node.record.parents.is_empty() {
                spine_len = 0;
                break;
            }
            for &p in node.record.parents.iter() {
                if let Some(&pi) = id_to_idx.get(&p) {
                    if pi < linear_len {
                        spine_len = spine_len.min(pi + 1);
                    }
                } else {
                    spine_len = 0;
                    break;
                }
            }
            if spine_len == 0 {
                break;
            }
        }

        let suffix_len = n - spine_len;
        let words_per_node = suffix_len.div_ceil(64).max(1);
        let mut anc_bits = vec![0u64; suffix_len.saturating_mul(words_per_node)];
        for (si, &id) in ordered_ids[spine_len..].iter().enumerate() {
            let row_start = si.saturating_mul(words_per_node);
            anc_bits[row_start + (si / 64)] |= 1u64 << (si % 64);
            if let Some(node) = nodes.get(&id) {
                for &p in node.record.parents.iter() {
                    if let Some(&pi) = id_to_idx.get(&p)
                        && pi >= spine_len
                    {
                        let p_start = (pi - spine_len).saturating_mul(words_per_node);
                        for w in 0..words_per_node {
                            anc_bits[row_start + w] |= anc_bits[p_start + w];
                        }
                    }
                }
            }
        }
        Self {
            ordered: ordered_ids,
            id_to_idx,
            spine_len,
            words_per_node,
            anc_bits,
        }
    }

    fn is_fully_linear(&self) -> bool {
        self.spine_len == self.ordered.len()
    }

    /// True iff `a` is an ancestor of (or equal to) `b`.
    fn is_ancestor_or_eq(&self, a: DomainControlId, b: DomainControlId) -> bool {
        let (Some(&ai), Some(&bi)) = (self.id_to_idx.get(&a), self.id_to_idx.get(&b)) else {
            return false;
        };
        if ai < self.spine_len {
            return ai <= bi;
        }
        if bi < self.spine_len {
            return false;
        }
        let sai = ai - self.spine_len;
        let sbi = bi - self.spine_len;
        let word = self.anc_bits[sbi.saturating_mul(self.words_per_node) + (sai / 64)];
        (word & (1u64 << (sai % 64))) != 0
    }

    fn is_strict_ancestor(&self, a: DomainControlId, b: DomainControlId) -> bool {
        a != b && self.is_ancestor_or_eq(a, b)
    }

    fn is_concurrent(&self, a: DomainControlId, b: DomainControlId) -> bool {
        if self.is_fully_linear() {
            return false;
        }
        !self.is_ancestor_or_eq(a, b) && !self.is_ancestor_or_eq(b, a)
    }
}

/// Reduces a set of non-preempted events touching the same target by keeping only causal-maximal
/// tips, then preferring Tier 1 (`Owner`) over concurrent Tier 2 (`Manager`) tips.
fn maximal_tier_filtered<'a, T>(
    dag: &ConeDagIndex,
    events: &'a [(DomainControlId, ControlTier, T)],
) -> Vec<&'a (DomainControlId, ControlTier, T)> {
    let mut maximal: Vec<&(DomainControlId, ControlTier, T)> = Vec::new();
    for ev in events {
        let dominated = events
            .iter()
            .any(|other| dag.is_strict_ancestor(ev.0, other.0));
        if !dominated {
            maximal.push(ev);
        }
    }
    let has_owner = maximal.iter().any(|ev| ev.1 == ControlTier::Owner);
    if has_owner {
        maximal.retain(|ev| ev.1 == ControlTier::Owner);
    }
    maximal
}

fn min_optional_role(a: Option<Role>, b: Option<Role>) -> Option<Role> {
    match (a, b) {
        (None, _) | (_, None) => None,
        (Some(ra), Some(rb)) => Some(ra.intersect(rb)),
    }
}

/// Non-grindable tie-break key over semantically fixed `TransferOwnership` fields (excludes
/// `phase_secret_commit`, HPKE ciphertexts, `history_seal`, device ID, and signature so an
/// equivocating Owner cannot grind a preferred transfer winner by re-rolling rotation randomness).
fn transfer_tiebreak_digest(record: &DomainControlRecordV1) -> [u8; 32] {
    let new_owner = match record.op {
        DomainControlOp::TransferOwnership { new_owner } => new_owner,
        _ => record.author.user,
    };
    let parents_digest = record.parents_digest();
    let depth_b = record.depth.to_be_bytes();
    let epoch_b = record.owner_epoch.to_be_bytes();
    domain_separated_hash(
        PURPOSE_TRANSFER_TIEBREAK,
        &[
            record.domain.as_bytes(),
            parents_digest.as_bytes(),
            &depth_b,
            &epoch_b,
            new_owner.as_bytes(),
            record.author.user.as_bytes(),
        ],
    )
}

/// Collects causal-maximal `parent_control_anchor`s across non-preempted nodes in `cone`.
fn compute_non_preempted_parent_anchors(
    genesis: &DomainGenesisV1,
    dag: &ConeDagIndex,
    nodes: &BTreeMap<DomainControlId, DagNode>,
    preempted_phases: &BTreeSet<DomainControlId>,
) -> BTreeSet<DomainControlId> {
    let mut anchors = BTreeSet::new();
    if !genesis.is_managed_child() {
        return anchors;
    }
    let active_nodes: Vec<DomainControlId> = dag
        .ordered
        .iter()
        .copied()
        .filter(|id| !preempted_phases.contains(id))
        .collect();
    for &id in &active_nodes {
        let dominated = active_nodes
            .iter()
            .any(|&other| dag.is_strict_ancestor(id, other));
        if !dominated
            && let Some(anchor) = nodes.get(&id).and_then(|n| n.record.parent_control_anchor)
        {
            anchors.insert(anchor);
        }
    }
    if anchors.is_empty()
        && let Some(anchor) = genesis.parent_control_anchor()
    {
        anchors.insert(anchor);
    }
    anchors
}

fn combine_minimal_sealer_frontiers(
    nodes: &BTreeMap<DomainControlId, DagNode>,
    minimal_sealers: &[DomainControlId],
) -> Arc<PhaseFrontierSeal> {
    if minimal_sealers.len() == 1 {
        let s = minimal_sealers[0];
        nodes
            .get(&s)
            .and_then(|n| n.resolved_seal.as_ref())
            .map_or_else(|| Arc::new(PhaseFrontierSeal::empty()), Arc::clone)
    } else {
        let seals = minimal_sealers.iter().map(|s| {
            nodes
                .get(s)
                .and_then(|n| n.resolved_seal.as_ref())
                .map_or_else(|| Arc::new(PhaseFrontierSeal::empty()), Arc::clone)
        });
        Arc::new(PhaseFrontierSeal::intersect(seals))
    }
}

fn unsealed_active_commits(
    nodes: &BTreeMap<DomainControlId, DagNode>,
    eval: &EvaluatedCone,
) -> BTreeSet<ContentHash> {
    eval.effective_commits
        .iter()
        .filter_map(|(&cid, &commit)| {
            (!eval.preempted_phases.contains(&cid)
                && !eval.sealed_phases.contains_key(&cid)
                && nodes.contains_key(&cid))
            .then_some(commit)
        })
        .collect()
}

/// Pure, 100% order-independent two-tier evaluation of a downward-closed DAG cone.
/// Fails closed (`None`) for `ManagedChild` domains when `parent` is missing, mismatched,
/// invalid, or lacks a referenced parent anchor.
fn evaluate_cone(
    genesis: &DomainGenesisV1,
    genesis_id: DomainControlId,
    nodes: &BTreeMap<DomainControlId, DagNode>,
    cone: &BTreeSet<DomainControlId>,
    parent: Option<&DomainState>,
) -> Option<EvaluatedCone> {
    let parent_state = if genesis.is_managed_child() {
        let p = parent?;
        if genesis.parent_domain() != Some(p.genesis.domain) || p.genesis.is_managed_child() {
            return None;
        }
        Some(p)
    } else {
        None
    };

    let dag = ConeDagIndex::build(nodes, cone);

    // ==================== Tier 1: Sovereign Owner Spine ====================
    let mut preempted_phases: BTreeSet<DomainControlId> = BTreeSet::new();
    let mut owner_by_epoch: BTreeMap<u64, UserId> = BTreeMap::new();
    let mut transfer_winner_by_epoch: BTreeMap<u64, DomainControlId> = BTreeMap::new();

    if let Some(p_state) = parent_state {
        for &id in &dag.ordered {
            if let Some(node) = nodes.get(&id)
                && let Some(anchor) = node.record.parent_control_anchor
                && p_state.head_eval.preempted_phases.contains(&anchor)
            {
                preempted_phases.insert(id);
            }
        }
    }

    let mut tip_parent_anchors =
        compute_non_preempted_parent_anchors(genesis, &dag, nodes, &preempted_phases);

    if let Some(p_state) = parent_state {
        let parent_owner = p_state.owner_at_anchors(&tip_parent_anchors, None)?;
        owner_by_epoch.insert(0, parent_owner);
    } else {
        owner_by_epoch.insert(0, genesis.founder);

        // Group TransferOwnership candidates by target owner_epoch ascending.
        let mut transfers_by_epoch: BTreeMap<u64, Vec<DomainControlId>> = BTreeMap::new();
        for &id in &dag.ordered {
            if let Some(node) = nodes.get(&id)
                && matches!(node.record.op, DomainControlOp::TransferOwnership { .. })
            {
                transfers_by_epoch
                    .entry(node.record.owner_epoch)
                    .or_default()
                    .push(id);
            }
        }

        let mut prev_winner: Option<DomainControlId> = None;
        let mut current_epoch = 0u64;
        loop {
            let next_epoch = current_epoch.saturating_add(1);
            let Some(candidates) = transfers_by_epoch.get(&next_epoch) else {
                break;
            };
            let Some(&expected_author) = owner_by_epoch.get(&current_epoch) else {
                break;
            };
            let mut valid_candidates: Vec<DomainControlId> = Vec::new();
            for &cid in candidates {
                if let Some(node) = nodes.get(&cid) {
                    let descends_prev =
                        prev_winner.is_none_or(|pw| dag.is_strict_ancestor(pw, cid));
                    if node.record.author.user == expected_author && descends_prev {
                        valid_candidates.push(cid);
                    }
                }
            }
            valid_candidates.sort_by_key(|&cid| {
                let digest = nodes
                    .get(&cid)
                    .map_or([0u8; 32], |n| transfer_tiebreak_digest(&n.record));
                (digest, cid)
            });
            let Some(&winner) = valid_candidates.first() else {
                break;
            };
            if let Some(node) = nodes.get(&winner)
                && let DomainControlOp::TransferOwnership { new_owner } = node.record.op
            {
                owner_by_epoch.insert(next_epoch, new_owner);
                transfer_winner_by_epoch.insert(next_epoch, winner);
                prev_winner = Some(winner);
                current_epoch = next_epoch;
            } else {
                break;
            }
        }

        // Preempt any node belonging to a losing ownership transfer branch OR any lower-epoch
        // node that is not a strict causal ancestor of the winning transfer into `epoch + 1`.
        for &id in &dag.ordered {
            if let Some(node) = nodes.get(&id) {
                let epoch = node.record.owner_epoch;
                if matches!(node.record.op, DomainControlOp::TransferOwnership { .. })
                    && transfer_winner_by_epoch.get(&epoch) != Some(&id)
                {
                    preempted_phases.insert(id);
                    continue;
                }
                if epoch > 0 {
                    match transfer_winner_by_epoch.get(&epoch) {
                        Some(&win_cid) if dag.is_ancestor_or_eq(win_cid, id) => {}
                        _ => {
                            preempted_phases.insert(id);
                            continue;
                        }
                    }
                }
                if let Some(&next_win) = transfer_winner_by_epoch.get(&epoch.saturating_add(1))
                    && !dag.is_strict_ancestor(id, next_win)
                {
                    preempted_phases.insert(id);
                }
            }
        }
    }

    let highest_owner_epoch = owner_by_epoch.keys().next_back().copied().unwrap_or(0);
    let mut current_owner = if let Some(p_state) = parent_state {
        p_state.owner_at_anchors(&tip_parent_anchors, None)?
    } else {
        owner_by_epoch
            .get(&highest_owner_epoch)
            .copied()
            .unwrap_or(genesis.founder)
    };
    let mut current_owner_epoch = if let Some(p_state) = parent_state {
        p_state.owner_epoch_at_anchors(&tip_parent_anchors, None)?
    } else {
        highest_owner_epoch
    };

    // Classify every non-preempted node into Tier 1 (Owner) vs Tier 2 (Manager).
    let mut node_tiers: BTreeMap<DomainControlId, ControlTier> = BTreeMap::new();
    let mut owner_manager_revocations: BTreeMap<UserId, Vec<DomainControlId>> = BTreeMap::new();

    for &id in &dag.ordered {
        if preempted_phases.contains(&id) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        let sovereign_at_node = if let Some(p_state) = parent_state {
            let anchor = node.record.parent_control_anchor?;
            p_state.owner_at(anchor, None)?
        } else if matches!(node.record.op, DomainControlOp::TransferOwnership { .. }) {
            // TransferOwnership is authored by the previous epoch's Owner.
            owner_by_epoch
                .get(&node.record.owner_epoch.saturating_sub(1))
                .copied()
                .unwrap_or(genesis.founder)
        } else {
            owner_by_epoch
                .get(&node.record.owner_epoch)
                .copied()
                .unwrap_or(genesis.founder)
        };

        let tier = if node.record.author.user == sovereign_at_node {
            ControlTier::Owner
        } else {
            ControlTier::Manager
        };
        node_tiers.insert(id, tier);

        if tier == ControlTier::Owner {
            match &node.record.op {
                DomainControlOp::RemoveMember { user } => {
                    owner_manager_revocations.entry(*user).or_default().push(id);
                }
                DomainControlOp::SetMemberRole { user, role }
                    if *role != GrantableRole::Manager =>
                {
                    owner_manager_revocations.entry(*user).or_default().push(id);
                }
                _ => {}
            }
        }
        // Parent-anchor revocation & demotion cascades reflect parent-domain sovereignty and
        // preempt concurrent child Manager branches regardless of which actor carried the anchor.
        for stripped in node.stripped_by_parent_anchor() {
            owner_manager_revocations
                .entry(stripped)
                .or_default()
                .push(id);
        }
        for demoted in node.demoted_managers_by_parent_anchor() {
            owner_manager_revocations
                .entry(demoted)
                .or_default()
                .push(id);
        }
    }

    // Tier-1 preemption of concurrent Tier-2 branches whose Manager author was concurrently
    // revoked or demoted below Manager by Owner.
    for &id in &dag.ordered {
        if preempted_phases.contains(&id) || id == genesis_id {
            continue;
        }
        if node_tiers.get(&id) != Some(&ControlTier::Manager) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        if let Some(rev_nodes) = owner_manager_revocations.get(&node.record.author.user)
            && rev_nodes.iter().any(|&w| dag.is_concurrent(id, w))
        {
            preempted_phases.insert(id);
            node_tiers.remove(&id);
        }
    }

    // Recompute ManagedChild parent anchor frontier after all preemptions settle so preempted
    // child tips can never pin dead parent anchors or skew projected parent ownership.
    if let Some(p_state) = parent_state {
        tip_parent_anchors =
            compute_non_preempted_parent_anchors(genesis, &dag, nodes, &preempted_phases);
        current_owner = p_state.owner_at_anchors(&tip_parent_anchors, None)?;
        current_owner_epoch = p_state.owner_epoch_at_anchors(&tip_parent_anchors, None)?;
    }

    // JoinGrant evaluation (Revoke-Wins over concurrent AdmitByGrant; deterministic cap tie-break).
    // Resolve grant issuers first, then check revocations & capped admissions.
    let mut grant_issues: BTreeMap<InvitationId, Vec<(DomainControlId, JoinGrantSpec)>> =
        BTreeMap::new();
    let mut grant_revokes: BTreeMap<InvitationId, Vec<DomainControlId>> = BTreeMap::new();
    let mut grant_admits: BTreeMap<InvitationId, Vec<(u64, DomainControlId, UserId)>> =
        BTreeMap::new();
    let mut revoked_grant_ids: BTreeSet<InvitationId> = BTreeSet::new();

    for &id in &dag.ordered {
        if preempted_phases.contains(&id) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        match &node.record.op {
            DomainControlOp::IssueJoinGrant { grant } => {
                grant_issues
                    .entry(grant.grant_id)
                    .or_default()
                    .push((id, grant.clone()));
            }
            DomainControlOp::RevokeJoinGrant { grant_id } => {
                grant_revokes.entry(*grant_id).or_default().push(id);
                revoked_grant_ids.insert(*grant_id);
            }
            DomainControlOp::AdmitByGrant { grant_id, user } => {
                grant_admits
                    .entry(*grant_id)
                    .or_default()
                    .push((node.record.depth, id, *user));
            }
            _ => {}
        }
    }

    let mut join_grants: BTreeMap<InvitationId, JoinGrantState> = BTreeMap::new();
    let mut valid_admit_roles: BTreeMap<DomainControlId, (UserId, Role)> = BTreeMap::new();

    for (grant_id, mut issues) in grant_issues {
        issues.sort_by_key(|(cid, _)| *cid);
        let Some((issue_cid, spec)) = issues.into_iter().next() else {
            continue;
        };
        let mut state = JoinGrantState::new(spec.clone());
        let revokes = grant_revokes.get(&grant_id);
        if let Some(mut admits) = grant_admits.remove(&grant_id) {
            admits.sort();
            for (_, admit_cid, user) in admits {
                // Must descend from the winning IssueJoinGrant and must NOT be concurrent with
                // (or after) any non-preempted RevokeJoinGrant for this grant.
                if !dag.is_strict_ancestor(issue_cid, admit_cid) {
                    preempted_phases.insert(admit_cid);
                    node_tiers.remove(&admit_cid);
                    continue;
                }
                let blocked_by_revoke = revokes.is_some_and(|revs| {
                    revs.iter().any(|&r| {
                        dag.is_concurrent(admit_cid, r) || dag.is_strict_ancestor(r, admit_cid)
                    })
                });
                if blocked_by_revoke || state.record_admission(user).is_err() {
                    preempted_phases.insert(admit_cid);
                    node_tiers.remove(&admit_cid);
                    continue;
                }
                valid_admit_roles.insert(admit_cid, (user, spec.role_as_role()));
            }
        }
        if revokes.is_some_and(|r| !r.is_empty()) {
            state.revoke();
        }
        join_grants.insert(grant_id, state);
    }
    // Any AdmitByGrant whose IssueJoinGrant was preempted is also preempted.
    for (_, orphaned_admits) in grant_admits {
        for (_, admit_cid, _) in orphaned_admits {
            preempted_phases.insert(admit_cid);
            node_tiers.remove(&admit_cid);
        }
    }

    // ==================== Collect Per-Target Non-Preempted Events ====================
    type TieredEvent<T> = (DomainControlId, ControlTier, T);
    let mut member_events: BTreeMap<UserId, Vec<TieredEvent<Option<Role>>>> = BTreeMap::new();
    let mut group_events: BTreeMap<(GroupId, UserId), Vec<TieredEvent<bool>>> = BTreeMap::new();
    let mut touched_groups_by_user: BTreeMap<UserId, BTreeSet<GroupId>> = BTreeMap::new();
    let mut effective_removals: BTreeMap<DomainControlId, BTreeSet<UserId>> = BTreeMap::new();
    let mut domain_roots: BTreeSet<ObjectId> = BTreeSet::new();
    let mut features = DomainFeatureFlags::NONE;
    let mut label_events: Vec<(DomainControlId, ControlTier, Option<String>)> = Vec::new();
    let mut app_tag_events: Vec<(DomainControlId, String)> = Vec::new();
    let mut pending_seal_chunks: BTreeMap<
        ContentHash,
        (SealChunkCount, BTreeMap<u32, Vec<ObjectFrontierTipV1>>),
    > = BTreeMap::new();
    let mut sealing_nodes: Vec<DomainControlId> = Vec::new();
    let mut effective_commits: BTreeMap<DomainControlId, ContentHash> = BTreeMap::new();

    for &id in &dag.ordered {
        if preempted_phases.contains(&id) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        let tier = node_tiers.get(&id).copied().unwrap_or(ControlTier::Manager);
        let commit = node
            .record
            .key_epoch
            .commit()
            .unwrap_or(node.admitted_effective_commit);
        effective_commits.insert(id, commit);

        if node.seals_ancestors {
            sealing_nodes.push(id);
        }

        // Parent-anchor revocations on ManagedChild strip those users at this node.
        for stripped in node.stripped_by_parent_anchor() {
            member_events
                .entry(stripped)
                .or_default()
                .push((id, tier, None));
            effective_removals.entry(id).or_default().insert(stripped);
        }

        match &node.record.op {
            DomainControlOp::Genesis {
                spec,
                initial_members,
            } => {
                if genesis.is_managed_child() && spec.founder != current_owner {
                    member_events.entry(spec.founder).or_default().push((
                        id,
                        ControlTier::Owner,
                        Some(Role::Manager),
                    ));
                }
                for (&u, &r) in initial_members {
                    member_events.entry(u).or_default().push((
                        id,
                        ControlTier::Owner,
                        Some(r.as_role()),
                    ));
                }
            }
            DomainControlOp::SetMemberRole { user, role } => {
                member_events
                    .entry(*user)
                    .or_default()
                    .push((id, tier, Some(role.as_role())));
            }
            DomainControlOp::RemoveMember { user } => {
                member_events
                    .entry(*user)
                    .or_default()
                    .push((id, tier, None));
                effective_removals.entry(id).or_default().insert(*user);
            }
            DomainControlOp::AdmitByGrant { .. } => {
                if let Some(&(user, role)) = valid_admit_roles.get(&id) {
                    member_events
                        .entry(user)
                        .or_default()
                        .push((id, tier, Some(role)));
                }
            }
            DomainControlOp::TransferOwnership { new_owner } => {
                // Previous owner transitions to Manager; new owner becomes Owner (handled below).
                member_events
                    .entry(node.record.author.user)
                    .or_default()
                    .push((id, ControlTier::Owner, Some(Role::Manager)));
                member_events.entry(*new_owner).or_default().push((
                    id,
                    ControlTier::Owner,
                    Some(Role::Owner),
                ));
            }
            DomainControlOp::SetGroupMember {
                group,
                user,
                present,
            } => {
                group_events
                    .entry((*group, *user))
                    .or_default()
                    .push((id, tier, *present));
                touched_groups_by_user
                    .entry(*user)
                    .or_default()
                    .insert(*group);
            }
            DomainControlOp::SetDomainRoot { root_object } => {
                domain_roots.insert(*root_object);
            }
            DomainControlOp::EnableFeature { flags } => {
                if tier == ControlTier::Owner {
                    features = features.union(*flags);
                }
            }
            DomainControlOp::SetDomainMeta { label, app_tag } => {
                label_events.push((id, tier, label.clone()));
                if let Some(tag) = app_tag {
                    app_tag_events.push((id, tag.clone()));
                }
            }
            DomainControlOp::SealHistoryChunk {
                seal_root,
                coord,
                frontiers,
            } => {
                let entry = pending_seal_chunks
                    .entry(*seal_root)
                    .or_insert_with(|| (coord.total(), BTreeMap::new()));
                if entry.0 == coord.total() {
                    entry.1.insert(coord.index(), frontiers.as_slice().to_vec());
                }
            }
            DomainControlOp::AdvanceParentAnchor
            | DomainControlOp::IssueJoinGrant { .. }
            | DomainControlOp::RevokeJoinGrant { .. }
            | DomainControlOp::RotatePhase
            | DomainControlOp::GrantPhaseAccess { .. } => {}
        }

        // Remove consumed chunked seal roots once a non-preempted node consumes them.
        if let Some(HistorySealV1::Chunked { seal_root, .. }) = &node.record.history_seal {
            pending_seal_chunks.remove(seal_root);
        }
    }

    // Inject member removals as group removals so revoking a user strips their groups too.
    for (&rem_cid, removed_set) in &effective_removals {
        let tier = node_tiers
            .get(&rem_cid)
            .copied()
            .unwrap_or(ControlTier::Manager);
        for &u in removed_set {
            if let Some(gset) = touched_groups_by_user.get(&u) {
                for &g in gset {
                    group_events
                        .entry((g, u))
                        .or_default()
                        .push((rem_cid, tier, false));
                }
            }
        }
    }

    // ==================== Reduce Members ====================
    let mut members: BTreeMap<UserId, Role> = BTreeMap::new();
    members.insert(current_owner, Role::Owner);
    for (user, events) in &member_events {
        if *user == current_owner {
            continue;
        }
        let winners = maximal_tier_filtered(&dag, events);
        let mut resolved: Option<Role> = None;
        let mut first = true;
        for &&(_, _, role_opt) in &winners {
            if first {
                resolved = role_opt;
                first = false;
            } else {
                resolved = min_optional_role(resolved, role_opt);
            }
        }
        if let Some(r) = resolved {
            // Never elevate a non-current_owner to Role::Owner via stale transfer events.
            let clamped = if r == Role::Owner { Role::Manager } else { r };
            // On ManagedChild, every non-owner member must still be present in parent at tip anchors.
            let parent_ok = match parent_state {
                Some(p_state) => p_state
                    .member_role_at_anchors(&tip_parent_anchors, *user, None)
                    .is_some(),
                None => true,
            };
            if parent_ok {
                members.insert(*user, clamped);
            }
        }
    }

    // ==================== Reduce Groups ====================
    let mut raw_group_presence: BTreeSet<(GroupId, UserId)> = BTreeSet::new();
    let mut groups: BTreeMap<GroupId, BTreeSet<UserId>> = BTreeMap::new();
    for ((group, user), events) in &group_events {
        let winners = maximal_tier_filtered(&dag, events);
        // Same-tier conflict: removal (`false`) wins over addition (`true`).
        let present = !winners.is_empty() && winners.iter().all(|&&(_, _, p)| p);
        if present {
            raw_group_presence.insert((*group, *user));
            if members.contains_key(user) {
                groups.entry(*group).or_default().insert(*user);
            }
        }
    }

    // ==================== Reduce Label & Write-Once AppTag ====================
    let mut label = None;
    let label_winners = maximal_tier_filtered(&dag, &label_events);
    if let Some(best) = label_winners.iter().min_by_key(|ev| ev.0) {
        label = best.2.clone();
    }

    let mut app_tag = None;
    let mut minimal_tags: Vec<&(DomainControlId, String)> = app_tag_events
        .iter()
        .filter(|ev| {
            !app_tag_events
                .iter()
                .any(|other| dag.is_strict_ancestor(other.0, ev.0))
        })
        .collect();
    minimal_tags.sort_by_key(|ev| ev.0);
    if let Some(first) = minimal_tags.first() {
        app_tag = Some(first.1.clone());
    }

    // ==================== Reduce Sealed Phases ====================
    // For each non-preempted phase `p`, find all applicable non-preempted sealing nodes:
    // 1. Direct causal sealing successors `s > p`; AND
    // 2. When `p` is itself non-sealing (`!node_p.seals_ancestors`), any concurrent sealing node
    //    `s || p` that strictly descends from at least one causal-maximal sealing ancestor of `p`
    //    (or `genesis_id` if `p` has no sealing ancestors), closing pre-revocation sibling
    //    branches that share the exact key epoch sealed by `s`.
    // When multiple causal-minimal sealers apply to `p`, intersect their frontier clauses.
    let mut sealed_phases: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>> = BTreeMap::new();
    if !sealing_nodes.is_empty() {
        let spine_sealers: Vec<(usize, DomainControlId)> = sealing_nodes
            .iter()
            .filter_map(|&s| {
                let &idx = dag.id_to_idx.get(&s)?;
                (idx < dag.spine_len).then_some((idx, s))
            })
            .collect();
        let suffix_sealers: Vec<DomainControlId> = sealing_nodes
            .iter()
            .copied()
            .filter(|s| {
                dag.id_to_idx
                    .get(s)
                    .is_some_and(|&idx| idx >= dag.spine_len)
            })
            .collect();
        let suffix_minimal_seal: Option<Arc<PhaseFrontierSeal>> = if suffix_sealers.is_empty() {
            None
        } else {
            let min_suffix: Vec<DomainControlId> = suffix_sealers
                .iter()
                .copied()
                .filter(|&s| {
                    !suffix_sealers
                        .iter()
                        .any(|&other| dag.is_strict_ancestor(other, s))
                })
                .collect();
            Some(combine_minimal_sealer_frontiers(nodes, &min_suffix))
        };

        for (p_idx, &p) in dag.ordered[..dag.spine_len].iter().enumerate() {
            if preempted_phases.contains(&p) {
                continue;
            }
            let next_pos = spine_sealers.partition_point(|&(s_idx, _)| s_idx <= p_idx);
            if let Some(&(_, s)) = spine_sealers.get(next_pos) {
                sealed_phases.insert(p, combine_minimal_sealer_frontiers(nodes, &[s]));
            } else if let Some(ref seal) = suffix_minimal_seal {
                sealed_phases.insert(p, Arc::clone(seal));
            }
        }

        // Exact general DAG reduction ONLY for the small branching suffix `ordered[spine_len..]`.
        for &p in &dag.ordered[dag.spine_len..] {
            if preempted_phases.contains(&p) {
                continue;
            }
            let is_sealing_p = nodes.get(&p).is_some_and(|n| n.seals_ancestors);
            let mut applicable_sealers: Vec<DomainControlId> = suffix_sealers
                .iter()
                .copied()
                .filter(|&s| dag.is_strict_ancestor(p, s))
                .collect();
            if !is_sealing_p {
                let sealing_ancestors: Vec<DomainControlId> = sealing_nodes
                    .iter()
                    .copied()
                    .filter(|&a| dag.is_strict_ancestor(a, p))
                    .collect();
                let epoch_roots: Vec<DomainControlId> = if sealing_ancestors.is_empty() {
                    vec![genesis_id]
                } else {
                    sealing_ancestors
                        .iter()
                        .copied()
                        .filter(|&a| {
                            !sealing_ancestors
                                .iter()
                                .any(|&other| dag.is_strict_ancestor(a, other))
                        })
                        .collect()
                };
                for &s in &suffix_sealers {
                    if dag.is_concurrent(p, s)
                        && epoch_roots.iter().any(|&a| dag.is_strict_ancestor(a, s))
                    {
                        applicable_sealers.push(s);
                    }
                }
            }
            if applicable_sealers.is_empty() {
                continue;
            }
            let minimal_sealers: Vec<DomainControlId> = applicable_sealers
                .iter()
                .copied()
                .filter(|&s| {
                    !applicable_sealers
                        .iter()
                        .any(|&other| dag.is_strict_ancestor(other, s))
                })
                .collect();
            sealed_phases.insert(p, combine_minimal_sealer_frontiers(nodes, &minimal_sealers));
        }
    }

    Some(EvaluatedCone {
        current_owner,
        owner_epoch: current_owner_epoch,
        features,
        domain_roots,
        members,
        groups,
        raw_group_presence,
        join_grants,
        revoked_grant_ids,
        label,
        app_tag,
        sealed_phases,
        preempted_phases,
        effective_commits,
        pending_seal_chunks,
        effective_removals,
        node_tiers,
        tip_parent_anchors,
    })
}

/// Exact incremental post-dominator evaluation for `Root` domains: evaluates ONLY `active_ids`
/// (nodes strictly descending from global dominator `dom.id`), producing bit-identical results to
/// brute-force `evaluate_cone` from genesis in $O(|active|^2)$ instead of $O(|all|^2)$.
fn evaluate_cone_from_dominator(
    genesis: &DomainGenesisV1,
    nodes: &BTreeMap<DomainControlId, DagNode>,
    dom: &DominatorSnapshot,
    active_ids: &BTreeSet<DomainControlId>,
) -> Option<EvaluatedCone> {
    if genesis.is_managed_child() {
        return None;
    }
    if active_ids.is_empty() {
        return Some(dom.eval.clone());
    }

    let dag = ConeDagIndex::build(nodes, active_ids);
    let base = &dom.eval;

    let mut preempted_phases = base.preempted_phases.clone();
    let mut owner_by_epoch: BTreeMap<u64, UserId> = BTreeMap::new();
    owner_by_epoch.insert(base.owner_epoch, base.current_owner);
    let mut transfer_winner_by_epoch: BTreeMap<u64, DomainControlId> = BTreeMap::new();

    let mut transfers_by_epoch: BTreeMap<u64, Vec<DomainControlId>> = BTreeMap::new();
    for &id in &dag.ordered {
        if let Some(node) = nodes.get(&id)
            && matches!(node.record.op, DomainControlOp::TransferOwnership { .. })
        {
            transfers_by_epoch
                .entry(node.record.owner_epoch)
                .or_default()
                .push(id);
        }
    }

    let mut prev_winner: Option<DomainControlId> = None;
    let mut current_epoch = base.owner_epoch;
    loop {
        let next_epoch = current_epoch.saturating_add(1);
        let Some(candidates) = transfers_by_epoch.get(&next_epoch) else {
            break;
        };
        let Some(&expected_author) = owner_by_epoch.get(&current_epoch) else {
            break;
        };
        let mut valid_candidates: Vec<DomainControlId> = Vec::new();
        for &cid in candidates {
            if let Some(node) = nodes.get(&cid) {
                let descends_prev = prev_winner.is_none_or(|pw| dag.is_strict_ancestor(pw, cid));
                if node.record.author.user == expected_author && descends_prev {
                    valid_candidates.push(cid);
                }
            }
        }
        valid_candidates.sort_by_key(|&cid| {
            let digest = nodes
                .get(&cid)
                .map_or([0u8; 32], |n| transfer_tiebreak_digest(&n.record));
            (digest, cid)
        });
        let Some(&winner) = valid_candidates.first() else {
            break;
        };
        if let Some(node) = nodes.get(&winner)
            && let DomainControlOp::TransferOwnership { new_owner } = node.record.op
        {
            owner_by_epoch.insert(next_epoch, new_owner);
            transfer_winner_by_epoch.insert(next_epoch, winner);
            prev_winner = Some(winner);
            current_epoch = next_epoch;
        } else {
            break;
        }
    }

    for &id in &dag.ordered {
        if let Some(node) = nodes.get(&id) {
            let epoch = node.record.owner_epoch;
            if matches!(node.record.op, DomainControlOp::TransferOwnership { .. })
                && transfer_winner_by_epoch.get(&epoch) != Some(&id)
            {
                preempted_phases.insert(id);
                continue;
            }
            if epoch > base.owner_epoch {
                match transfer_winner_by_epoch.get(&epoch) {
                    Some(&win_cid) if dag.is_ancestor_or_eq(win_cid, id) => {}
                    _ => {
                        preempted_phases.insert(id);
                        continue;
                    }
                }
            }
            if let Some(&next_win) = transfer_winner_by_epoch.get(&epoch.saturating_add(1))
                && !dag.is_strict_ancestor(id, next_win)
            {
                preempted_phases.insert(id);
            }
        }
    }

    let highest_owner_epoch = owner_by_epoch
        .keys()
        .next_back()
        .copied()
        .unwrap_or(base.owner_epoch);
    let current_owner = owner_by_epoch
        .get(&highest_owner_epoch)
        .copied()
        .unwrap_or(base.current_owner);
    let current_owner_epoch = highest_owner_epoch;

    let mut node_tiers = base.node_tiers.clone();
    let mut owner_manager_revocations: BTreeMap<UserId, Vec<DomainControlId>> = BTreeMap::new();

    for &id in &dag.ordered {
        if preempted_phases.contains(&id) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        let sovereign_at_node =
            if matches!(node.record.op, DomainControlOp::TransferOwnership { .. }) {
                owner_by_epoch
                    .get(&node.record.owner_epoch.saturating_sub(1))
                    .copied()
                    .unwrap_or(base.current_owner)
            } else {
                owner_by_epoch
                    .get(&node.record.owner_epoch)
                    .copied()
                    .unwrap_or(base.current_owner)
            };
        let tier = if node.record.author.user == sovereign_at_node {
            ControlTier::Owner
        } else {
            ControlTier::Manager
        };
        node_tiers.insert(id, tier);

        if tier == ControlTier::Owner {
            match &node.record.op {
                DomainControlOp::RemoveMember { user } => {
                    owner_manager_revocations.entry(*user).or_default().push(id);
                }
                DomainControlOp::SetMemberRole { user, role }
                    if *role != GrantableRole::Manager =>
                {
                    owner_manager_revocations.entry(*user).or_default().push(id);
                }
                _ => {}
            }
        }
    }

    for &id in &dag.ordered {
        if preempted_phases.contains(&id) {
            continue;
        }
        if node_tiers.get(&id) != Some(&ControlTier::Manager) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        if let Some(rev_nodes) = owner_manager_revocations.get(&node.record.author.user)
            && rev_nodes.iter().any(|&w| dag.is_concurrent(id, w))
        {
            preempted_phases.insert(id);
            node_tiers.remove(&id);
        }
    }

    // JoinGrant evaluation continuing cleanly from `base.join_grants` and `base.revoked_grant_ids`.
    let mut grant_issues: BTreeMap<InvitationId, Vec<(DomainControlId, JoinGrantSpec)>> =
        BTreeMap::new();
    let mut grant_revokes: BTreeMap<InvitationId, Vec<DomainControlId>> = BTreeMap::new();
    let mut grant_admits: BTreeMap<InvitationId, Vec<(u64, DomainControlId, UserId)>> =
        BTreeMap::new();
    let mut revoked_grant_ids = base.revoked_grant_ids.clone();

    for &id in &dag.ordered {
        if preempted_phases.contains(&id) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        match &node.record.op {
            DomainControlOp::IssueJoinGrant { grant } => {
                if !base.join_grants.contains_key(&grant.grant_id) {
                    grant_issues
                        .entry(grant.grant_id)
                        .or_default()
                        .push((id, grant.clone()));
                }
            }
            DomainControlOp::RevokeJoinGrant { grant_id } => {
                grant_revokes.entry(*grant_id).or_default().push(id);
                revoked_grant_ids.insert(*grant_id);
            }
            DomainControlOp::AdmitByGrant { grant_id, user } => {
                grant_admits
                    .entry(*grant_id)
                    .or_default()
                    .push((node.record.depth, id, *user));
            }
            _ => {}
        }
    }

    let mut join_grants = base.join_grants.clone();
    let mut valid_admit_roles: BTreeMap<DomainControlId, (UserId, Role)> = BTreeMap::new();

    // Grants already established in `past(dom)`: every active-segment AdmitByGrant strictly
    // descends from the winning IssueJoinGrant in `past(dom)`.
    for (grant_id, state) in &mut join_grants {
        let revokes = grant_revokes.get(grant_id);
        if let Some(mut admits) = grant_admits.remove(grant_id) {
            admits.sort();
            for (_, admit_cid, user) in admits {
                let blocked_by_revoke = revokes.is_some_and(|revs| {
                    revs.iter().any(|&r| {
                        dag.is_concurrent(admit_cid, r) || dag.is_strict_ancestor(r, admit_cid)
                    })
                });
                if blocked_by_revoke || state.record_admission(user).is_err() {
                    preempted_phases.insert(admit_cid);
                    node_tiers.remove(&admit_cid);
                    continue;
                }
                valid_admit_roles.insert(admit_cid, (user, state.spec().role_as_role()));
            }
        }
        if revokes.is_some_and(|r| !r.is_empty()) {
            state.revoke();
        }
    }

    // New grants issued strictly within `active_ids`.
    for (grant_id, mut issues) in grant_issues {
        issues.sort_by_key(|(cid, _)| *cid);
        let Some((issue_cid, spec)) = issues.into_iter().next() else {
            continue;
        };
        let mut state = JoinGrantState::new(spec.clone());
        let prior_revoked = base.revoked_grant_ids.contains(&grant_id);
        let revokes = grant_revokes.get(&grant_id);
        if let Some(mut admits) = grant_admits.remove(&grant_id) {
            admits.sort();
            for (_, admit_cid, user) in admits {
                if !dag.is_strict_ancestor(issue_cid, admit_cid) || prior_revoked {
                    preempted_phases.insert(admit_cid);
                    node_tiers.remove(&admit_cid);
                    continue;
                }
                let blocked_by_revoke = revokes.is_some_and(|revs| {
                    revs.iter().any(|&r| {
                        dag.is_concurrent(admit_cid, r) || dag.is_strict_ancestor(r, admit_cid)
                    })
                });
                if blocked_by_revoke || state.record_admission(user).is_err() {
                    preempted_phases.insert(admit_cid);
                    node_tiers.remove(&admit_cid);
                    continue;
                }
                valid_admit_roles.insert(admit_cid, (user, spec.role_as_role()));
            }
        }
        if prior_revoked || revokes.is_some_and(|r| !r.is_empty()) {
            state.revoke();
        }
        join_grants.insert(grant_id, state);
    }
    for (_, orphaned_admits) in grant_admits {
        for (_, admit_cid, _) in orphaned_admits {
            preempted_phases.insert(admit_cid);
            node_tiers.remove(&admit_cid);
        }
    }

    // Collect active-segment events.
    type TieredEvent<T> = (DomainControlId, ControlTier, T);
    let mut member_events: BTreeMap<UserId, Vec<TieredEvent<Option<Role>>>> = BTreeMap::new();
    let mut group_events: BTreeMap<(GroupId, UserId), Vec<TieredEvent<bool>>> = BTreeMap::new();
    let mut touched_groups_by_user: BTreeMap<UserId, BTreeSet<GroupId>> = BTreeMap::new();
    for &(g, u) in &base.raw_group_presence {
        touched_groups_by_user.entry(u).or_default().insert(g);
    }
    let mut effective_removals = base.effective_removals.clone();
    let mut active_removals: BTreeMap<DomainControlId, BTreeSet<UserId>> = BTreeMap::new();
    let mut domain_roots = base.domain_roots.clone();
    let mut features = base.features;
    let mut label_events: Vec<(DomainControlId, ControlTier, Option<String>)> = Vec::new();
    let mut app_tag_events: Vec<(DomainControlId, String)> = Vec::new();
    let mut pending_seal_chunks = base.pending_seal_chunks.clone();
    let mut active_sealers: Vec<DomainControlId> = Vec::new();
    let mut effective_commits = base.effective_commits.clone();

    for &id in &dag.ordered {
        if preempted_phases.contains(&id) {
            continue;
        }
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        let tier = node_tiers.get(&id).copied().unwrap_or(ControlTier::Manager);
        let commit = node
            .record
            .key_epoch
            .commit()
            .unwrap_or(node.admitted_effective_commit);
        effective_commits.insert(id, commit);

        if node.seals_ancestors {
            active_sealers.push(id);
        }

        match &node.record.op {
            DomainControlOp::SetMemberRole { user, role } => {
                member_events
                    .entry(*user)
                    .or_default()
                    .push((id, tier, Some(role.as_role())));
            }
            DomainControlOp::RemoveMember { user } => {
                member_events
                    .entry(*user)
                    .or_default()
                    .push((id, tier, None));
                effective_removals.entry(id).or_default().insert(*user);
                active_removals.entry(id).or_default().insert(*user);
            }
            DomainControlOp::AdmitByGrant { .. } => {
                if let Some(&(user, role)) = valid_admit_roles.get(&id) {
                    member_events
                        .entry(user)
                        .or_default()
                        .push((id, tier, Some(role)));
                }
            }
            DomainControlOp::TransferOwnership { new_owner } => {
                member_events
                    .entry(node.record.author.user)
                    .or_default()
                    .push((id, ControlTier::Owner, Some(Role::Manager)));
                member_events.entry(*new_owner).or_default().push((
                    id,
                    ControlTier::Owner,
                    Some(Role::Owner),
                ));
            }
            DomainControlOp::SetGroupMember {
                group,
                user,
                present,
            } => {
                group_events
                    .entry((*group, *user))
                    .or_default()
                    .push((id, tier, *present));
                touched_groups_by_user
                    .entry(*user)
                    .or_default()
                    .insert(*group);
            }
            DomainControlOp::SetDomainRoot { root_object } => {
                domain_roots.insert(*root_object);
            }
            DomainControlOp::EnableFeature { flags } => {
                if tier == ControlTier::Owner {
                    features = features.union(*flags);
                }
            }
            DomainControlOp::SetDomainMeta { label, app_tag } => {
                label_events.push((id, tier, label.clone()));
                if base.app_tag.is_none()
                    && let Some(tag) = app_tag
                {
                    app_tag_events.push((id, tag.clone()));
                }
            }
            DomainControlOp::SealHistoryChunk {
                seal_root,
                coord,
                frontiers,
            } => {
                let entry = pending_seal_chunks
                    .entry(*seal_root)
                    .or_insert_with(|| (coord.total(), BTreeMap::new()));
                if entry.0 == coord.total() {
                    entry.1.insert(coord.index(), frontiers.as_slice().to_vec());
                }
            }
            DomainControlOp::Genesis { .. }
            | DomainControlOp::AdvanceParentAnchor
            | DomainControlOp::IssueJoinGrant { .. }
            | DomainControlOp::RevokeJoinGrant { .. }
            | DomainControlOp::RotatePhase
            | DomainControlOp::GrantPhaseAccess { .. } => {}
        }

        if let Some(HistorySealV1::Chunked { seal_root, .. }) = &node.record.history_seal {
            pending_seal_chunks.remove(seal_root);
        }
    }

    for (&rem_cid, removed_set) in &active_removals {
        let tier = node_tiers
            .get(&rem_cid)
            .copied()
            .unwrap_or(ControlTier::Manager);
        for &u in removed_set {
            if let Some(gset) = touched_groups_by_user.get(&u) {
                for &g in gset {
                    group_events
                        .entry((g, u))
                        .or_default()
                        .push((rem_cid, tier, false));
                }
            }
        }
    }

    // Reduce members starting from `base.members`.
    let mut members: BTreeMap<UserId, Role> = BTreeMap::new();
    for (&u, &r) in &base.members {
        if u != current_owner {
            let clamped = if r == Role::Owner { Role::Manager } else { r };
            members.insert(u, clamped);
        }
    }
    members.insert(current_owner, Role::Owner);
    for (user, events) in &member_events {
        if *user == current_owner {
            continue;
        }
        let winners = maximal_tier_filtered(&dag, events);
        let mut resolved: Option<Role> = None;
        let mut first = true;
        for &&(_, _, role_opt) in &winners {
            if first {
                resolved = role_opt;
                first = false;
            } else {
                resolved = min_optional_role(resolved, role_opt);
            }
        }
        match resolved {
            Some(r) => {
                let clamped = if r == Role::Owner { Role::Manager } else { r };
                members.insert(*user, clamped);
            }
            None => {
                members.remove(user);
            }
        }
    }

    // Reduce groups starting from `base.raw_group_presence`.
    let mut raw_group_presence = base.raw_group_presence.clone();
    for (&(group, user), events) in &group_events {
        let winners = maximal_tier_filtered(&dag, events);
        let present = !winners.is_empty() && winners.iter().all(|&&(_, _, p)| p);
        if present {
            raw_group_presence.insert((group, user));
        } else {
            raw_group_presence.remove(&(group, user));
        }
    }
    let mut groups: BTreeMap<GroupId, BTreeSet<UserId>> = BTreeMap::new();
    for &(group, user) in &raw_group_presence {
        if members.contains_key(&user) {
            groups.entry(group).or_default().insert(user);
        }
    }

    // Reduce label & write-once app_tag.
    let label = if label_events.is_empty() {
        base.label.clone()
    } else {
        let label_winners = maximal_tier_filtered(&dag, &label_events);
        label_winners
            .iter()
            .min_by_key(|ev| ev.0)
            .and_then(|best| best.2.clone())
    };
    let app_tag = if base.app_tag.is_some() {
        base.app_tag.clone()
    } else {
        let mut minimal_tags: Vec<&(DomainControlId, String)> = app_tag_events
            .iter()
            .filter(|ev| {
                !app_tag_events
                    .iter()
                    .any(|other| dag.is_strict_ancestor(other.0, ev.0))
            })
            .collect();
        minimal_tags.sort_by_key(|ev| ev.0);
        minimal_tags.first().map(|first| first.1.clone())
    };

    // Reduce sealed phases ONLY for `dom.unsealed_non_preempted` and `active_ids`!
    let mut sealed_phases = base.sealed_phases.clone();
    if !active_sealers.is_empty() {
        let min_active: Vec<DomainControlId> = active_sealers
            .iter()
            .copied()
            .filter(|&s| {
                !active_sealers
                    .iter()
                    .any(|&other| dag.is_strict_ancestor(other, s))
            })
            .collect();
        let dom_seal = combine_minimal_sealer_frontiers(nodes, &min_active);
        for &p in &dom.unsealed_non_preempted {
            sealed_phases.insert(p, Arc::clone(&dom_seal));
        }

        for &p in &dag.ordered {
            if preempted_phases.contains(&p) {
                continue;
            }
            let is_sealing_p = nodes.get(&p).is_some_and(|n| n.seals_ancestors);
            let mut applicable_sealers: Vec<DomainControlId> = active_sealers
                .iter()
                .copied()
                .filter(|&s| dag.is_strict_ancestor(p, s))
                .collect();
            if !is_sealing_p {
                let sealing_ancestors: Vec<DomainControlId> = active_sealers
                    .iter()
                    .copied()
                    .filter(|&a| dag.is_strict_ancestor(a, p))
                    .collect();
                if sealing_ancestors.is_empty() {
                    // `p`'s epoch root lies in `past(dom)`, which strictly precedes EVERY active sealer.
                    for &s in &active_sealers {
                        if dag.is_concurrent(p, s) {
                            applicable_sealers.push(s);
                        }
                    }
                } else {
                    let epoch_roots: Vec<DomainControlId> = sealing_ancestors
                        .iter()
                        .copied()
                        .filter(|&a| {
                            !sealing_ancestors
                                .iter()
                                .any(|&other| dag.is_strict_ancestor(a, other))
                        })
                        .collect();
                    for &s in &active_sealers {
                        if dag.is_concurrent(p, s)
                            && epoch_roots.iter().any(|&a| dag.is_strict_ancestor(a, s))
                        {
                            applicable_sealers.push(s);
                        }
                    }
                }
            }
            if applicable_sealers.is_empty() {
                continue;
            }
            let minimal_sealers: Vec<DomainControlId> = applicable_sealers
                .iter()
                .copied()
                .filter(|&s| {
                    !applicable_sealers
                        .iter()
                        .any(|&other| dag.is_strict_ancestor(other, s))
                })
                .collect();
            sealed_phases.insert(p, combine_minimal_sealer_frontiers(nodes, &minimal_sealers));
        }
    }

    Some(EvaluatedCone {
        current_owner,
        owner_epoch: current_owner_epoch,
        features,
        domain_roots,
        members,
        groups,
        raw_group_presence,
        join_grants,
        revoked_grant_ids,
        label,
        app_tag,
        sealed_phases,
        preempted_phases,
        effective_commits,
        pending_seal_chunks,
        effective_removals,
        node_tiers,
        tip_parent_anchors: BTreeSet::new(),
    })
}

impl DomainState {
    pub const fn genesis(&self) -> &DomainGenesisV1 {
        &self.genesis
    }

    pub const fn genesis_id(&self) -> DomainControlId {
        self.genesis_id
    }

    pub const fn tips(&self) -> &BTreeSet<DomainControlId> {
        &self.tips
    }

    /// Returns a canonical bounded parent set covering current DAG tips (up to `MAX_DOMAIN_CONTROL_PARENTS`)
    /// along with the next `depth` (`max(parent.depth) + 1`).
    pub fn next_parents_and_depth(
        &self,
    ) -> (
        BoundedCanonicalSet<DomainControlId, MAX_DOMAIN_CONTROL_PARENTS>,
        u64,
    ) {
        let mut tip_list: Vec<(bool, u64, DomainControlId)> = self
            .tips
            .iter()
            .filter_map(|&id| {
                self.nodes.get(&id).map(|n| {
                    let is_active = !self.head_eval.preempted_phases.contains(&id);
                    (is_active, n.record.depth, id)
                })
            })
            .collect();
        // Prefer active tips with highest depth, then smallest id.
        tip_list.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        tip_list.truncate(MAX_DOMAIN_CONTROL_PARENTS);
        let max_depth = tip_list.iter().map(|(_, d, _)| *d).max().unwrap_or(0);
        let ids: Vec<DomainControlId> = tip_list.into_iter().map(|(_, _, id)| id).collect();
        let parents =
            BoundedCanonicalSet::try_new(ids).unwrap_or_else(|_| BoundedCanonicalSet::empty());
        (parents, max_depth.saturating_add(1))
    }

    /// Canonical primary tip of the control DAG: prefers non-preempted, non-sealed tips with
    /// highest `(owner_epoch, depth)`, tie-breaking by smallest `DomainControlId`.
    pub fn head(&self) -> DomainControlId {
        let mut best: Option<(bool, u64, u64, DomainControlId)> = None;
        for &cid in &self.tips {
            if let Some(node) = self.nodes.get(&cid) {
                let active = !self.head_eval.preempted_phases.contains(&cid)
                    && !self.head_eval.sealed_phases.contains_key(&cid);
                let cand = (active, node.record.owner_epoch, node.record.depth, cid);
                let better = match best {
                    None => true,
                    Some(cur) => {
                        (cand.0, cand.1, cand.2) > (cur.0, cur.1, cur.2)
                            || ((cand.0, cand.1, cand.2) == (cur.0, cur.1, cur.2) && cand.3 < cur.3)
                    }
                };
                if better {
                    best = Some(cand);
                }
            }
        }
        best.map_or(self.genesis_id, |(_, _, _, id)| id)
    }

    pub const fn owner_epoch(&self) -> u64 {
        self.head_eval.owner_epoch
    }

    pub const fn current_owner(&self) -> UserId {
        self.head_eval.current_owner
    }

    pub const fn features(&self) -> DomainFeatureFlags {
        self.head_eval.features
    }

    pub fn locked_parent_anchor(&self) -> Option<DomainControlId> {
        if !self.genesis.is_managed_child() {
            return None;
        }
        self.nodes
            .get(&self.head())
            .and_then(|n| n.record.parent_control_anchor)
            .or_else(|| self.genesis.parent_control_anchor())
    }

    pub const fn domain_roots(&self) -> &BTreeSet<ObjectId> {
        &self.head_eval.domain_roots
    }

    pub const fn members(&self) -> &BTreeMap<UserId, Role> {
        &self.head_eval.members
    }

    pub const fn groups(&self) -> &BTreeMap<GroupId, BTreeSet<UserId>> {
        &self.head_eval.groups
    }

    pub const fn join_grants(&self) -> &BTreeMap<InvitationId, JoinGrantState> {
        &self.head_eval.join_grants
    }

    pub fn label(&self) -> Option<&str> {
        self.head_eval.label.as_deref()
    }

    pub fn app_tag(&self) -> Option<&str> {
        self.head_eval.app_tag.as_deref()
    }

    pub const fn sealed_phases(&self) -> &BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>> {
        &self.head_eval.sealed_phases
    }

    /// Returns the effective non-zero `phase_secret_commit` for `phase`, or `None` if `phase`
    /// is unknown or preempted. Every admitted non-preempted phase is guaranteed to resolve to a
    /// non-zero commitment.
    pub fn effective_phase_secret_commit(&self, phase: DomainControlId) -> Option<ContentHash> {
        if !self.nodes.contains_key(&phase) || self.head_eval.preempted_phases.contains(&phase) {
            return None;
        }
        self.head_eval.effective_commits.get(&phase).copied()
    }

    /// Returns the unique active unsealed epoch commitment in the causal past of `parents`, or
    /// `None` if zero or multiple divergent unsealed epochs exist (requiring an explicit `Rotate`).
    pub fn unsealed_epoch_commit(
        &self,
        parents: &[DomainControlId],
        parent_domain: Option<&DomainState>,
    ) -> Option<ContentHash> {
        let is_head =
            parents.len() == self.tips.len() && parents.iter().all(|p| self.tips.contains(p));
        let owned;
        let eval = if is_head {
            if !self.managed_child_parent_ok(parent_domain) {
                return None;
            }
            &self.head_eval
        } else {
            owned = self.eval_at_seeds(parents.iter().copied(), parent_domain)?;
            &owned
        };
        let commits = unsealed_active_commits(&self.nodes, eval);
        (commits.len() == 1)
            .then(|| commits.into_iter().next())
            .flatten()
    }

    /// Returns `true` iff `parents` spans multiple divergent unsealed key epochs (or zero unsealed
    /// epochs), meaning a continuation merging `parents` MUST rotate keys instead of inheriting.
    pub fn has_divergent_unsealed_epochs(
        &self,
        parents: &[DomainControlId],
        parent_domain: Option<&DomainState>,
    ) -> bool {
        self.unsealed_epoch_commit(parents, parent_domain).is_none()
    }

    pub const fn preempted_phases(&self) -> &BTreeSet<DomainControlId> {
        &self.head_eval.preempted_phases
    }

    pub fn is_phase_preempted(&self, cid: DomainControlId) -> bool {
        self.head_eval.preempted_phases.contains(&cid)
    }

    pub fn control_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn has_control(&self, cid: DomainControlId) -> bool {
        self.nodes.contains_key(&cid)
    }

    pub fn depth_of(&self, cid: DomainControlId) -> Option<u64> {
        self.nodes.get(&cid).map(|n| n.record.depth)
    }

    pub fn control_record_by_id(&self, cid: DomainControlId) -> Option<&DomainControlRecordV1> {
        self.nodes.get(&cid).map(|n| n.record.as_ref())
    }

    /// Returns all admitted control records in deterministic topological `(depth, cid)` order.
    pub fn control_records_topo(&self) -> Vec<&DomainControlRecordV1> {
        let mut entries: Vec<(u64, DomainControlId, &DomainControlRecordV1)> = self
            .nodes
            .values()
            .map(|n| (n.record.depth, n.id, n.record.as_ref()))
            .collect();
        entries.sort_by_key(|(d, id, _)| (*d, *id));
        entries.into_iter().map(|(_, _, r)| r).collect()
    }

    pub fn control_ids_topo(&self) -> Vec<DomainControlId> {
        let mut entries: Vec<(u64, DomainControlId)> = self
            .nodes
            .values()
            .map(|n| (n.record.depth, n.id))
            .collect();
        entries.sort_unstable();
        entries.into_iter().map(|(_, id)| id).collect()
    }

    pub fn is_ancestor_or_eq(
        &self,
        ancestor: DomainControlId,
        descendant: DomainControlId,
    ) -> bool {
        if ancestor == descendant {
            return self.nodes.contains_key(&ancestor);
        }
        if !self.nodes.contains_key(&ancestor) || !self.nodes.contains_key(&descendant) {
            return false;
        }
        let anc_seg = self.dominator_cache.segment_of.get(&ancestor).copied();
        let desc_seg = self.dominator_cache.segment_of.get(&descendant).copied();
        if let (Some(a_seg), Some(d_seg)) = (anc_seg, desc_seg) {
            if a_seg < d_seg {
                return true;
            }
            if a_seg > d_seg {
                return false;
            }
        }
        let anc_depth = self.nodes.get(&ancestor).map_or(0, |n| n.record.depth);
        if let Some(end_d) = self.linear_prefix_end_depth
            && anc_depth <= end_d
        {
            let desc_depth = self.nodes.get(&descendant).map_or(0, |n| n.record.depth);
            return anc_depth <= desc_depth;
        }
        let mut visited = BTreeSet::new();
        let mut stack = vec![descendant];
        while let Some(cur) = stack.pop() {
            if cur == ancestor {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            if let Some(node) = self.nodes.get(&cur)
                && node.record.depth > anc_depth
            {
                for &p in node.record.parents.iter() {
                    if let Some(a_seg) = anc_seg
                        && self
                            .dominator_cache
                            .segment_of
                            .get(&p)
                            .is_some_and(|&p_seg| p_seg < a_seg)
                    {
                        continue;
                    }
                    if !visited.contains(&p) {
                        stack.push(p);
                    }
                }
            }
        }
        false
    }

    /// Returns the set of currently unsealed, non-preempted phases in the causal past of `parents`.
    pub fn unsealed_ancestor_phases(
        &self,
        parents: &[DomainControlId],
    ) -> BTreeSet<DomainControlId> {
        let past = collect_past(&self.nodes, parents.iter().copied());
        past.into_iter()
            .filter(|cid| {
                !self.head_eval.sealed_phases.contains_key(cid)
                    && !self.head_eval.preempted_phases.contains(cid)
            })
            .collect()
    }

    pub fn all_historical_members(&self) -> impl Iterator<Item = UserId> + '_ {
        self.ever_members.iter().copied()
    }

    pub fn was_user_ever_member(&self, user: UserId) -> bool {
        self.ever_members.contains(&user)
    }

    pub fn parent_anchor_at(&self, cid: DomainControlId) -> Option<Option<DomainControlId>> {
        self.nodes.get(&cid).map(|n| n.record.parent_control_anchor)
    }

    pub fn epoch_at(&self, cid: DomainControlId) -> Option<u64> {
        self.nodes.get(&cid).map(|n| n.record.owner_epoch)
    }

    fn managed_child_parent_ok(&self, parent: Option<&DomainState>) -> bool {
        if !self.genesis.is_managed_child() {
            return true;
        }
        parent.is_some_and(|p| {
            self.genesis.parent_domain() == Some(p.genesis.domain) && !p.genesis.is_managed_child()
        })
    }

    fn eval_at_seeds(
        &self,
        seeds: impl IntoIterator<Item = DomainControlId>,
        parent: Option<&DomainState>,
    ) -> Option<EvaluatedCone> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        let seed_vec: Vec<DomainControlId> = seeds.into_iter().collect();
        if seed_vec.is_empty() || !seed_vec.iter().all(|id| self.nodes.contains_key(id)) {
            return None;
        }
        let cone = collect_past(&self.nodes, seed_vec);
        evaluate_cone(&self.genesis, self.genesis_id, &self.nodes, &cone, parent)
    }

    fn clamp_linear_prefix(&mut self, max_depth: Option<u64>) {
        let Some(cur_end) = self.linear_prefix_end_depth else {
            return;
        };
        match max_depth {
            None => {
                self.linear_prefix_end_depth = None;
                self.linear_owner_history.clear();
                self.linear_user_role_history.clear();
            }
            Some(new_max) if new_max < cur_end => {
                self.linear_prefix_end_depth = Some(new_max);
                self.linear_owner_history.retain(|&(d, _, _)| d <= new_max);
                self.linear_user_role_history
                    .retain(|_, hist| hist.retain_up_to(new_max));
            }
            Some(_) => {}
        }
    }

    fn linear_owner_at_depth(&self, depth: u64) -> Option<(u64, UserId)> {
        let end_d = self.linear_prefix_end_depth?;
        if depth > end_d {
            return None;
        }
        let pos = self
            .linear_owner_history
            .partition_point(|&(d, _, _)| d <= depth);
        let &(_, epoch, owner) = self.linear_owner_history.get(pos.checked_sub(1)?)?;
        Some((epoch, owner))
    }

    fn linear_member_role_at_depth(&self, depth: u64, user: UserId) -> Option<Option<Role>> {
        let (_, owner_at_d) = self.linear_owner_at_depth(depth)?;
        if user == owner_at_d {
            return Some(Some(Role::Owner));
        }
        let resolved = self
            .linear_user_role_history
            .get(&user)
            .and_then(|hist| hist.role_at_or_before(depth))
            .flatten()
            .map(|r| if r == Role::Owner { Role::Manager } else { r });
        Some(resolved)
    }

    /// Sovereign `Owner` of this domain at causal control node `cid`.
    /// Fails closed (`None`) for `ManagedChild` domains when `parent` is absent or mismatched.
    pub fn owner_at(&self, cid: DomainControlId, parent: Option<&DomainState>) -> Option<UserId> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        if !self.genesis.is_managed_child() && self.tips.len() == 1 && self.tips.contains(&cid) {
            return Some(self.head_eval.current_owner);
        }
        if let Some(node) = self.nodes.get(&cid)
            && let Some((_, owner)) = self.linear_owner_at_depth(node.record.depth)
        {
            return Some(owner);
        }
        self.eval_at_seeds([cid], parent).map(|e| e.current_owner)
    }

    /// Sovereign `Owner` of this domain at the causal union of `anchors`.
    /// Fails closed (`None`) for `ManagedChild` domains when `parent` is absent or mismatched.
    pub fn owner_at_anchors(
        &self,
        anchors: &BTreeSet<DomainControlId>,
        parent: Option<&DomainState>,
    ) -> Option<UserId> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        if !self.genesis.is_managed_child() && anchors == &self.tips {
            return Some(self.head_eval.current_owner);
        }
        if self.linear_prefix_end_depth.is_some()
            && let Some(max_depth) = anchors
                .iter()
                .map(|a| self.nodes.get(a).map(|n| n.record.depth))
                .collect::<Option<Vec<_>>>()
                .and_then(|ds| ds.into_iter().max())
            && let Some((_, owner)) = self.linear_owner_at_depth(max_depth)
        {
            return Some(owner);
        }
        self.eval_at_seeds(anchors.iter().copied(), parent)
            .map(|e| e.current_owner)
    }

    /// Sovereign `owner_epoch` of this domain at causal control node `cid`.
    /// Fails closed (`None`) for `ManagedChild` domains when `parent` is absent or mismatched.
    pub fn owner_epoch_at(
        &self,
        cid: DomainControlId,
        parent: Option<&DomainState>,
    ) -> Option<u64> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        if !self.genesis.is_managed_child() && self.tips.len() == 1 && self.tips.contains(&cid) {
            return Some(self.head_eval.owner_epoch);
        }
        if let Some(node) = self.nodes.get(&cid)
            && let Some((epoch, _)) = self.linear_owner_at_depth(node.record.depth)
        {
            return Some(epoch);
        }
        self.eval_at_seeds([cid], parent).map(|e| e.owner_epoch)
    }

    /// Sovereign `owner_epoch` of this domain at the causal union of `anchors`.
    /// Fails closed (`None`) for `ManagedChild` domains when `parent` is absent or mismatched.
    pub fn owner_epoch_at_anchors(
        &self,
        anchors: &BTreeSet<DomainControlId>,
        parent: Option<&DomainState>,
    ) -> Option<u64> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        if !self.genesis.is_managed_child() && anchors == &self.tips {
            return Some(self.head_eval.owner_epoch);
        }
        if self.linear_prefix_end_depth.is_some()
            && let Some(max_depth) = anchors
                .iter()
                .map(|a| self.nodes.get(a).map(|n| n.record.depth))
                .collect::<Option<Vec<_>>>()
                .and_then(|ds| ds.into_iter().max())
            && let Some((epoch, _)) = self.linear_owner_at_depth(max_depth)
        {
            return Some(epoch);
        }
        self.eval_at_seeds(anchors.iter().copied(), parent)
            .map(|e| e.owner_epoch)
    }

    /// Local member role at causal control node `cid`.
    /// Fails closed (`None`) for `ManagedChild` domains when `parent` is absent or mismatched.
    pub fn member_role_at(
        &self,
        cid: DomainControlId,
        user: UserId,
        parent: Option<&DomainState>,
    ) -> Option<Role> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        if !self.genesis.is_managed_child() && self.tips.len() == 1 && self.tips.contains(&cid) {
            return self.head_eval.members.get(&user).copied();
        }
        if let Some(node) = self.nodes.get(&cid)
            && let Some(role_opt) = self.linear_member_role_at_depth(node.record.depth, user)
        {
            return role_opt;
        }
        self.eval_at_seeds([cid], parent)?
            .members
            .get(&user)
            .copied()
    }

    pub fn member_role_at_anchors(
        &self,
        anchors: &BTreeSet<DomainControlId>,
        user: UserId,
        parent: Option<&DomainState>,
    ) -> Option<Role> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        if !self.genesis.is_managed_child() && anchors == &self.tips {
            return self.head_eval.members.get(&user).copied();
        }
        if self.linear_prefix_end_depth.is_some()
            && let Some(max_depth) = anchors
                .iter()
                .map(|a| self.nodes.get(a).map(|n| n.record.depth))
                .collect::<Option<Vec<_>>>()
                .and_then(|ds| ds.into_iter().max())
            && let Some(role_opt) = self.linear_member_role_at_depth(max_depth, user)
        {
            return role_opt;
        }
        self.eval_at_seeds(anchors.iter().copied(), parent)?
            .members
            .get(&user)
            .copied()
    }

    /// Evaluates whether `user` belongs to `group` at causal control node `cid`.
    /// Fails closed (`false`) for `ManagedChild` domains when `parent` is absent or mismatched.
    pub fn is_user_in_group_at(
        &self,
        cid: DomainControlId,
        group: GroupId,
        user: UserId,
        parent: Option<&DomainState>,
    ) -> bool {
        if !self.managed_child_parent_ok(parent) {
            return false;
        }
        if !self.genesis.is_managed_child() && self.tips.len() == 1 && self.tips.contains(&cid) {
            return self
                .head_eval
                .groups
                .get(&group)
                .is_some_and(|m| m.contains(&user));
        }
        self.eval_at_seeds([cid], parent)
            .and_then(|e| e.groups.get(&group).map(|m| m.contains(&user)))
            .unwrap_or(false)
    }

    /// Evaluates current live effective role (`LocalAuth(head) ∩ LiveParentAuth(head)` for
    /// `ManagedChild`, immediately reflecting parent revocations & ownership transfers).
    pub fn effective_role(&self, user: UserId, parent: Option<&DomainState>) -> Option<Role> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        let local_role = *self.head_eval.members.get(&user)?;
        if !self.genesis.is_managed_child() {
            return Some(local_role);
        }
        let parent_state = parent?;
        let parent_role = *parent_state.head_eval.members.get(&user)?;
        if user != parent_state.current_owner() {
            let locked_past = collect_past(
                &parent_state.nodes,
                self.head_eval.tip_parent_anchors.iter().copied(),
            );
            for (&rem_cid, rem_users) in &parent_state.head_eval.effective_removals {
                if !locked_past.contains(&rem_cid) && rem_users.contains(&user) {
                    return None;
                }
            }
        }
        Some(local_role.intersect(parent_role))
    }

    /// Evaluates `EffectiveAuth(child) = LocalAuth(child) ∩ EffectiveAuth(parent)` strictly
    /// at the historical `policy_phase` and its locked `parent_control_anchor`.
    pub fn effective_role_at_phase(
        &self,
        user: UserId,
        phase: DomainControlId,
        parent: Option<&DomainState>,
    ) -> Option<Role> {
        if !self.managed_child_parent_ok(parent) {
            return None;
        }
        let node = self.nodes.get(&phase)?;
        if self.head_eval.preempted_phases.contains(&phase) {
            return None;
        }
        let local_role = if !self.genesis.is_managed_child()
            && self.tips.len() == 1
            && self.tips.contains(&phase)
        {
            *self.head_eval.members.get(&user)?
        } else if parent.is_none()
            && let Some(role_opt) = self.linear_member_role_at_depth(node.record.depth, user)
        {
            role_opt?
        } else {
            let eval = self.eval_at_seeds([phase], parent)?;
            if eval.preempted_phases.contains(&phase) {
                return None;
            }
            *eval.members.get(&user)?
        };
        match (parent, node.record.parent_control_anchor) {
            (Some(parent_state), Some(anchor)) => {
                let parent_role = parent_state.member_role_at(anchor, user, None)?;
                Some(local_role.intersect(parent_role))
            }
            (None, None) => Some(local_role),
            _ => None,
        }
    }

    /// Checks whether `user` was revoked in any non-preempted node in `past(new_anchor) \ past(old_anchors)`
    /// or is absent at `new_anchor`. Returns `Ok(true)` iff continuously a member across the interval.
    pub fn is_continuously_member_across_anchors(
        &self,
        user: UserId,
        old_anchors: &BTreeSet<DomainControlId>,
        new_anchor: DomainControlId,
    ) -> Result<bool, KernelError> {
        if self.genesis.is_managed_child() {
            return Err(KernelError::ParentDomainInvalid);
        }
        if !self.nodes.contains_key(&new_anchor)
            || !old_anchors.iter().all(|a| self.nodes.contains_key(a))
        {
            return Err(KernelError::MissingParentControlAnchor);
        }
        for &old in old_anchors {
            if !self.is_ancestor_or_eq(old, new_anchor) {
                return Err(KernelError::ParentDomainInvalid);
            }
        }
        let new_cone = collect_past(&self.nodes, [new_anchor]);
        let old_cone = collect_past(&self.nodes, old_anchors.iter().copied());
        let new_eval = evaluate_cone(&self.genesis, self.genesis_id, &self.nodes, &new_cone, None)
            .ok_or(KernelError::ParentDomainInvalid)?;
        if !new_eval.members.contains_key(&user) {
            return Ok(false);
        }
        for (&rem_cid, rem_users) in &new_eval.effective_removals {
            if !old_cone.contains(&rem_cid) && rem_users.contains(&user) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns current child members stripped by advancing parent anchor from current tip anchors
    /// to `new_anchor` (catches both direct removal and revoke-then-reinvite across the DAG interval).
    pub fn users_stripped_by_parent_anchor(
        &self,
        parent: &DomainState,
        new_anchor: DomainControlId,
    ) -> Result<BTreeSet<UserId>, KernelError> {
        if !self.genesis.is_managed_child() {
            return Ok(BTreeSet::new());
        }
        self.users_stripped_from_anchors(
            parent,
            &self.head_eval.tip_parent_anchors,
            new_anchor,
            &self.head_eval.members,
        )
    }

    fn parent_anchor_cascade_from_anchors(
        &self,
        parent: &DomainState,
        old_anchors: &BTreeSet<DomainControlId>,
        new_anchor: DomainControlId,
        candidate_members: &BTreeMap<UserId, Role>,
    ) -> Result<(BTreeSet<UserId>, BTreeSet<UserId>), KernelError> {
        let mut stripped = BTreeSet::new();
        let mut demoted_managers = BTreeSet::new();
        if !parent.nodes.contains_key(&new_anchor)
            || !old_anchors.iter().all(|a| parent.nodes.contains_key(a))
        {
            return Err(KernelError::MissingParentControlAnchor);
        }
        for &old in old_anchors {
            if !parent.is_ancestor_or_eq(old, new_anchor) {
                return Err(KernelError::ParentDomainInvalid);
            }
        }
        let new_cone = collect_past(&parent.nodes, [new_anchor]);
        let old_cone = collect_past(&parent.nodes, old_anchors.iter().copied());
        let new_eval = evaluate_cone(
            &parent.genesis,
            parent.genesis_id,
            &parent.nodes,
            &new_cone,
            None,
        )
        .ok_or(KernelError::ParentDomainInvalid)?;
        let new_parent_owner = new_eval.current_owner;
        for (&u, &local_role) in candidate_members {
            if u == new_parent_owner {
                continue;
            }
            if !new_eval.members.contains_key(&u) {
                stripped.insert(u);
                continue;
            }
            for (&rem_cid, rem_users) in &new_eval.effective_removals {
                if !old_cone.contains(&rem_cid) && rem_users.contains(&u) {
                    stripped.insert(u);
                    break;
                }
            }
            if stripped.contains(&u) || local_role != Role::Manager {
                continue;
            }
            let dropped_below_manager = new_eval
                .members
                .get(&u)
                .is_none_or(|r| !r.is_manager_or_owner())
                || new_cone.iter().any(|cid| {
                    !old_cone.contains(cid)
                        && !new_eval.preempted_phases.contains(cid)
                        && parent.nodes.get(cid).is_some_and(|n| {
                            matches!(
                                n.record.op,
                                DomainControlOp::SetMemberRole { user, role }
                                    if user == u && role != GrantableRole::Manager
                            )
                        })
                });
            if dropped_below_manager {
                demoted_managers.insert(u);
            }
        }
        Ok((stripped, demoted_managers))
    }

    fn users_stripped_from_anchors(
        &self,
        parent: &DomainState,
        old_anchors: &BTreeSet<DomainControlId>,
        new_anchor: DomainControlId,
        candidate_members: &BTreeMap<UserId, Role>,
    ) -> Result<BTreeSet<UserId>, KernelError> {
        let (stripped, _) = self.parent_anchor_cascade_from_anchors(
            parent,
            old_anchors,
            new_anchor,
            candidate_members,
        )?;
        Ok(stripped)
    }

    /// True if advancing parent anchor to `new_anchor` observes any child `Manager` demoted below
    /// `Manager` in `parent` (so callers attach a `HistorySeal` on the anchor advancement).
    pub fn has_parent_manager_demotion_at(
        &self,
        parent: &DomainState,
        new_anchor: DomainControlId,
    ) -> bool {
        if !self.genesis.is_managed_child() {
            return false;
        }
        self.parent_anchor_cascade_from_anchors(
            parent,
            &self.head_eval.tip_parent_anchors,
            new_anchor,
            &self.head_eval.members,
        )
        .is_ok_and(|(_, demoted)| !demoted.is_empty())
    }

    /// True if local node observed parent revoking ANY current child member after this child's
    /// locked parent anchors (fail-closed pre-rotation barrier: returns `true` when a
    /// `ManagedChild` has no valid parent state loaded!).
    pub fn has_unrotated_parent_revocation(&self, parent: Option<&DomainState>) -> bool {
        if !self.genesis.is_managed_child() {
            return false;
        }
        let Some(parent_state) = parent else {
            return true;
        };
        if self.genesis.parent_domain() != Some(parent_state.genesis.domain)
            || parent_state.genesis.is_managed_child()
        {
            return true;
        }
        if !self
            .head_eval
            .tip_parent_anchors
            .iter()
            .all(|a| parent_state.nodes.contains_key(a))
        {
            return true;
        }
        let locked_past = collect_past(
            &parent_state.nodes,
            self.head_eval.tip_parent_anchors.iter().copied(),
        );
        let parent_owner = parent_state.current_owner();
        for &u in self.head_eval.members.keys() {
            if u == parent_owner {
                continue;
            }
            if !parent_state.head_eval.members.contains_key(&u) {
                return true;
            }
            for (&rem_cid, rem_users) in &parent_state.head_eval.effective_removals {
                if !locked_past.contains(&rem_cid) && rem_users.contains(&u) {
                    return true;
                }
            }
        }
        false
    }

    pub fn from_genesis(
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<Self, KernelError> {
        Self::from_genesis_with_replay(record, users, parent, false)
    }

    pub fn from_genesis_with_replay(
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<Self, KernelError> {
        record.verify_signature()?;
        let cid = record.control_id();
        Self::from_genesis_verified_mode(record, cid, users, parent, replay_prefix)
    }

    #[cfg(test)]
    pub(crate) fn from_genesis_verified(
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<Self, KernelError> {
        Self::from_genesis_verified_mode(record, cid, users, parent, false)
    }

    fn from_genesis_verified_mode(
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<Self, KernelError> {
        record
            .validate_local_structure()
            .map_err(|_| KernelError::InvalidControlChain)?;
        let user_state = users
            .get(&record.author.user)
            .ok_or(KernelError::UnknownUser)?;
        let author_device_ok = if replay_prefix {
            user_state.was_device_ever_authorized(record.author.device)
        } else {
            user_state.is_device_active(record.author.device)
        };
        if !author_device_ok {
            return Err(KernelError::DeviceRetired);
        }
        let DomainControlOp::Genesis {
            spec,
            initial_members,
        } = &record.op
        else {
            return Err(KernelError::InvalidControlChain);
        };
        if spec.domain != record.domain
            || spec.founder != record.author.user
            || initial_members.len() > MAX_INITIAL_MEMBERS
            || initial_members.contains_key(&spec.founder)
            || record.parent_control_anchor != spec.parent_control_anchor()
        {
            return Err(KernelError::InvalidControlChain);
        }

        // Enforce single-level managed topology & private-channel creation privileges.
        let mut members = BTreeMap::new();
        let sovereign_owner = match (spec.topology, parent) {
            (DomainTopology::Root, None) => {
                members.insert(spec.founder, Role::Owner);
                for (&u, &r) in initial_members {
                    members.insert(u, r.as_role());
                }
                spec.founder
            }
            (
                DomainTopology::ManagedChild {
                    parent_domain,
                    parent_control_anchor,
                },
                Some(parent_state),
            ) => {
                if parent_domain == spec.domain
                    || parent_state.genesis.domain != parent_domain
                    || parent_state.genesis.is_managed_child()
                {
                    return Err(KernelError::ParentDomainInvalid);
                }
                if !parent_state.has_control(parent_control_anchor) {
                    return Err(KernelError::MissingParentControlAnchor);
                }
                let Some(founder_parent_role) =
                    parent_state.member_role_at(parent_control_anchor, spec.founder, None)
                else {
                    return Err(KernelError::Unauthorized);
                };
                // Only parent Owner or Manager may create a ManagedChild private channel!
                if !founder_parent_role.is_manager_or_owner() {
                    return Err(KernelError::Unauthorized);
                }
                let parent_owner = parent_state
                    .owner_at(parent_control_anchor, None)
                    .ok_or(KernelError::MissingParentControlAnchor)?;
                members.insert(parent_owner, Role::Owner);
                if spec.founder != parent_owner {
                    members.insert(spec.founder, Role::Manager);
                }
                for (&u, &r) in initial_members {
                    if u == parent_owner {
                        return Err(KernelError::Unauthorized);
                    }
                    if parent_state
                        .member_role_at(parent_control_anchor, u, None)
                        .is_none()
                    {
                        return Err(KernelError::Unauthorized);
                    }
                    // Enforce strict subordination for Manager-created channels.
                    if !can_manage_role_transition(founder_parent_role, None, Some(r.as_role())) {
                        return Err(KernelError::Unauthorized);
                    }
                    members.insert(u, r.as_role());
                }
                parent_owner
            }
            (DomainTopology::ManagedChild { .. }, None) => {
                return Err(KernelError::MissingParentControlAnchor);
            }
            (DomainTopology::Root, Some(_)) => return Err(KernelError::ParentDomainInvalid),
        };

        let KeyEpochTransition::Establish {
            commit,
            distribution,
        } = &record.key_epoch
        else {
            return Err(KernelError::InvalidControlChain);
        };
        let genesis_commit = *commit;
        let post_members: BTreeSet<UserId> = members.keys().copied().collect();
        if let Some(kd) = distribution.as_deref() {
            let ctx = RotationContext {
                domain: record.domain,
                parents_digest: record.parents_digest(),
                owner_epoch: 0,
                requires_rotation: true,
                invalidates_admin_state: false,
                owner: sovereign_owner,
                post_members: post_members.clone(),
                revoked_users: BTreeSet::new(),
                added_users: post_members.clone(),
            };
            validate_key_distribution_payload(&ctx, genesis_commit, kd, users, replay_prefix)?;
        }

        let genesis = spec.clone();
        let node = DagNode {
            id: cid,
            record: Arc::new(record),
            parent_anchor_cascade: None,
            resolved_seal: None,
            seals_ancestors: false,
            admitted_effective_commit: genesis_commit,
        };
        let mut nodes = BTreeMap::new();
        nodes.insert(cid, node);
        let tips = BTreeSet::from([cid]);
        let cone = BTreeSet::from([cid]);
        let head_eval = evaluate_cone(&genesis, cid, &nodes, &cone, parent)
            .ok_or(KernelError::MissingParentControlAnchor)?;
        let ever_members = post_members;

        let linear_prefix_end_depth = (!genesis.is_managed_child()).then_some(0);
        let linear_owner_history = if linear_prefix_end_depth.is_some() {
            vec![(0, 0, genesis.founder)]
        } else {
            Vec::new()
        };
        let mut linear_user_role_history: BTreeMap<UserId, LinearRoleHistory> = BTreeMap::new();
        if linear_prefix_end_depth.is_some() {
            for (&u, &r) in &head_eval.members {
                if u != genesis.founder {
                    linear_user_role_history.insert(u, LinearRoleHistory::Single(0, Some(r)));
                }
            }
        }
        let dominator_cache =
            DominatorCache::from_genesis(cid, genesis.is_managed_child(), &head_eval);

        Ok(Self {
            genesis,
            genesis_id: cid,
            nodes,
            tips,
            head_eval,
            ever_members,
            ever_group_touched_users: BTreeSet::new(),
            linear_prefix_end_depth,
            linear_owner_history,
            linear_user_role_history,
            dominator_cache,
        })
    }

    pub fn apply_control(
        &mut self,
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
    ) -> Result<ControlApplyDelta, KernelError> {
        self.apply_control_mode(record, users, parent, false)
    }

    pub fn apply_control_mode(
        &mut self,
        record: DomainControlRecordV1,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<ControlApplyDelta, KernelError> {
        let cid = record.control_id();
        if self.nodes.contains_key(&cid) {
            return Ok(self.idempotent_delta(cid));
        }
        record.verify_signature()?;
        self.apply_control_verified_mode(record, cid, users, parent, replay_prefix)
    }

    #[cfg(test)]
    pub(crate) fn apply_control_verified(
        &mut self,
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<ControlApplyDelta, KernelError> {
        self.apply_control_verified_mode(record, cid, users, parent, replay_prefix)
    }

    fn idempotent_delta(&self, cid: DomainControlId) -> ControlApplyDelta {
        let parents_digest = self
            .nodes
            .get(&cid)
            .map_or_else(|| derive_parents_digest(&[]), |n| n.record.parents_digest());
        ControlApplyDelta {
            control_id: cid,
            newly_invalidated_phases: Vec::new(),
            updated_sealed_phases: BTreeMap::new(),
            rotation_context: RotationContext {
                domain: self.genesis.domain,
                parents_digest,
                owner_epoch: self.head_eval.owner_epoch,
                requires_rotation: false,
                invalidates_admin_state: false,
                owner: self.head_eval.current_owner,
                post_members: BTreeSet::new(),
                revoked_users: BTreeSet::new(),
                added_users: BTreeSet::new(),
            },
        }
    }

    fn resolve_history_seal_against_cone(
        pending_chunks: &BTreeMap<
            ContentHash,
            (SealChunkCount, BTreeMap<u32, Vec<ObjectFrontierTipV1>>),
        >,
        record_seal: Option<&HistorySealV1>,
    ) -> Result<PhaseFrontierSeal, KernelError> {
        let Some(seal) = record_seal else {
            return Ok(PhaseFrontierSeal::empty());
        };
        match seal {
            HistorySealV1::Inline(set) => Ok(PhaseFrontierSeal::from_tips(set.iter().copied())),
            HistorySealV1::Chunked {
                seal_root,
                total_chunks,
            } => {
                let Some((staged_total, map)) = pending_chunks.get(seal_root) else {
                    return Err(KernelError::InvalidControlChain);
                };
                if *staged_total != *total_chunks {
                    return Err(KernelError::InvalidControlChain);
                }
                let total = total_chunks.get();
                let cap = usize::try_from(total).unwrap_or(0);
                let mut ordered_chunks = Vec::with_capacity(cap);
                for idx in 0..total {
                    let Some(c) = map.get(&idx) else {
                        return Err(KernelError::InvalidControlChain);
                    };
                    ordered_chunks.push(c.clone());
                }
                if derive_history_seal_root(&ordered_chunks) != *seal_root {
                    return Err(KernelError::InvalidControlChain);
                }
                let mut all_tips = Vec::new();
                for chunk in ordered_chunks {
                    all_tips.extend(chunk);
                }
                Ok(PhaseFrontierSeal::from_tips(all_tips))
            }
        }
    }

    fn apply_control_verified_mode(
        &mut self,
        record: DomainControlRecordV1,
        cid: DomainControlId,
        users: &BTreeMap<UserId, UserControlState>,
        parent: Option<&DomainState>,
        replay_prefix: bool,
    ) -> Result<ControlApplyDelta, KernelError> {
        if self.nodes.contains_key(&cid) {
            return Ok(self.idempotent_delta(cid));
        }
        record
            .validate_local_structure()
            .map_err(|_| KernelError::InvalidControlChain)?;
        if record.domain != self.genesis.domain {
            return Err(KernelError::InvalidControlChain);
        }
        if matches!(record.op, DomainControlOp::Genesis { .. }) {
            return Err(KernelError::InvalidControlChain);
        }

        // Verify all declared causal parents exist and depth == max(parent.depth) + 1.
        let mut max_parent_depth = 0u64;
        for &p in record.parents.iter() {
            let Some(pnode) = self.nodes.get(&p) else {
                return Err(KernelError::InvalidControlChain);
            };
            max_parent_depth = max_parent_depth.max(pnode.record.depth);
        }
        let expected_depth = max_parent_depth
            .checked_add(1)
            .ok_or(KernelError::InvalidControlChain)?;
        if record.depth != expected_depth {
            return Err(KernelError::InvalidControlChain);
        }

        // Verify author's device authorization.
        let user_state = users
            .get(&record.author.user)
            .ok_or(KernelError::UnknownUser)?;
        let author_device_ok = if replay_prefix {
            user_state.was_device_ever_authorized(record.author.device)
        } else {
            user_state.is_device_active(record.author.device)
        };
        if !author_device_ok {
            return Err(KernelError::DeviceRetired);
        }

        // Evaluate exact causal past of `record` (fast-path: if `record.parents == self.tips`,
        // `head_eval` IS already the exact causal past!).
        if self.genesis.is_managed_child() && !self.managed_child_parent_ok(parent) {
            return Err(KernelError::MissingParentControlAnchor);
        }
        let is_head_continuation = record.parents.len() == self.tips.len()
            && record.parents.iter().all(|p| self.tips.contains(p));
        let owned_base;
        let base: &EvaluatedCone = if is_head_continuation {
            &self.head_eval
        } else {
            let past_cone = collect_past(&self.nodes, record.parents.iter().copied());
            owned_base = evaluate_cone(
                &self.genesis,
                self.genesis_id,
                &self.nodes,
                &past_cone,
                parent,
            )
            .ok_or(KernelError::MissingParentControlAnchor)?;
            &owned_base
        };

        // Check parent anchor monotonicity & cascaded stripping/demotion for ManagedChild.
        let mut stripped_by_parent_anchor = BTreeSet::new();
        let mut demoted_managers_by_parent_anchor = BTreeSet::new();
        let next_owner_after_anchor: UserId;
        let expected_owner_epoch: u64;
        if self.genesis.is_managed_child() {
            if matches!(record.op, DomainControlOp::TransferOwnership { .. }) {
                return Err(KernelError::ParentDomainInvalid);
            }
            let Some(new_anchor) = record.parent_control_anchor else {
                return Err(KernelError::ParentDomainInvalid);
            };
            let Some(parent_state) = parent else {
                return Err(KernelError::MissingParentControlAnchor);
            };
            let (stripped, demoted) = self.parent_anchor_cascade_from_anchors(
                parent_state,
                &base.tip_parent_anchors,
                new_anchor,
                &base.members,
            )?;
            stripped_by_parent_anchor = stripped;
            demoted_managers_by_parent_anchor = demoted;
            next_owner_after_anchor = parent_state
                .owner_at(new_anchor, None)
                .ok_or(KernelError::MissingParentControlAnchor)?;
            expected_owner_epoch = parent_state
                .owner_epoch_at(new_anchor, None)
                .ok_or(KernelError::MissingParentControlAnchor)?;
        } else {
            if record.parent_control_anchor.is_some() {
                return Err(KernelError::ParentDomainInvalid);
            }
            next_owner_after_anchor = base.current_owner;
            expected_owner_epoch = if matches!(record.op, DomainControlOp::TransferOwnership { .. })
            {
                base.owner_epoch.saturating_add(1)
            } else {
                base.owner_epoch
            };
        }

        if record.owner_epoch != expected_owner_epoch {
            return Err(KernelError::InvalidControlChain);
        }

        // Compute actor's effective role in `base` (after anchor advancement for ManagedChild).
        let actor_role = if record.author.user == next_owner_after_anchor {
            Role::Owner
        } else {
            if stripped_by_parent_anchor.contains(&record.author.user) {
                return Err(KernelError::Unauthorized);
            }
            let Some(&local_r) = base.members.get(&record.author.user) else {
                return Err(KernelError::Unauthorized);
            };
            if self.genesis.is_managed_child() {
                let Some(parent_state) = parent else {
                    return Err(KernelError::MissingParentControlAnchor);
                };
                let Some(new_anchor) = record.parent_control_anchor else {
                    return Err(KernelError::ParentDomainInvalid);
                };
                let Some(parent_r) =
                    parent_state.member_role_at(new_anchor, record.author.user, None)
                else {
                    return Err(KernelError::Unauthorized);
                };
                local_r.intersect(parent_r)
            } else {
                local_r
            }
        };
        if !actor_role.is_manager_or_owner() {
            return Err(KernelError::Unauthorized);
        }

        let role_after_strip = |user: UserId| -> Option<Role> {
            if user == next_owner_after_anchor {
                Some(Role::Owner)
            } else if stripped_by_parent_anchor.contains(&user) {
                None
            } else {
                base.members.get(&user).copied().map(|r| {
                    if r == Role::Owner && user != next_owner_after_anchor {
                        Role::Manager
                    } else {
                        r
                    }
                })
            }
        };

        // Validate op-specific semantics & compute post-state rotation metadata.
        let mut seals_ancestors = !stripped_by_parent_anchor.is_empty()
            || !demoted_managers_by_parent_anchor.is_empty()
            || record.history_seal.is_some()
            || record.key_epoch.is_rotate();
        let mut requires_key_rotation = !stripped_by_parent_anchor.is_empty();
        let mut invalidates_admin_state = !demoted_managers_by_parent_anchor.is_empty()
            || stripped_by_parent_anchor
                .iter()
                .any(|u| base.members.get(u).is_some_and(|r| r.is_manager_or_owner()));
        let mut post_owner = next_owner_after_anchor;
        let mut revoked_users = stripped_by_parent_anchor.clone();
        let mut added_users = BTreeSet::new();
        let mut touched_users = BTreeSet::new();
        let mut post_member_added: Option<UserId> = None;
        let mut post_member_removed: Option<UserId> = None;
        let mut admit_grant_role: Option<Role> = None;

        match &record.op {
            DomainControlOp::Genesis { .. } => return Err(KernelError::InvalidControlChain),
            DomainControlOp::SetMemberRole { user, role } => {
                // Reject contradictory single-node strip + re-add of the same user on ManagedChild
                // parent-anchor advancement so admission and cone reduction agree 100%.
                if stripped_by_parent_anchor.contains(user) {
                    return Err(KernelError::InvalidControlChain);
                }
                let before = role_after_strip(*user);
                let after = role.as_role();
                if !can_manage_role_transition(actor_role, before, Some(after)) {
                    return Err(KernelError::Unauthorized);
                }
                if let (Some(parent_state), Some(anchor)) = (parent, record.parent_control_anchor)
                    && parent_state.member_role_at(anchor, *user, None).is_none()
                {
                    return Err(KernelError::Unauthorized);
                }
                if before.is_some_and(|old| old > after) {
                    seals_ancestors = true;
                    if before.is_some_and(|old| old.is_manager_or_owner()) {
                        invalidates_admin_state = true;
                    }
                }
                if before.is_none() {
                    added_users.insert(*user);
                }
                revoked_users.remove(user);
                post_member_added = Some(*user);
                touched_users.insert(*user);
            }
            DomainControlOp::RemoveMember { user } => {
                let before = role_after_strip(*user);
                if !can_manage_role_transition(actor_role, before, None) {
                    return Err(KernelError::Unauthorized);
                }
                if before.is_some_and(|old| old.is_manager_or_owner()) {
                    invalidates_admin_state = true;
                }
                seals_ancestors = true;
                requires_key_rotation = true;
                post_member_removed = Some(*user);
                revoked_users.insert(*user);
            }
            DomainControlOp::AdvanceParentAnchor => {
                if !self.genesis.is_managed_child() {
                    return Err(KernelError::ParentDomainInvalid);
                }
            }
            DomainControlOp::SetGroupMember {
                group,
                user,
                present,
            } => {
                if *present && stripped_by_parent_anchor.contains(user) {
                    return Err(KernelError::InvalidControlChain);
                }
                let target_role = role_after_strip(*user);
                if !*present {
                    // Prevent Managers from stripping Owner or peer Managers from groups.
                    if target_role.is_some_and(|r| (actor_role as u8) <= (r as u8)) {
                        return Err(KernelError::Unauthorized);
                    }
                    if base.groups.get(group).is_some_and(|set| set.contains(user)) {
                        seals_ancestors = true;
                    }
                }
            }
            DomainControlOp::SetDomainRoot { .. } => {}
            DomainControlOp::IssueJoinGrant { grant } => {
                if grant.issuer != record.author
                    || !can_manage_role_transition(actor_role, None, Some(grant.role.as_role()))
                {
                    return Err(KernelError::Unauthorized);
                }
                if base.join_grants.contains_key(&grant.grant_id) {
                    return Err(KernelError::InvalidControlChain);
                }
            }
            DomainControlOp::RevokeJoinGrant { grant_id } => {
                let Some(grant_state) = base.join_grants.get(grant_id) else {
                    return Err(KernelError::UnknownObject);
                };
                if !can_manage_role_transition(
                    actor_role,
                    Some(grant_state.spec().role_as_role()),
                    None,
                ) {
                    return Err(KernelError::Unauthorized);
                }
            }
            DomainControlOp::AdmitByGrant { grant_id, user } => {
                if stripped_by_parent_anchor.contains(user) {
                    return Err(KernelError::InvalidControlChain);
                }
                let state = base
                    .join_grants
                    .get(grant_id)
                    .ok_or(KernelError::Unauthorized)?;
                state.check_can_admit(*user)?;
                let before = role_after_strip(*user);
                let grant_role = state.spec().role_as_role();
                admit_grant_role = Some(grant_role);
                if !can_manage_role_transition(actor_role, before, Some(grant_role)) {
                    return Err(KernelError::Unauthorized);
                }
                if before.is_some_and(|cur| cur > grant_role) {
                    return Err(KernelError::Unauthorized);
                }
                if let (Some(parent_state), Some(anchor)) = (parent, record.parent_control_anchor)
                    && parent_state.member_role_at(anchor, *user, None).is_none()
                {
                    return Err(KernelError::Unauthorized);
                }
                if before.is_none() {
                    added_users.insert(*user);
                }
                revoked_users.remove(user);
                post_member_added = Some(*user);
                touched_users.insert(*user);
            }
            DomainControlOp::SetDomainMeta { label, app_tag } => {
                if label
                    .as_ref()
                    .is_some_and(|s| s.len() > MAX_DOMAIN_LABEL_BYTES)
                {
                    return Err(KernelError::InvalidControlChain);
                }
                if let Some(tag) = app_tag
                    && (tag.is_empty() || tag.len() > MAX_DOMAIN_APP_TAG_BYTES)
                {
                    return Err(KernelError::InvalidControlChain);
                }
                if let Some(existing) = &base.app_tag
                    && app_tag.as_deref() != Some(existing.as_str())
                {
                    return Err(KernelError::Unauthorized);
                }
            }
            DomainControlOp::SealHistoryChunk {
                seal_root, coord, ..
            } => {
                if let Some((existing_total, _)) = base.pending_seal_chunks.get(seal_root)
                    && *existing_total != coord.total()
                {
                    return Err(KernelError::InvalidControlChain);
                }
            }
            DomainControlOp::RotatePhase => {
                seals_ancestors = true;
                requires_key_rotation = true;
                invalidates_admin_state = true;
            }
            DomainControlOp::GrantPhaseAccess {
                target_phase,
                recipient,
                envelope,
            } => {
                if envelope.ciphertext().len() > MAX_GRANT_PHASE_ACCESS_ENVELOPE_BYTES {
                    return Err(KernelError::InvalidControlChain);
                }
                let in_past = if is_head_continuation {
                    self.nodes.contains_key(target_phase)
                } else {
                    collect_past(&self.nodes, record.parents.iter().copied()).contains(target_phase)
                };
                if !in_past || base.preempted_phases.contains(target_phase) {
                    return Err(KernelError::InvalidControlChain);
                }
                if role_after_strip(recipient.user).is_none() {
                    return Err(KernelError::Unauthorized);
                }
                if let Some(target_user) = users.get(&recipient.user) {
                    let dev_ok = if replay_prefix {
                        target_user.was_device_ever_authorized(recipient.device)
                    } else {
                        target_user.is_device_active(recipient.device)
                    };
                    if !dev_ok {
                        return Err(KernelError::DeviceRetired);
                    }
                } else if !replay_prefix {
                    return Err(KernelError::UnknownUser);
                }
            }
            DomainControlOp::TransferOwnership { new_owner } => {
                if self.genesis.is_managed_child() {
                    return Err(KernelError::ParentDomainInvalid);
                }
                if actor_role != Role::Owner
                    || *new_owner == base.current_owner
                    || !base.members.contains_key(new_owner)
                {
                    return Err(KernelError::Unauthorized);
                }
                post_owner = *new_owner;
                seals_ancestors = true;
                requires_key_rotation = true;
                invalidates_admin_state = true;
                touched_users.insert(*new_owner);
            }
            DomainControlOp::EnableFeature { flags } => {
                if actor_role != Role::Owner {
                    return Err(KernelError::Unauthorized);
                }
                if flags.bits() & !DomainFeatureFlags::VALID_MASK != 0 {
                    return Err(KernelError::UnsupportedFeature);
                }
            }
        }

        // Resolve bounded inline or chunked frontier HistorySeal BEFORE mutating state.
        let resolved_seal = if seals_ancestors {
            Some(Arc::new(Self::resolve_history_seal_against_cone(
                &base.pending_seal_chunks,
                record.history_seal.as_ref(),
            )?))
        } else {
            None
        };

        let requires_rotation_flag = seals_ancestors || record.key_epoch.is_rotate();
        let post_members: BTreeSet<UserId> = if requires_rotation_flag {
            let mut set: BTreeSet<UserId> = base
                .members
                .keys()
                .copied()
                .filter(|u| !stripped_by_parent_anchor.contains(u))
                .collect();
            set.insert(next_owner_after_anchor);
            if let Some(u) = post_member_added {
                set.insert(u);
            }
            if let Some(u) = post_member_removed {
                set.remove(&u);
            }
            set
        } else {
            BTreeSet::new()
        };

        let rotation_context = RotationContext {
            domain: record.domain,
            parents_digest: record.parents_digest(),
            owner_epoch: record.owner_epoch,
            requires_rotation: requires_rotation_flag,
            invalidates_admin_state,
            owner: post_owner,
            post_members,
            revoked_users,
            added_users,
        };

        // Enforce closed key-epoch transition invariants:
        // - `Inherit`: forbidden on mandatory rotations; strictly inherits the UNIQUE active
        //   unsealed epoch commitment from `base` (blocking rollback and unrotated divergent merges).
        // - `Rotate`: non-zero fresh commit never reused from ANY causal ancestor + validated
        //   `KeyDistributionPayloadV1` (enforcing sovereign Owner coverage on Inline and External).
        let admitted_effective_commit = match &record.key_epoch {
            KeyEpochTransition::Establish { .. } => {
                return Err(KernelError::InvalidControlChain);
            }
            KeyEpochTransition::Inherit => {
                if requires_key_rotation {
                    return Err(KernelError::InvalidControlChain);
                }
                let active_commits = unsealed_active_commits(&self.nodes, base);
                if active_commits.len() != 1 {
                    return Err(KernelError::InvalidControlChain);
                }
                let Some(&inherited_commit) = active_commits.iter().next() else {
                    return Err(KernelError::InvalidControlChain);
                };
                inherited_commit
            }
            KeyEpochTransition::Rotate {
                commit,
                distribution,
            } => {
                if *commit == ContentHash::from_bytes([0u8; 32]) {
                    return Err(KernelError::InvalidControlChain);
                }
                let reused_commit = if is_head_continuation {
                    self.nodes
                        .values()
                        .any(|n| n.admitted_effective_commit == *commit)
                } else {
                    let ancestor_ids = collect_past(&self.nodes, record.parents.iter().copied());
                    ancestor_ids.iter().any(|aid| {
                        self.nodes
                            .get(aid)
                            .is_some_and(|n| n.admitted_effective_commit == *commit)
                    })
                };
                if reused_commit {
                    return Err(KernelError::InvalidControlChain);
                }
                validate_key_distribution_payload(
                    &rotation_context,
                    *commit,
                    distribution,
                    users,
                    replay_prefix,
                )?;
                *commit
            }
        };

        // Maintain exact order-independent linear-spine prefix index for $O(1)$ historical
        // owner/role & reachability queries even after subsequent concurrent branches.
        let sole_parent_depth = if record.parents.len() == 1 {
            self.nodes
                .get(&record.parents.as_slice()[0])
                .map(|n| n.record.depth)
        } else {
            None
        };
        let stays_linear = !self.genesis.is_managed_child()
            && self.tips.len() == 1
            && record.parents.len() == 1
            && self.tips.contains(&record.parents.as_slice()[0])
            && sole_parent_depth.is_some()
            && self.linear_prefix_end_depth == sole_parent_depth
            && sole_parent_depth.is_some_and(|pd| record.depth == pd.saturating_add(1));
        if stays_linear {
            let d = record.depth;
            self.linear_prefix_end_depth = Some(d);
            match &record.op {
                DomainControlOp::SetMemberRole { user, role } => {
                    if *user != self.head_eval.current_owner {
                        push_linear_role_history(
                            &mut self.linear_user_role_history,
                            *user,
                            d,
                            Some(role.as_role()),
                        );
                    }
                }
                DomainControlOp::RemoveMember { user } => {
                    push_linear_role_history(&mut self.linear_user_role_history, *user, d, None);
                }
                DomainControlOp::AdmitByGrant { user, .. } => {
                    if let Some(grant_role) = admit_grant_role
                        && *user != self.head_eval.current_owner
                    {
                        push_linear_role_history(
                            &mut self.linear_user_role_history,
                            *user,
                            d,
                            Some(grant_role),
                        );
                    }
                }
                DomainControlOp::TransferOwnership { new_owner } => {
                    let prev_owner = self.head_eval.current_owner;
                    self.linear_owner_history
                        .push((d, record.owner_epoch, *new_owner));
                    push_linear_role_history(
                        &mut self.linear_user_role_history,
                        prev_owner,
                        d,
                        Some(Role::Manager),
                    );
                    push_linear_role_history(
                        &mut self.linear_user_role_history,
                        *new_owner,
                        d,
                        Some(Role::Owner),
                    );
                }
                _ => {}
            }
        } else {
            let min_parent_depth = record
                .parents
                .iter()
                .filter_map(|p| self.nodes.get(p).map(|n| n.record.depth))
                .min();
            self.clamp_linear_prefix(min_parent_depth);
        }

        let can_fast_update_head = is_head_continuation
            && !self.genesis.is_managed_child()
            && !seals_ancestors
            && record.history_seal.is_none()
            && match &record.op {
                DomainControlOp::SetMemberRole { user, .. }
                | DomainControlOp::AdmitByGrant { user, .. } => {
                    // Adding a previously absent user could resurrect an earlier uncanceled
                    // `SetGroupMember(present: true)` event; fall back to full `evaluate_cone`.
                    self.head_eval.members.contains_key(user)
                        || !self.ever_group_touched_users.contains(user)
                }
                DomainControlOp::IssueJoinGrant { .. } => {
                    // A preempted prior `IssueJoinGrant` can leave a non-preempted
                    // `RevokeJoinGrant` for the same `grant_id` in `self.nodes`; only
                    // fast-path when no phase has been preempted.
                    self.head_eval.preempted_phases.is_empty()
                }
                DomainControlOp::SetGroupMember { .. }
                | DomainControlOp::SetDomainRoot { .. }
                | DomainControlOp::EnableFeature { .. }
                | DomainControlOp::SetDomainMeta { .. }
                | DomainControlOp::SealHistoryChunk { .. }
                | DomainControlOp::GrantPhaseAccess { .. } => true,
                _ => false,
            };

        for &p in record.parents.iter() {
            self.tips.remove(&p);
        }
        self.tips.insert(cid);
        self.dominator_cache
            .on_admit_node(cid, record.parents.as_slice());
        self.ever_members.extend(touched_users);
        self.ever_members.insert(post_owner);
        if let DomainControlOp::SetGroupMember { user, .. } = &record.op {
            self.ever_group_touched_users.insert(*user);
        }

        if can_fast_update_head {
            // Exact $O(1)$ incremental projection update: `cid` descends from every existing node
            // in `self.nodes` (zero concurrent branches, zero preemptions, zero ancestor sealing).
            let tier = if record.author.user == self.head_eval.current_owner {
                ControlTier::Owner
            } else {
                ControlTier::Manager
            };
            self.head_eval.node_tiers.insert(cid, tier);
            self.head_eval
                .effective_commits
                .insert(cid, admitted_effective_commit);
            match &record.op {
                DomainControlOp::SetMemberRole { user, role } => {
                    if *user != self.head_eval.current_owner {
                        self.head_eval.members.insert(*user, role.as_role());
                    }
                }
                DomainControlOp::AdmitByGrant { grant_id, user } => {
                    if let Some(state) = self.head_eval.join_grants.get_mut(grant_id) {
                        let role = state.spec().role_as_role();
                        if state.record_admission(*user).is_ok()
                            && *user != self.head_eval.current_owner
                        {
                            self.head_eval.members.insert(*user, role);
                        }
                    }
                }
                DomainControlOp::IssueJoinGrant { grant } => {
                    self.head_eval
                        .join_grants
                        .entry(grant.grant_id)
                        .or_insert_with(|| JoinGrantState::new(grant.clone()));
                }
                DomainControlOp::SetGroupMember {
                    group,
                    user,
                    present,
                } => {
                    if *present {
                        self.head_eval.raw_group_presence.insert((*group, *user));
                    } else {
                        self.head_eval.raw_group_presence.remove(&(*group, *user));
                    }
                    if self.head_eval.members.contains_key(user) {
                        if *present {
                            self.head_eval
                                .groups
                                .entry(*group)
                                .or_default()
                                .insert(*user);
                        } else if let Some(set) = self.head_eval.groups.get_mut(group) {
                            set.remove(user);
                            if set.is_empty() {
                                self.head_eval.groups.remove(group);
                            }
                        }
                    }
                }
                DomainControlOp::SetDomainRoot { root_object } => {
                    self.head_eval.domain_roots.insert(*root_object);
                }
                DomainControlOp::EnableFeature { flags } => {
                    if tier == ControlTier::Owner {
                        self.head_eval.features = self.head_eval.features.union(*flags);
                    }
                }
                DomainControlOp::SetDomainMeta { label, app_tag } => {
                    self.head_eval.label = label.clone();
                    if self.head_eval.app_tag.is_none()
                        && let Some(tag) = app_tag
                    {
                        self.head_eval.app_tag = Some(tag.clone());
                    }
                }
                DomainControlOp::SealHistoryChunk {
                    seal_root,
                    coord,
                    frontiers,
                } => {
                    let entry = self
                        .head_eval
                        .pending_seal_chunks
                        .entry(*seal_root)
                        .or_insert_with(|| (coord.total(), BTreeMap::new()));
                    if entry.0 == coord.total() {
                        entry.1.insert(coord.index(), frontiers.as_slice().to_vec());
                    }
                }
                DomainControlOp::GrantPhaseAccess { .. } => {}
                _ => {}
            }
            self.nodes.insert(
                cid,
                DagNode {
                    id: cid,
                    record: Arc::new(record),
                    parent_anchor_cascade: ParentAnchorCascade::from_sets(
                        stripped_by_parent_anchor,
                        demoted_managers_by_parent_anchor,
                    ),
                    resolved_seal,
                    seals_ancestors,
                    admitted_effective_commit,
                },
            );
            // Periodically advance the dominator snapshot along long post-merge runs (and right
            // on every multi-parent merge to a single tip) so subsequent forks stay $O(k^2)$.
            let is_merge = self
                .nodes
                .get(&cid)
                .is_some_and(|n| n.record.parents.len() > 1);
            if !self.genesis.is_managed_child()
                && self.tips.len() == 1
                && (is_merge
                    || self.dominator_cache.latest_snapshot.is_none()
                    || self.dominator_cache.active_segment_ids.len() >= 64)
            {
                self.dominator_cache
                    .materialize_dominator(cid, &self.nodes, &self.head_eval);
            }
            return Ok(ControlApplyDelta {
                control_id: cid,
                newly_invalidated_phases: Vec::new(),
                updated_sealed_phases: BTreeMap::new(),
                rotation_context,
            });
        }

        // Commit node into DAG and compute exact order-independent delta vs previous `head_eval`.
        let prev_sealed = self.head_eval.sealed_phases.clone();
        let prev_preempted = self.head_eval.preempted_phases.clone();

        self.nodes.insert(
            cid,
            DagNode {
                id: cid,
                record: Arc::new(record),
                parent_anchor_cascade: ParentAnchorCascade::from_sets(
                    stripped_by_parent_anchor,
                    demoted_managers_by_parent_anchor,
                ),
                resolved_seal,
                seals_ancestors,
                admitted_effective_commit,
            },
        );

        let evaluated = if !self.genesis.is_managed_child()
            && let Some(ref dom) = self.dominator_cache.latest_snapshot
        {
            evaluate_cone_from_dominator(
                &self.genesis,
                &self.nodes,
                dom,
                &self.dominator_cache.active_segment_ids,
            )
        } else {
            let all_ids: BTreeSet<DomainControlId> = self.nodes.keys().copied().collect();
            evaluate_cone(
                &self.genesis,
                self.genesis_id,
                &self.nodes,
                &all_ids,
                parent,
            )
        };
        let Some(new_eval) = evaluated else {
            self.nodes.remove(&cid);
            return Err(KernelError::MissingParentControlAnchor);
        };
        self.head_eval = new_eval;

        // Materialize a fresh dominator snapshot whenever a `Root` control DAG converges to a
        // single non-preempted tip (e.g., right after any fork merge or sealing op).
        if !self.genesis.is_managed_child()
            && self.tips.len() == 1
            && !self.head_eval.preempted_phases.contains(&cid)
        {
            self.dominator_cache
                .materialize_dominator(cid, &self.nodes, &self.head_eval);
        }

        // Ensure linear spine prefix never includes any preempted phase.
        if !self.head_eval.preempted_phases.is_empty()
            && let Some(min_preempted_depth) = self
                .head_eval
                .preempted_phases
                .iter()
                .filter_map(|id| self.nodes.get(id).map(|n| n.record.depth))
                .min()
        {
            self.clamp_linear_prefix(min_preempted_depth.checked_sub(1));
        }

        let newly_invalidated_phases: Vec<DomainControlId> = self
            .head_eval
            .preempted_phases
            .difference(&prev_preempted)
            .copied()
            .collect();

        let mut updated_sealed_phases = BTreeMap::new();
        for (&phase, allowed) in &self.head_eval.sealed_phases {
            match prev_sealed.get(&phase) {
                None => {
                    updated_sealed_phases.insert(phase, Arc::clone(allowed));
                }
                Some(old_allowed) if old_allowed != allowed => {
                    updated_sealed_phases.insert(phase, Arc::clone(allowed));
                }
                Some(_) => {}
            }
        }

        Ok(ControlApplyDelta {
            control_id: cid,
            newly_invalidated_phases,
            updated_sealed_phases,
            rotation_context,
        })
    }

    /// Re-evaluates `ManagedChild` projection when parent state advances (e.g., parent owner
    /// transfer or parent phase preemption). Fails closed (`None`) if `parent` is absent or
    /// mismatched, or returns `Some(ControlApplyDelta)` whenever any child phase was newly
    /// preempted or had its `HistorySeal` narrowed.
    pub fn refresh_with_parent(
        &mut self,
        parent: Option<&DomainState>,
    ) -> Option<ControlApplyDelta> {
        if !self.genesis.is_managed_child() {
            return None;
        }
        let all_ids: BTreeSet<DomainControlId> = self.nodes.keys().copied().collect();
        let next_eval = evaluate_cone(
            &self.genesis,
            self.genesis_id,
            &self.nodes,
            &all_ids,
            parent,
        )?;
        let prev_sealed = self.head_eval.sealed_phases.clone();
        let prev_preempted = self.head_eval.preempted_phases.clone();
        self.dominator_cache.clear_snapshot();
        self.head_eval = next_eval;
        self.ever_members.insert(self.head_eval.current_owner);

        let newly_invalidated_phases: Vec<DomainControlId> = self
            .head_eval
            .preempted_phases
            .difference(&prev_preempted)
            .copied()
            .collect();
        let mut updated_sealed_phases = BTreeMap::new();
        for (&phase, allowed) in &self.head_eval.sealed_phases {
            match prev_sealed.get(&phase) {
                None => {
                    updated_sealed_phases.insert(phase, Arc::clone(allowed));
                }
                Some(old_allowed) if old_allowed != allowed => {
                    updated_sealed_phases.insert(phase, Arc::clone(allowed));
                }
                Some(_) => {}
            }
        }
        if newly_invalidated_phases.is_empty() && updated_sealed_phases.is_empty() {
            return None;
        }
        let head = self.head();
        let parents_digest = self
            .nodes
            .get(&head)
            .map_or_else(|| derive_parents_digest(&[]), |n| n.record.parents_digest());
        Some(ControlApplyDelta {
            control_id: head,
            newly_invalidated_phases,
            updated_sealed_phases,
            rotation_context: RotationContext {
                domain: self.genesis.domain,
                parents_digest,
                owner_epoch: self.head_eval.owner_epoch,
                requires_rotation: false,
                invalidates_admin_state: !self.head_eval.preempted_phases.is_empty(),
                owner: self.head_eval.current_owner,
                post_members: BTreeSet::new(),
                revoked_users: BTreeSet::new(),
                added_users: BTreeSet::new(),
            },
        })
    }
}

/// Computes the set of historical `DomainControlId`s within `records` that are strictly
/// causal DAG ancestors (via `parents`) of a validly signed control record authored by a
/// currently active device in `users`.
pub fn certified_replay_prefix_ids(
    users: &BTreeMap<UserId, UserControlState>,
    records: &[DomainControlRecordV1],
) -> BTreeSet<DomainControlId> {
    let mut by_id: BTreeMap<DomainControlId, Vec<DomainControlId>> = BTreeMap::new();
    let mut active_tips: Vec<DomainControlId> = Vec::new();
    for rec in records {
        let cid = rec.control_id();
        let active_signed = users
            .get(&rec.author.user)
            .is_some_and(|u| u.is_device_active(rec.author.device))
            && rec.verify_signature().is_ok();
        by_id.insert(cid, rec.parents.as_slice().to_vec());
        if active_signed {
            active_tips.push(cid);
        }
    }
    let mut certified_ancestors = BTreeSet::new();
    let mut stack: Vec<DomainControlId> = Vec::new();
    for tip in active_tips {
        if let Some(parents) = by_id.get(&tip) {
            for &p in parents {
                if certified_ancestors.insert(p) {
                    stack.push(p);
                }
            }
        }
    }
    while let Some(cur) = stack.pop() {
        if let Some(parents) = by_id.get(&cur) {
            for &p in parents {
                if certified_ancestors.insert(p) {
                    stack.push(p);
                }
            }
        }
    }
    certified_ancestors
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_core::DeviceId;

    fn test_users(entries: &[(UserId, &[DeviceId])]) -> BTreeMap<UserId, UserControlState> {
        let mut users = BTreeMap::new();
        for &(user, devices) in entries {
            users.insert(
                user,
                UserControlState::from_test_active_devices(user, devices),
            );
        }
        users
    }

    fn test_ctrl(
        domain: AccessDomainId,
        parents: &[DomainControlId],
        depth: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        author: DeviceRef,
        op: DomainControlOp,
    ) -> DomainControlRecordV1 {
        let key_epoch = match &op {
            DomainControlOp::Genesis { .. } => KeyEpochTransition::Establish {
                commit: ContentHash::from_bytes([0x01; 32]),
                distribution: None,
            },
            _ => KeyEpochTransition::Inherit,
        };
        DomainControlRecordV1 {
            domain,
            parents: BoundedCanonicalSet::try_new(parents.to_vec()).expect("parents"),
            depth,
            owner_epoch,
            parent_control_anchor,
            author,
            op,
            history_seal: None,
            key_epoch,
            signature: Ed25519Signature::from_bytes([0u8; 64]),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper mirrors DomainControlRecordV1 rotation fields"
    )]
    fn test_rot_ctrl(
        domain: AccessDomainId,
        parents: &[DomainControlId],
        depth: u64,
        owner_epoch: u64,
        parent_control_anchor: Option<DomainControlId>,
        author: DeviceRef,
        op: DomainControlOp,
        recipients: &[DeviceRef],
        commit_tag: u8,
    ) -> DomainControlRecordV1 {
        let mut rec = test_ctrl(
            domain,
            parents,
            depth,
            owner_epoch,
            parent_control_anchor,
            author,
            op,
        );
        let commit = ContentHash::from_bytes([commit_tag; 32]);
        let mut sorted: Vec<DeviceRef> = recipients.to_vec();
        sorted.sort();
        sorted.dedup();
        let entries: Vec<crate::key_distribution::KeyShardEntryV1> = sorted
            .iter()
            .map(|&recipient| crate::key_distribution::KeyShardEntryV1 {
                recipient,
                envelope: HpkeBox::from_parts([commit_tag; 32], vec![commit_tag; 48])
                    .expect("hpke box"),
            })
            .collect();
        let shard = crate::key_distribution::KeyShardV1::new(
            0,
            sorted[0].user,
            sorted[sorted.len() - 1].user,
            entries,
        )
        .expect("test shard");
        let dummy_pk = protocol_core::HpkePublicKey::from_bytes([commit_tag; 32]);
        let planned: Vec<(DeviceRef, protocol_core::HpkePublicKey)> =
            sorted.into_iter().map(|d| (d, dummy_pk)).collect();
        let plan_root = crate::key_distribution::compute_key_distribution_plan_root(
            domain,
            rec.parents_digest(),
            owner_epoch,
            commit,
            &[planned],
        )
        .expect("plan root");
        rec.key_epoch = KeyEpochTransition::Rotate {
            commit,
            distribution: Box::new(KeyDistributionPayloadV1::Inline { plan_root, shard }),
        };
        rec
    }

    #[test]
    fn role_intersect_and_strict_hierarchy_laws() {
        let all = [Role::Viewer, Role::Editor, Role::Manager, Role::Owner];
        for a in all {
            assert_eq!(a.intersect(a), a);
            assert_eq!(a.intersect(Role::Owner), a);
            assert_eq!(a.intersect(Role::Viewer), Role::Viewer);
            for b in all {
                assert_eq!(a.intersect(b), b.intersect(a));
                assert_eq!(a.intersect(b).can_edit(), a.can_edit() && b.can_edit());
                assert_eq!(
                    a.intersect(b).is_manager_or_owner(),
                    a.is_manager_or_owner() && b.is_manager_or_owner()
                );
            }
        }
        // Manager cannot touch Owner or peer Manager; Owner cannot touch Owner.
        assert!(!can_manage_role_transition(
            Role::Manager,
            Some(Role::Owner),
            None
        ));
        assert!(!can_manage_role_transition(
            Role::Manager,
            Some(Role::Manager),
            Some(Role::Editor)
        ));
        assert!(!can_manage_role_transition(
            Role::Manager,
            Some(Role::Editor),
            Some(Role::Manager)
        ));
        assert!(can_manage_role_transition(
            Role::Manager,
            Some(Role::Editor),
            Some(Role::Viewer)
        ));
        assert!(can_manage_role_transition(
            Role::Manager,
            Some(Role::Editor),
            None
        ));
        assert!(can_manage_role_transition(
            Role::Manager,
            None,
            Some(Role::Editor)
        ));
        assert!(can_manage_role_transition(
            Role::Owner,
            Some(Role::Manager),
            None
        ));
        assert!(!can_manage_role_transition(
            Role::Owner,
            Some(Role::Owner),
            Some(Role::Manager)
        ));
        assert!(!can_manage_role_transition(
            Role::Editor,
            Some(Role::Viewer),
            None
        ));
    }

    #[test]
    fn concurrent_managers_min_privilege_and_owner_preemption_converge_in_both_orders() {
        let owner = UserId::from_bytes([1; 32]);
        let mgr1 = UserId::from_bytes([2; 32]);
        let mgr2 = UserId::from_bytes([3; 32]);
        let bob = UserId::from_bytes([4; 32]);
        let charlie = UserId::from_bytes([5; 32]);

        let o_dev = DeviceRef {
            user: owner,
            device: DeviceId::from_bytes([11; 32]),
        };
        let m1_dev = DeviceRef {
            user: mgr1,
            device: DeviceId::from_bytes([12; 32]),
        };
        let m2_dev = DeviceRef {
            user: mgr2,
            device: DeviceId::from_bytes([13; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([14; 32]),
        };
        let c_dev = DeviceRef {
            user: charlie,
            device: DeviceId::from_bytes([15; 32]),
        };
        let users = test_users(&[
            (owner, &[o_dev.device]),
            (mgr1, &[m1_dev.device]),
            (mgr2, &[m2_dev.device]),
            (bob, &[b_dev.device]),
            (charlie, &[c_dev.device]),
        ]);

        let dom = AccessDomainId::from_bytes([0xAA; 32]);
        let c0 = DomainControlId::from_bytes([0x01; 32]);
        let c_m1_kick_bob = DomainControlId::from_bytes([0x02; 32]);
        let c_m2_set_bob_viewer = DomainControlId::from_bytes([0x03; 32]);
        let c_m1_add_charlie = DomainControlId::from_bytes([0x04; 32]);
        let c_o_fire_m1 = DomainControlId::from_bytes([0x05; 32]);

        let genesis_rec = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            o_dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: dom,
                    topology: DomainTopology::Root,
                    founder: owner,
                },
                initial_members: BTreeMap::from([
                    (mgr1, GrantableRole::Manager),
                    (mgr2, GrantableRole::Manager),
                    (bob, GrantableRole::Editor),
                ]),
            },
        );
        // 1. Peer Manager conflict: M1 kicks Bob || M2 demotes Bob to Viewer -> revocation wins!
        let m1_kick = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            m1_dev,
            DomainControlOp::RemoveMember { user: bob },
            &[o_dev, m1_dev, m2_dev],
            0x21,
        );
        let m2_demote = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            m2_dev,
            DomainControlOp::SetMemberRole {
                user: bob,
                role: GrantableRole::Viewer,
            },
        );

        let mut r_a =
            DomainState::from_genesis_verified(genesis_rec.clone(), c0, &users, None).expect("gen");
        r_a.apply_control_verified(m1_kick.clone(), c_m1_kick_bob, &users, None, false)
            .expect("m1");
        r_a.apply_control_verified(m2_demote.clone(), c_m2_set_bob_viewer, &users, None, false)
            .expect("m2");

        let mut r_b =
            DomainState::from_genesis_verified(genesis_rec.clone(), c0, &users, None).expect("gen");
        r_b.apply_control_verified(m2_demote.clone(), c_m2_set_bob_viewer, &users, None, false)
            .expect("m2");
        r_b.apply_control_verified(m1_kick.clone(), c_m1_kick_bob, &users, None, false)
            .expect("m1");

        assert_eq!(r_a.members(), r_b.members());
        assert!(
            !r_a.members().contains_key(&bob),
            "concurrent kick must beat demote"
        );

        // 2. Owner preemption: Owner fires M1 concurrently with M1 adding Charlie & kicking Bob!
        //    M1's entire concurrent branch is preempted -> Bob stays Viewer (from M2), Charlie is NOT added!
        let m1_add_c = test_ctrl(
            dom,
            &[c_m1_kick_bob],
            2,
            0,
            None,
            m1_dev,
            DomainControlOp::SetMemberRole {
                user: charlie,
                role: GrantableRole::Editor,
            },
        );
        let o_fire_m1 = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            o_dev,
            DomainControlOp::RemoveMember { user: mgr1 },
            &[o_dev, m2_dev, b_dev],
            0x22,
        );

        let mut x1 = r_a.clone();
        x1.apply_control_verified(m1_add_c.clone(), c_m1_add_charlie, &users, None, false)
            .expect("m1_add");
        let delta_fire = x1
            .apply_control_verified(o_fire_m1.clone(), c_o_fire_m1, &users, None, false)
            .expect("o_fire");
        assert!(delta_fire.newly_invalidated_phases.contains(&c_m1_kick_bob));
        assert!(
            delta_fire
                .newly_invalidated_phases
                .contains(&c_m1_add_charlie)
        );

        // Reverse order: Owner fires M1 FIRST, then M1's concurrent branch arrives!
        let mut x2 =
            DomainState::from_genesis_verified(genesis_rec, c0, &users, None).expect("gen");
        x2.apply_control_verified(o_fire_m1, c_o_fire_m1, &users, None, false)
            .expect("o_fire");
        x2.apply_control_verified(m2_demote, c_m2_set_bob_viewer, &users, None, false)
            .expect("m2");
        x2.apply_control_verified(m1_kick, c_m1_kick_bob, &users, None, false)
            .expect("m1_kick");
        x2.apply_control_verified(m1_add_c, c_m1_add_charlie, &users, None, false)
            .expect("m1_add");

        assert_eq!(x1.members(), x2.members());
        assert_eq!(x1.preempted_phases(), x2.preempted_phases());
        assert_eq!(x1.members().get(&bob), Some(&Role::Viewer));
        assert!(!x1.members().contains_key(&charlie));
        assert!(!x1.members().contains_key(&mgr1));
    }

    #[test]
    fn managed_child_private_channel_sovereignty_and_cascade_revocation() {
        let p_owner = UserId::from_bytes([1; 32]);
        let p_mgr = UserId::from_bytes([2; 32]);
        let p_editor = UserId::from_bytes([3; 32]);
        let p_viewer = UserId::from_bytes([4; 32]);

        let po_dev = DeviceRef {
            user: p_owner,
            device: DeviceId::from_bytes([11; 32]),
        };
        let pm_dev = DeviceRef {
            user: p_mgr,
            device: DeviceId::from_bytes([12; 32]),
        };
        let pe_dev = DeviceRef {
            user: p_editor,
            device: DeviceId::from_bytes([13; 32]),
        };
        let pv_dev = DeviceRef {
            user: p_viewer,
            device: DeviceId::from_bytes([14; 32]),
        };
        let users = test_users(&[
            (p_owner, &[po_dev.device]),
            (p_mgr, &[pm_dev.device]),
            (p_editor, &[pe_dev.device]),
            (p_viewer, &[pv_dev.device]),
        ]);

        let parent_id = AccessDomainId::from_bytes([0xA0; 32]);
        let child_id = AccessDomainId::from_bytes([0xB0; 32]);
        let p0 = DomainControlId::from_bytes([0x10; 32]);
        let p1 = DomainControlId::from_bytes([0x11; 32]);
        let p2 = DomainControlId::from_bytes([0x12; 32]);
        let c0 = DomainControlId::from_bytes([0x20; 32]);
        let c1 = DomainControlId::from_bytes([0x21; 32]);

        let mut parent = DomainState::from_genesis_verified(
            test_ctrl(
                parent_id,
                &[],
                0,
                0,
                None,
                po_dev,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain: parent_id,
                        topology: DomainTopology::Root,
                        founder: p_owner,
                    },
                    initial_members: BTreeMap::from([
                        (p_mgr, GrantableRole::Manager),
                        (p_editor, GrantableRole::Editor),
                        (p_viewer, GrantableRole::Viewer),
                    ]),
                },
            ),
            p0,
            &users,
            None,
        )
        .expect("parent");

        // Regular Editor or Viewer MUST NOT create a ManagedChild private channel!
        for bad_dev in [pe_dev, pv_dev] {
            let res = DomainState::from_genesis_verified(
                test_ctrl(
                    child_id,
                    &[],
                    0,
                    0,
                    Some(p0),
                    bad_dev,
                    DomainControlOp::Genesis {
                        spec: DomainGenesisV1 {
                            domain: child_id,
                            topology: DomainTopology::ManagedChild {
                                parent_domain: parent_id,
                                parent_control_anchor: p0,
                            },
                            founder: bad_dev.user,
                        },
                        initial_members: BTreeMap::new(),
                    },
                ),
                c0,
                &users,
                Some(&parent),
            );
            assert_eq!(res, Err(KernelError::Unauthorized));
        }

        // Parent Manager CAN create a ManagedChild private channel; parent Owner is automatically Owner!
        let mut child = DomainState::from_genesis_verified(
            test_ctrl(
                child_id,
                &[],
                0,
                0,
                Some(p0),
                pm_dev,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain: child_id,
                        topology: DomainTopology::ManagedChild {
                            parent_domain: parent_id,
                            parent_control_anchor: p0,
                        },
                        founder: p_mgr,
                    },
                    initial_members: BTreeMap::from([(p_editor, GrantableRole::Editor)]),
                },
            ),
            c0,
            &users,
            Some(&parent),
        )
        .expect("mgr child");
        assert_eq!(child.current_owner(), p_owner);
        assert_eq!(child.members().get(&p_owner), Some(&Role::Owner));
        assert_eq!(child.members().get(&p_mgr), Some(&Role::Manager));
        assert_eq!(child.members().get(&p_editor), Some(&Role::Editor));

        // Parent revokes p_editor then reinvites p_editor: pre-rotation barrier triggers & AdvanceParentAnchor strips!
        parent
            .apply_control_verified(
                test_rot_ctrl(
                    parent_id,
                    &[p0],
                    1,
                    0,
                    None,
                    po_dev,
                    DomainControlOp::RemoveMember { user: p_editor },
                    &[po_dev, pm_dev, pv_dev],
                    0x31,
                ),
                p1,
                &users,
                None,
                false,
            )
            .expect("revoke");
        parent
            .apply_control_verified(
                test_ctrl(
                    parent_id,
                    &[p1],
                    2,
                    0,
                    None,
                    po_dev,
                    DomainControlOp::SetMemberRole {
                        user: p_editor,
                        role: GrantableRole::Editor,
                    },
                ),
                p2,
                &users,
                None,
                false,
            )
            .expect("reinvite");
        assert!(child.has_unrotated_parent_revocation(Some(&parent)));
        child
            .apply_control_verified(
                test_rot_ctrl(
                    child_id,
                    &[c0],
                    1,
                    0,
                    Some(p2),
                    po_dev,
                    DomainControlOp::AdvanceParentAnchor,
                    &[po_dev, pm_dev],
                    0x32,
                ),
                c1,
                &users,
                Some(&parent),
                false,
            )
            .expect("advance");
        assert!(!child.members().contains_key(&p_editor));
        assert!(!child.has_unrotated_parent_revocation(Some(&parent)));
    }

    #[test]
    fn root_transfer_ownership_and_enable_feature_invariants() {
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([12; 32]),
        };
        let users = test_users(&[(alice, &[a_dev.device]), (bob, &[b_dev.device])]);
        let dom = AccessDomainId::from_bytes([0xCC; 32]);
        let c0 = DomainControlId::from_bytes([0x01; 32]);
        let c1 = DomainControlId::from_bytes([0x02; 32]);
        let c2 = DomainControlId::from_bytes([0x03; 32]);

        let mut state = DomainState::from_genesis_verified(
            test_ctrl(
                dom,
                &[],
                0,
                0,
                None,
                a_dev,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain: dom,
                        topology: DomainTopology::Root,
                        founder: alice,
                    },
                    initial_members: BTreeMap::from([(bob, GrantableRole::Manager)]),
                },
            ),
            c0,
            &users,
            None,
        )
        .expect("gen");

        // Manager cannot EnableFeature or TransferOwnership.
        assert_eq!(
            state.apply_control_verified(
                test_ctrl(
                    dom,
                    &[c0],
                    1,
                    0,
                    None,
                    b_dev,
                    DomainControlOp::EnableFeature {
                        flags: DomainFeatureFlags::SHARDED_HPKE_V1,
                    },
                ),
                c1,
                &users,
                None,
                false,
            ),
            Err(KernelError::Unauthorized)
        );
        assert_eq!(
            state.apply_control_verified(
                test_ctrl(
                    dom,
                    &[c0],
                    1,
                    1,
                    None,
                    b_dev,
                    DomainControlOp::TransferOwnership { new_owner: alice },
                ),
                c1,
                &users,
                None,
                false,
            ),
            Err(KernelError::Unauthorized)
        );

        // Owner transfers sovereignty to Bob (epoch 0 -> 1); Bob becomes Owner, Alice becomes Manager!
        let d1 = state
            .apply_control_verified(
                test_rot_ctrl(
                    dom,
                    &[c0],
                    1,
                    1,
                    None,
                    a_dev,
                    DomainControlOp::TransferOwnership { new_owner: bob },
                    &[a_dev, b_dev],
                    0x41,
                ),
                c1,
                &users,
                None,
                false,
            )
            .expect("transfer");
        assert!(d1.rotation_context.invalidates_admin_state);
        assert_eq!(state.current_owner(), bob);
        assert_eq!(state.owner_epoch(), 1);
        assert_eq!(state.members().get(&alice), Some(&Role::Manager));

        // New Owner Bob can EnableFeature at epoch 1.
        state
            .apply_control_verified(
                test_ctrl(
                    dom,
                    &[c1],
                    2,
                    1,
                    None,
                    b_dev,
                    DomainControlOp::EnableFeature {
                        flags: DomainFeatureFlags::SHARDED_HPKE_V1
                            .union(DomainFeatureFlags::ZSTD_BLOBS_V1),
                    },
                ),
                c2,
                &users,
                None,
                false,
            )
            .expect("enable");
        assert!(
            state
                .features()
                .contains(DomainFeatureFlags::SHARDED_HPKE_V1)
        );
        assert!(state.features().contains(DomainFeatureFlags::ZSTD_BLOBS_V1));
    }

    #[test]
    fn cross_epoch_stale_owner_branches_are_preempted_across_multiple_transfers() {
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let carol = UserId::from_bytes([3; 32]);
        let dave = UserId::from_bytes([4; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([12; 32]),
        };
        let c_dev = DeviceRef {
            user: carol,
            device: DeviceId::from_bytes([13; 32]),
        };
        let d_dev = DeviceRef {
            user: dave,
            device: DeviceId::from_bytes([14; 32]),
        };
        let users = test_users(&[
            (alice, &[a_dev.device]),
            (bob, &[b_dev.device]),
            (carol, &[c_dev.device]),
            (dave, &[d_dev.device]),
        ]);
        let dom = AccessDomainId::from_bytes([0xD1; 32]);
        let c0 = DomainControlId::from_bytes([0x01; 32]);
        let c_t1 = DomainControlId::from_bytes([0x02; 32]);
        let c_stale_e0 = DomainControlId::from_bytes([0x03; 32]);
        let c_t2 = DomainControlId::from_bytes([0x04; 32]);
        let c_stale_e1 = DomainControlId::from_bytes([0x05; 32]);

        let g = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            a_dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: dom,
                    topology: DomainTopology::Root,
                    founder: alice,
                },
                initial_members: BTreeMap::from([
                    (bob, GrantableRole::Manager),
                    (carol, GrantableRole::Manager),
                ]),
            },
        );
        let t1 = test_rot_ctrl(
            dom,
            &[c0],
            1,
            1,
            None,
            a_dev,
            DomainControlOp::TransferOwnership { new_owner: bob },
            &[a_dev, b_dev, c_dev],
            0x51,
        );
        // Ex-owner Alice forks at epoch 0 concurrently with TransferOwnership(0 -> 1).
        let stale_e0 = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::SetMemberRole {
                user: dave,
                role: GrantableRole::Editor,
            },
        );
        let t2 = test_rot_ctrl(
            dom,
            &[c_t1],
            2,
            2,
            None,
            b_dev,
            DomainControlOp::TransferOwnership { new_owner: carol },
            &[a_dev, b_dev, c_dev],
            0x52,
        );
        // Ex-owner Bob forks at epoch 1 concurrently with TransferOwnership(1 -> 2).
        let stale_e1 = test_ctrl(
            dom,
            &[c_t1],
            2,
            1,
            None,
            b_dev,
            DomainControlOp::SetMemberRole {
                user: dave,
                role: GrantableRole::Manager,
            },
        );

        let mut s1 = DomainState::from_genesis_verified(g.clone(), c0, &users, None).expect("g");
        s1.apply_control_verified(stale_e0.clone(), c_stale_e0, &users, None, false)
            .expect("stale e0");
        s1.apply_control_verified(t1.clone(), c_t1, &users, None, false)
            .expect("t1");
        s1.apply_control_verified(stale_e1.clone(), c_stale_e1, &users, None, false)
            .expect("stale e1");
        let delta_t2 = s1
            .apply_control_verified(t2.clone(), c_t2, &users, None, false)
            .expect("t2");
        assert!(delta_t2.newly_invalidated_phases.contains(&c_stale_e1));

        let mut s2 = DomainState::from_genesis_verified(g, c0, &users, None).expect("g");
        s2.apply_control_verified(t1, c_t1, &users, None, false)
            .expect("t1");
        s2.apply_control_verified(t2, c_t2, &users, None, false)
            .expect("t2");
        s2.apply_control_verified(stale_e0, c_stale_e0, &users, None, false)
            .expect("stale e0");
        s2.apply_control_verified(stale_e1, c_stale_e1, &users, None, false)
            .expect("stale e1");

        assert_eq!(s1.current_owner(), carol);
        assert_eq!(s1.owner_epoch(), 2);
        assert!(s1.is_phase_preempted(c_stale_e0));
        assert!(s1.is_phase_preempted(c_stale_e1));
        assert!(!s1.members().contains_key(&dave));
        assert_eq!(s1.members(), s2.members());
        assert_eq!(s1.preempted_phases(), s2.preempted_phases());
    }

    #[test]
    fn transfer_ownership_tiebreak_is_non_grindable_by_rotation_randomness() {
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let carol = UserId::from_bytes([3; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([12; 32]),
        };
        let c_dev = DeviceRef {
            user: carol,
            device: DeviceId::from_bytes([13; 32]),
        };
        let users = test_users(&[
            (alice, &[a_dev.device]),
            (bob, &[b_dev.device]),
            (carol, &[c_dev.device]),
        ]);
        let dom = AccessDomainId::from_bytes([0xD2; 32]);
        let c0 = DomainControlId::from_bytes([0x01; 32]);
        let g = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            a_dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: dom,
                    topology: DomainTopology::Root,
                    founder: alice,
                },
                initial_members: BTreeMap::from([
                    (bob, GrantableRole::Manager),
                    (carol, GrantableRole::Manager),
                ]),
            },
        );

        let mut expected_winner: Option<UserId> = None;
        for tag in 2u8..=17u8 {
            let t_bob = test_rot_ctrl(
                dom,
                &[c0],
                1,
                1,
                None,
                a_dev,
                DomainControlOp::TransferOwnership { new_owner: bob },
                &[a_dev, b_dev, c_dev],
                tag,
            );
            let t_carol = test_rot_ctrl(
                dom,
                &[c0],
                1,
                1,
                None,
                a_dev,
                DomainControlOp::TransferOwnership { new_owner: carol },
                &[a_dev, b_dev, c_dev],
                tag.wrapping_add(100),
            );
            // Deliberately give the losing transfer a smaller DomainControlId on odd rounds and
            // a larger DomainControlId on even rounds; winner MUST stay identical regardless!
            let id_bob = DomainControlId::from_bytes([if tag % 2 == 0 { 0x10 } else { 0xFE }; 32]);
            let id_carol =
                DomainControlId::from_bytes([if tag % 2 == 0 { 0xFE } else { 0x10 }; 32]);

            let mut st =
                DomainState::from_genesis_verified(g.clone(), c0, &users, None).expect("g");
            st.apply_control_verified(t_bob, id_bob, &users, None, false)
                .expect("t_bob");
            st.apply_control_verified(t_carol, id_carol, &users, None, false)
                .expect("t_carol");
            if let Some(prev) = expected_winner {
                assert_eq!(st.current_owner(), prev);
            } else {
                expected_winner = Some(st.current_owner());
            }
        }
    }

    #[test]
    fn concurrent_non_sealing_sibling_is_sealed_without_sealing_post_revocation_epoch() {
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([12; 32]),
        };
        let users = test_users(&[(alice, &[a_dev.device]), (bob, &[b_dev.device])]);
        let dom = AccessDomainId::from_bytes([0xD3; 32]);
        let c0 = DomainControlId::from_bytes([0x01; 32]);
        let c_meta = DomainControlId::from_bytes([0x02; 32]);
        let c_rm = DomainControlId::from_bytes([0xF0; 32]);
        let c_post_meta = DomainControlId::from_bytes([0xF1; 32]);
        let c_other_rot = DomainControlId::from_bytes([0x03; 32]);

        let g = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            a_dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: dom,
                    topology: DomainTopology::Root,
                    founder: alice,
                },
                initial_members: BTreeMap::from([(bob, GrantableRole::Editor)]),
            },
        );
        let m1 = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("pre-revoke-sibling".into()),
                app_tag: None,
            },
        );
        let rm = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RemoveMember { user: bob },
            &[a_dev],
            0x61,
        );
        let post_m = test_ctrl(
            dom,
            &[c_rm],
            2,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("post-revoke-meta".into()),
                app_tag: None,
            },
        );
        let other_rot = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RotatePhase,
            &[a_dev, b_dev],
            0x62,
        );

        let mut st = DomainState::from_genesis_verified(g, c0, &users, None).expect("g");
        st.apply_control_verified(m1, c_meta, &users, None, false)
            .expect("m1");
        let delta_rm = st
            .apply_control_verified(rm, c_rm, &users, None, false)
            .expect("rm");
        // Non-sealing pre-revocation sibling `c_meta` MUST be sealed by concurrent `c_rm`!
        assert!(st.sealed_phases().contains_key(&c0));
        assert!(st.sealed_phases().contains_key(&c_meta));
        assert!(delta_rm.updated_sealed_phases.contains_key(&c_meta));
        // Primary head MUST prefer unsealed `c_rm` over sealed sibling `c_meta` despite larger ID.
        assert_eq!(st.head(), c_rm);

        // Post-revocation non-sealing child `c_post_meta` MUST NOT be falsely sealed by concurrent
        // `c_other_rot` (which only sealed epoch `c0`, not epoch `c_rm`).
        st.apply_control_verified(post_m, c_post_meta, &users, None, false)
            .expect("post_m");
        st.apply_control_verified(other_rot, c_other_rot, &users, None, false)
            .expect("other_rot");
        assert!(!st.sealed_phases().contains_key(&c_post_meta));
    }

    #[test]
    fn mandatory_key_rotation_rejects_missing_zero_or_reused_commit_and_missing_key_dist() {
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([12; 32]),
        };
        let users = test_users(&[(alice, &[a_dev.device]), (bob, &[b_dev.device])]);
        let dom = AccessDomainId::from_bytes([0xD4; 32]);
        let c0 = DomainControlId::from_bytes([0x01; 32]);
        let c1 = DomainControlId::from_bytes([0x02; 32]);
        let c2 = DomainControlId::from_bytes([0x03; 32]);

        let mut g = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            a_dev,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: dom,
                    topology: DomainTopology::Root,
                    founder: alice,
                },
                initial_members: BTreeMap::from([(bob, GrantableRole::Editor)]),
            },
        );
        g.key_epoch = KeyEpochTransition::Establish {
            commit: ContentHash::from_bytes([0x77; 32]),
            distribution: None,
        };
        let mut st = DomainState::from_genesis_verified(g, c0, &users, None).expect("g");

        // 1. RemoveMember with KeyEpochTransition::Inherit -> rejected.
        let no_rot = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RemoveMember { user: bob },
        );
        assert_eq!(
            st.apply_control_verified(no_rot, c1, &users, None, false),
            Err(KernelError::InvalidControlChain)
        );

        // 2. RemoveMember with Establish (no key distribution) -> rejected.
        let mut no_kd = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RemoveMember { user: bob },
        );
        no_kd.key_epoch = KeyEpochTransition::Establish {
            commit: ContentHash::from_bytes([0x88; 32]),
            distribution: None,
        };
        assert_eq!(
            st.apply_control_verified(no_kd, c1, &users, None, false),
            Err(KernelError::InvalidControlChain)
        );

        // 3. RemoveMember with all-zero commit -> rejected.
        let zero_commit = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RemoveMember { user: bob },
            &[a_dev],
            0x00,
        );
        assert_eq!(
            st.apply_control_verified(zero_commit, c1, &users, None, false),
            Err(KernelError::InvalidControlChain)
        );

        // 4. RemoveMember reusing genesis commit [0x77; 32] -> rejected.
        let reused_commit = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RemoveMember { user: bob },
            &[a_dev],
            0x77,
        );
        assert_eq!(
            st.apply_control_verified(reused_commit, c1, &users, None, false),
            Err(KernelError::InvalidControlChain)
        );

        // 5. Valid rotation succeeds, and subsequent RotatePhase reusing ancestor commit [0x77; 32] fails.
        let ok_rot = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RemoveMember { user: bob },
            &[a_dev],
            0x88,
        );
        st.apply_control_verified(ok_rot, c1, &users, None, false)
            .expect("ok rot");
        let rollback_commit = test_rot_ctrl(
            dom,
            &[c1],
            2,
            0,
            None,
            a_dev,
            DomainControlOp::RotatePhase,
            &[a_dev],
            0x77,
        );
        assert_eq!(
            st.apply_control_verified(rollback_commit, c2, &users, None, false),
            Err(KernelError::InvalidControlChain)
        );
    }

    #[test]
    fn managed_child_parent_demotion_and_preempted_anchor_preempt_child_branches() {
        let owner = UserId::from_bytes([1; 32]);
        let mgr1 = UserId::from_bytes([2; 32]);
        let mgr2 = UserId::from_bytes([3; 32]);
        let o_dev = DeviceRef {
            user: owner,
            device: DeviceId::from_bytes([11; 32]),
        };
        let m1_dev = DeviceRef {
            user: mgr1,
            device: DeviceId::from_bytes([12; 32]),
        };
        let m2_dev = DeviceRef {
            user: mgr2,
            device: DeviceId::from_bytes([13; 32]),
        };
        let users = test_users(&[
            (owner, &[o_dev.device]),
            (mgr1, &[m1_dev.device]),
            (mgr2, &[m2_dev.device]),
        ]);
        let parent_id = AccessDomainId::from_bytes([0xE0; 32]);
        let child_id = AccessDomainId::from_bytes([0xE1; 32]);
        let p0 = DomainControlId::from_bytes([0x01; 32]);
        let p_demote_m1 = DomainControlId::from_bytes([0x02; 32]);
        let p_m1_branch = DomainControlId::from_bytes([0x03; 32]);
        let c0 = DomainControlId::from_bytes([0x10; 32]);
        let c_m1_fork = DomainControlId::from_bytes([0x11; 32]);
        let c_m2_adv = DomainControlId::from_bytes([0x12; 32]);
        let c_m1_bad_anchor = DomainControlId::from_bytes([0x13; 32]);

        let mut parent = DomainState::from_genesis_verified(
            test_ctrl(
                parent_id,
                &[],
                0,
                0,
                None,
                o_dev,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain: parent_id,
                        topology: DomainTopology::Root,
                        founder: owner,
                    },
                    initial_members: BTreeMap::from([
                        (mgr1, GrantableRole::Manager),
                        (mgr2, GrantableRole::Manager),
                    ]),
                },
            ),
            p0,
            &users,
            None,
        )
        .expect("parent");
        let mut child = DomainState::from_genesis_verified(
            test_ctrl(
                child_id,
                &[],
                0,
                0,
                Some(p0),
                o_dev,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain: child_id,
                        topology: DomainTopology::ManagedChild {
                            parent_domain: parent_id,
                            parent_control_anchor: p0,
                        },
                        founder: owner,
                    },
                    initial_members: BTreeMap::from([
                        (mgr1, GrantableRole::Manager),
                        (mgr2, GrantableRole::Manager),
                    ]),
                },
            ),
            c0,
            &users,
            Some(&parent),
        )
        .expect("child");

        // M1 creates a parent branch `p_m1_branch` and two child ops (one at `p0`, one at `p_m1_branch`).
        parent
            .apply_control_verified(
                test_ctrl(
                    parent_id,
                    &[p0],
                    1,
                    0,
                    None,
                    m1_dev,
                    DomainControlOp::SetDomainMeta {
                        label: Some("m1-parent-branch".into()),
                        app_tag: None,
                    },
                ),
                p_m1_branch,
                &users,
                None,
                false,
            )
            .expect("p_m1_branch");
        child
            .apply_control_verified(
                test_ctrl(
                    child_id,
                    &[c0],
                    1,
                    0,
                    Some(p0),
                    m1_dev,
                    DomainControlOp::SetDomainMeta {
                        label: Some("m1-child-fork".into()),
                        app_tag: None,
                    },
                ),
                c_m1_fork,
                &users,
                Some(&parent),
                false,
            )
            .expect("c_m1_fork");
        child
            .apply_control_verified(
                test_ctrl(
                    child_id,
                    &[c0],
                    1,
                    0,
                    Some(p_m1_branch),
                    m1_dev,
                    DomainControlOp::SetDomainMeta {
                        label: Some("m1-anchored-branch".into()),
                        app_tag: None,
                    },
                ),
                c_m1_bad_anchor,
                &users,
                Some(&parent),
                false,
            )
            .expect("c_m1_bad_anchor");

        // Parent Owner demotes M1 to Editor (preempting `p_m1_branch` in parent).
        parent
            .apply_control_verified(
                test_ctrl(
                    parent_id,
                    &[p0],
                    1,
                    0,
                    None,
                    o_dev,
                    DomainControlOp::SetMemberRole {
                        user: mgr1,
                        role: GrantableRole::Editor,
                    },
                ),
                p_demote_m1,
                &users,
                None,
                false,
            )
            .expect("demote m1");
        assert!(parent.is_phase_preempted(p_m1_branch));

        // 1. `refresh_with_parent` MUST return a delta invalidating `c_m1_bad_anchor` (anchored to preempted `p_m1_branch`)!
        let refresh_delta = child
            .refresh_with_parent(Some(&parent))
            .expect("refresh must emit eviction delta");
        assert!(
            refresh_delta
                .newly_invalidated_phases
                .contains(&c_m1_bad_anchor)
        );
        assert!(child.is_phase_preempted(c_m1_bad_anchor));

        // 2. Peer Manager M2 (Tier 2!) advances child anchor to `p_demote_m1`:
        //    parent Manager demotion MUST preempt M1's concurrent child branch `c_m1_fork`!
        let adv_delta = child
            .apply_control_verified(
                test_ctrl(
                    child_id,
                    &[c0],
                    1,
                    0,
                    Some(p_demote_m1),
                    m2_dev,
                    DomainControlOp::AdvanceParentAnchor,
                ),
                c_m2_adv,
                &users,
                Some(&parent),
                false,
            )
            .expect("m2 advance");
        assert!(adv_delta.newly_invalidated_phases.contains(&c_m1_fork));
        assert!(child.is_phase_preempted(c_m1_fork));
    }

    fn test_root_spec(domain: AccessDomainId, founder: UserId) -> DomainGenesisV1 {
        DomainGenesisV1 {
            domain,
            topology: DomainTopology::Root,
            founder,
        }
    }

    fn test_users_from_devs(devs: &[DeviceRef]) -> BTreeMap<UserId, UserControlState> {
        let mut by_user: BTreeMap<UserId, Vec<DeviceId>> = BTreeMap::new();
        for d in devs {
            by_user.entry(d.user).or_default().push(d.device);
        }
        let mut users = BTreeMap::new();
        for (u, ds) in by_user {
            users.insert(u, UserControlState::from_test_active_devices(u, &ds));
        }
        users
    }

    fn test_open_grant(grant_id: InvitationId, issuer: DeviceRef, max_uses: u32) -> JoinGrantSpec {
        JoinGrantSpec {
            grant_id,
            issuer,
            role: GrantableRole::Editor,
            audience: crate::ceremony::GrantAudience::Open {
                max_uses: std::num::NonZeroU32::new(max_uses),
            },
            expires_at_unix_secs: None,
        }
    }

    fn assert_domain_state_matches_bruteforce(
        st: &DomainState,
        parent: Option<&DomainState>,
        all_users: &[UserId],
    ) {
        let all_ids: BTreeSet<DomainControlId> = st.nodes.keys().copied().collect();
        let brute = evaluate_cone(&st.genesis, st.genesis_id, &st.nodes, &all_ids, parent)
            .expect("brute-force cone evaluation");
        assert_eq!(
            st.head_eval, brute,
            "incremental head_eval MUST match full brute-force evaluate_cone"
        );

        let all_cids: Vec<DomainControlId> = st.nodes.keys().copied().collect();
        for &cid in &all_cids {
            let past = collect_past(&st.nodes, std::iter::once(cid));
            let past_eval = evaluate_cone(&st.genesis, st.genesis_id, &st.nodes, &past, parent)
                .expect("past cone evaluation");
            assert_eq!(
                st.owner_at(cid, parent),
                Some(past_eval.current_owner),
                "owner_at({cid:?}) mismatch"
            );
            assert_eq!(
                st.owner_epoch_at(cid, parent),
                Some(past_eval.owner_epoch),
                "owner_epoch_at({cid:?}) mismatch"
            );
            for &u in all_users {
                assert_eq!(
                    st.member_role_at(cid, u, parent),
                    past_eval.members.get(&u).copied(),
                    "member_role_at({cid:?}, {u:?}) mismatch"
                );
                let expected_eff = if st.head_eval.preempted_phases.contains(&cid) {
                    None
                } else {
                    let r = past_eval.members.get(&u).copied();
                    match (r, parent) {
                        (Some(child_role), Some(p)) if st.genesis.is_managed_child() => p
                            .member_role_at(
                                st.nodes
                                    .get(&cid)
                                    .and_then(|n| n.record.parent_control_anchor)
                                    .unwrap_or_else(|| {
                                        st.genesis.parent_control_anchor().expect("anchor")
                                    }),
                                u,
                                None,
                            )
                            .map(|pr| child_role.intersect(pr)),
                        (r, _) => r,
                    }
                };
                assert_eq!(
                    st.effective_role_at_phase(u, cid, parent),
                    expected_eff,
                    "effective_role_at_phase({u:?}, {cid:?}) mismatch"
                );
            }
            for &other in &all_cids {
                assert_eq!(
                    st.is_ancestor_or_eq(other, cid),
                    past.contains(&other),
                    "is_ancestor_or_eq({other:?}, {cid:?}) mismatch"
                );
            }
        }
    }

    #[test]
    fn fast_path_group_resurrection_and_history_seal_equivalence() {
        let dom = AccessDomainId::from_bytes([0x61; 32]);
        let alice = UserId::from_bytes([1; 32]);
        let mgr = UserId::from_bytes([2; 32]);
        let bob = UserId::from_bytes([3; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let m_dev = DeviceRef {
            user: mgr,
            device: DeviceId::from_bytes([22; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([33; 32]),
        };
        let users = test_users_from_devs(&[a_dev, m_dev, b_dev]);
        let group = GroupId::from_bytes([0xAB; 32]);

        let c0 = DomainControlId::from_bytes([10; 32]);
        let c1 = DomainControlId::from_bytes([11; 32]);
        let c2 = DomainControlId::from_bytes([12; 32]);
        let c3 = DomainControlId::from_bytes([13; 32]);
        let c_sib = DomainControlId::from_bytes([14; 32]);

        let spec = test_root_spec(dom, alice);
        let r0 = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            a_dev,
            DomainControlOp::Genesis {
                spec,
                initial_members: BTreeMap::new(),
            },
        );
        let r1 = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::SetGroupMember {
                group,
                user: bob,
                present: true,
            },
        );
        let r2 = test_ctrl(
            dom,
            &[c1],
            2,
            0,
            None,
            a_dev,
            DomainControlOp::SetMemberRole {
                user: bob,
                role: GrantableRole::Editor,
            },
        );
        let r3 = test_rot_ctrl(
            dom,
            &[c2],
            3,
            0,
            None,
            a_dev,
            DomainControlOp::SetGroupMember {
                group,
                user: bob,
                present: false,
            },
            &[a_dev, b_dev],
            0x41,
        );
        let r_sib = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("sib".into()),
                app_tag: None,
            },
        );

        let mut rep_a =
            DomainState::from_genesis_verified(r0.clone(), c0, &users, None).expect("genesis a");
        for (rec, cid) in [
            (r1.clone(), c1),
            (r2.clone(), c2),
            (r3.clone(), c3),
            (r_sib.clone(), c_sib),
        ] {
            rep_a
                .apply_control_verified(rec, cid, &users, None, false)
                .expect("apply a");
            assert_domain_state_matches_bruteforce(&rep_a, None, &[alice, mgr, bob]);
        }

        let mut rep_b =
            DomainState::from_genesis_verified(r0, c0, &users, None).expect("genesis b");
        for (rec, cid) in [(r1, c1), (r_sib, c_sib), (r2, c2), (r3, c3)] {
            rep_b
                .apply_control_verified(rec, cid, &users, None, false)
                .expect("apply b");
            assert_domain_state_matches_bruteforce(&rep_b, None, &[alice, mgr, bob]);
        }

        assert_eq!(
            rep_a, rep_b,
            "group resurrection & seal bit MUST converge identically across orders"
        );
        assert!(
            rep_a.sealed_phases().contains_key(&c_sib),
            "c3 removing bob from resurrected group MUST seal concurrent c_sib on both replicas"
        );

        // Concurrent Tier-2 RemoveMember(bob) || Tier-1 SetGroupMember(G, bob, true), merged by AdmitByGrant.
        let dom2 = AccessDomainId::from_bytes([0x62; 32]);
        let mut init2 = BTreeMap::new();
        init2.insert(mgr, GrantableRole::Manager);
        init2.insert(bob, GrantableRole::Editor);
        let g0 = DomainControlId::from_bytes([20; 32]);
        let g_issue = DomainControlId::from_bytes([21; 32]);
        let g_rm = DomainControlId::from_bytes([22; 32]);
        let g_grp = DomainControlId::from_bytes([23; 32]);
        let g_admit = DomainControlId::from_bytes([24; 32]);
        let grant_id = InvitationId::from_bytes([0x77; 32]);
        let grant = test_open_grant(grant_id, a_dev, 4);
        let mut st2 = DomainState::from_genesis_verified(
            test_ctrl(
                dom2,
                &[],
                0,
                0,
                None,
                a_dev,
                DomainControlOp::Genesis {
                    spec: test_root_spec(dom2, alice),
                    initial_members: init2,
                },
            ),
            g0,
            &users,
            None,
        )
        .expect("g0");
        st2.apply_control_verified(
            test_ctrl(
                dom2,
                &[g0],
                1,
                0,
                None,
                a_dev,
                DomainControlOp::IssueJoinGrant { grant },
            ),
            g_issue,
            &users,
            None,
            false,
        )
        .expect("g_issue");
        st2.apply_control_verified(
            test_rot_ctrl(
                dom2,
                &[g_issue],
                2,
                0,
                None,
                m_dev,
                DomainControlOp::RemoveMember { user: bob },
                &[a_dev, m_dev],
                0x42,
            ),
            g_rm,
            &users,
            None,
            false,
        )
        .expect("g_rm");
        st2.apply_control_verified(
            test_ctrl(
                dom2,
                &[g_issue],
                2,
                0,
                None,
                a_dev,
                DomainControlOp::SetGroupMember {
                    group,
                    user: bob,
                    present: true,
                },
            ),
            g_grp,
            &users,
            None,
            false,
        )
        .expect("g_grp");
        assert_domain_state_matches_bruteforce(&st2, None, &[alice, mgr, bob]);
        st2.apply_control_verified(
            test_ctrl(
                dom2,
                &[g_rm, g_grp],
                3,
                0,
                None,
                a_dev,
                DomainControlOp::AdmitByGrant {
                    grant_id,
                    user: bob,
                },
            ),
            g_admit,
            &users,
            None,
            false,
        )
        .expect("g_admit");
        assert_domain_state_matches_bruteforce(&st2, None, &[alice, mgr, bob]);
        assert!(
            st2.groups().get(&group).is_some_and(|s| s.contains(&bob)),
            "AdmitByGrant MUST resurrect Tier-1 SetGroupMember identically to brute-force evaluate_cone"
        );
    }

    #[test]
    fn fast_path_reissued_grant_after_preempted_issue_and_revoke_equivalence() {
        let dom = AccessDomainId::from_bytes([0x63; 32]);
        let alice = UserId::from_bytes([1; 32]);
        let mgr1 = UserId::from_bytes([2; 32]);
        let mgr2 = UserId::from_bytes([3; 32]);
        let dave = UserId::from_bytes([4; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let m1_dev = DeviceRef {
            user: mgr1,
            device: DeviceId::from_bytes([22; 32]),
        };
        let m2_dev = DeviceRef {
            user: mgr2,
            device: DeviceId::from_bytes([33; 32]),
        };
        let d_dev = DeviceRef {
            user: dave,
            device: DeviceId::from_bytes([44; 32]),
        };
        let users = test_users_from_devs(&[a_dev, m1_dev, m2_dev, d_dev]);
        let mut init = BTreeMap::new();
        init.insert(mgr1, GrantableRole::Manager);
        init.insert(mgr2, GrantableRole::Manager);

        let c0 = DomainControlId::from_bytes([30; 32]);
        let c1 = DomainControlId::from_bytes([31; 32]);
        let c2 = DomainControlId::from_bytes([32; 32]);
        let c3 = DomainControlId::from_bytes([33; 32]);
        let c4 = DomainControlId::from_bytes([34; 32]);
        let c5 = DomainControlId::from_bytes([35; 32]);
        let c_extra = DomainControlId::from_bytes([36; 32]);
        let grant_id = InvitationId::from_bytes([0x88; 32]);
        let grant_m1 = test_open_grant(grant_id, m1_dev, 4);
        let grant_a = test_open_grant(grant_id, a_dev, 4);

        let r0 = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            a_dev,
            DomainControlOp::Genesis {
                spec: test_root_spec(dom, alice),
                initial_members: init,
            },
        );
        let r1 = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            m1_dev,
            DomainControlOp::IssueJoinGrant { grant: grant_m1 },
        );
        let r2 = test_ctrl(
            dom,
            &[c1],
            2,
            0,
            None,
            m2_dev,
            DomainControlOp::RevokeJoinGrant { grant_id },
        );
        let r3 = test_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::SetMemberRole {
                user: mgr1,
                role: GrantableRole::Editor,
            },
        );
        let r4 = test_ctrl(
            dom,
            &[c2, c3],
            3,
            0,
            None,
            a_dev,
            DomainControlOp::IssueJoinGrant { grant: grant_a },
        );
        let r5 = test_ctrl(
            dom,
            &[c4],
            4,
            0,
            None,
            a_dev,
            DomainControlOp::AdmitByGrant {
                grant_id,
                user: dave,
            },
        );
        let r_extra = test_ctrl(
            dom,
            &[c3],
            2,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("extra".into()),
                app_tag: None,
            },
        );

        let mut rep_a =
            DomainState::from_genesis_verified(r0.clone(), c0, &users, None).expect("rep_a");
        for (rec, cid) in [
            (r1.clone(), c1),
            (r2.clone(), c2),
            (r3.clone(), c3),
            (r4.clone(), c4),
        ] {
            rep_a
                .apply_control_verified(rec, cid, &users, None, false)
                .expect("apply a");
            assert_domain_state_matches_bruteforce(&rep_a, None, &[alice, mgr1, mgr2, dave]);
        }
        let res_a = rep_a.apply_control_verified(r5.clone(), c5, &users, None, false);

        let mut rep_b = DomainState::from_genesis_verified(r0, c0, &users, None).expect("rep_b");
        for (rec, cid) in [(r1, c1), (r2, c2), (r3, c3), (r_extra, c_extra), (r4, c4)] {
            rep_b
                .apply_control_verified(rec, cid, &users, None, false)
                .expect("apply b");
            assert_domain_state_matches_bruteforce(&rep_b, None, &[alice, mgr1, mgr2, dave]);
        }
        let res_b = rep_b.apply_control_verified(r5, c5, &users, None, false);

        assert_eq!(
            res_a.err(),
            Some(KernelError::Unauthorized),
            "re-issued grant shadowed by non-preempted RevokeJoinGrant MUST reject AdmitByGrant"
        );
        assert_eq!(
            res_b.err(),
            Some(KernelError::Unauthorized),
            "both replicas MUST deterministically reject AdmitByGrant"
        );
    }

    #[test]
    fn cone_dag_index_spine_and_suffix_sealed_phases_boundaries() {
        let dom = AccessDomainId::from_bytes([0x64; 32]);
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let carol = UserId::from_bytes([3; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([22; 32]),
        };
        let c_dev = DeviceRef {
            user: carol,
            device: DeviceId::from_bytes([33; 32]),
        };
        let users = test_users_from_devs(&[a_dev, b_dev, c_dev]);
        let mut init = BTreeMap::new();
        init.insert(bob, GrantableRole::Manager);
        init.insert(carol, GrantableRole::Editor);

        let c0 = DomainControlId::from_bytes([40; 32]);
        let c1_spine_seal = DomainControlId::from_bytes([41; 32]);
        let c2_spine_meta = DomainControlId::from_bytes([42; 32]);
        let c3_suf_seal_a = DomainControlId::from_bytes([43; 32]);
        let c3_suf_seal_b = DomainControlId::from_bytes([44; 32]);
        let c3_suf_nonseal = DomainControlId::from_bytes([45; 32]);
        let c4_skip_edge = DomainControlId::from_bytes([46; 32]);

        let rec_1 = RecordId::from_bytes([0xA1; 32]);
        let rec_2 = RecordId::from_bytes([0xA2; 32]);
        let rec_3 = RecordId::from_bytes([0xA3; 32]);

        let mut st = DomainState::from_genesis_verified(
            test_ctrl(
                dom,
                &[],
                0,
                0,
                None,
                a_dev,
                DomainControlOp::Genesis {
                    spec: test_root_spec(dom, alice),
                    initial_members: init,
                },
            ),
            c0,
            &users,
            None,
        )
        .expect("c0");

        let obj = ObjectId::from_bytes([0x40; 32]);
        let tip = |r: RecordId| ObjectFrontierTipV1 {
            object: obj,
            tip: r,
        };

        // Spine sealer at depth 1 sealing {rec_1}
        let mut r1 = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RotatePhase,
            &[a_dev, b_dev, c_dev],
            0x51,
        );
        r1.history_seal = Some(HistorySealV1::Inline(
            BoundedCanonicalSet::singleton(tip(rec_1)).expect("seal"),
        ));
        st.apply_control_verified(r1, c1_spine_seal, &users, None, false)
            .expect("c1");

        // Spine non-sealer at depth 2
        st.apply_control_verified(
            test_ctrl(
                dom,
                &[c1_spine_seal],
                2,
                0,
                None,
                a_dev,
                DomainControlOp::SetDomainMeta {
                    label: Some("mid".into()),
                    app_tag: None,
                },
            ),
            c2_spine_meta,
            &users,
            None,
            false,
        )
        .expect("c2");

        // Two concurrent suffix sealers at depth 3 (intersecting {rec_2, rec_3} & {rec_2} == {rec_2})
        // plus one concurrent non-sealing suffix branch whose epoch root MUST be `c1_spine_seal`.
        let mut r3a = test_rot_ctrl(
            dom,
            &[c2_spine_meta],
            3,
            0,
            None,
            a_dev,
            DomainControlOp::RotatePhase,
            &[a_dev, b_dev, c_dev],
            0x52,
        );
        r3a.history_seal = Some(HistorySealV1::Inline(
            BoundedCanonicalSet::try_new(vec![tip(rec_2), tip(rec_3)]).expect("seal"),
        ));
        let mut r3b = test_rot_ctrl(
            dom,
            &[c2_spine_meta],
            3,
            0,
            None,
            b_dev,
            DomainControlOp::RotatePhase,
            &[a_dev, b_dev, c_dev],
            0x53,
        );
        r3b.history_seal = Some(HistorySealV1::Inline(
            BoundedCanonicalSet::singleton(tip(rec_2)).expect("seal"),
        ));
        let r3c = test_ctrl(
            dom,
            &[c2_spine_meta],
            3,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("nonseal-suf".into()),
                app_tag: None,
            },
        );
        // Transitive skip-edge back to c0 alongside c3_suf_seal_a: clamps `spine_len` to 1!
        let r4_skip = test_ctrl(
            dom,
            &[c0, c3_suf_seal_a],
            4,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("skip".into()),
                app_tag: None,
            },
        );

        for (rec, cid) in [
            (r3a, c3_suf_seal_a),
            (r3b, c3_suf_seal_b),
            (r3c, c3_suf_nonseal),
            (r4_skip, c4_skip_edge),
        ] {
            st.apply_control_verified(rec, cid, &users, None, false)
                .expect("apply suffix");
            assert_domain_state_matches_bruteforce(&st, None, &[alice, bob, carol]);
        }

        // c0 is sealed by c1_spine_seal ({rec_1}); c1_spine_seal, c2_spine_meta, and concurrent
        // non-sealing c3_suf_nonseal are all sealed by intersection of c3_suf_seal_a & c3_suf_seal_b ({rec_2})!
        let eval_root_tips = |phase: DomainControlId| -> BTreeSet<RecordId> {
            st.sealed_phases()
                .get(&phase)
                .expect("sealed phase")
                .evaluate_object(obj, |_| Some(&[]))
                .included
        };
        assert_eq!(eval_root_tips(c0), BTreeSet::from([rec_1]));
        assert_eq!(eval_root_tips(c1_spine_seal), BTreeSet::from([rec_2]));
        assert_eq!(eval_root_tips(c2_spine_meta), BTreeSet::from([rec_2]));
        assert_eq!(eval_root_tips(c3_suf_nonseal), BTreeSet::from([rec_2]));
    }

    #[test]
    fn differential_domain_state_matches_bruteforce_evaluate_cone_across_topologies_and_orders() {
        let dom = AccessDomainId::from_bytes([0x65; 32]);
        let u0 = UserId::from_bytes([1; 32]);
        let u1 = UserId::from_bytes([2; 32]);
        let u2 = UserId::from_bytes([3; 32]);
        let u3 = UserId::from_bytes([4; 32]);
        let u4 = UserId::from_bytes([5; 32]);
        let all_users = [u0, u1, u2, u3, u4];
        let devs: Vec<DeviceRef> = all_users
            .iter()
            .enumerate()
            .map(|(i, &u)| DeviceRef {
                user: u,
                device: DeviceId::from_bytes([10 + u8::try_from(i).expect("u8"); 32]),
            })
            .collect();
        let users = test_users_from_devs(&devs);

        let cid = |tag: u8| DomainControlId::from_bytes([0xC0 + tag; 32]);
        let grp = GroupId::from_bytes([0xD1; 32]);
        let grant_id = InvitationId::from_bytes([0xE1; 32]);

        let mut init = BTreeMap::new();
        init.insert(u1, GrantableRole::Manager);
        init.insert(u2, GrantableRole::Manager);
        init.insert(u3, GrantableRole::Editor);
        let r0 = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            devs[0],
            DomainControlOp::Genesis {
                spec: test_root_spec(dom, u0),
                initial_members: init,
            },
        );
        let mut base_st =
            DomainState::from_genesis_verified(r0.clone(), cid(0), &users, None).expect("r0");

        // Build a rich branching, merging, skip-edge, preemption, group, grant, and ownership-transfer DAG!
        let mut dag_steps: Vec<(DomainControlRecordV1, DomainControlId)> = Vec::new();
        let grant = test_open_grant(grant_id, devs[0], 3);
        // Linear spine 0 -> 1 -> 2 -> 3
        dag_steps.push((
            test_ctrl(
                dom,
                &[cid(0)],
                1,
                0,
                None,
                devs[0],
                DomainControlOp::IssueJoinGrant { grant },
            ),
            cid(1),
        ));
        dag_steps.push((
            test_ctrl(
                dom,
                &[cid(1)],
                2,
                0,
                None,
                devs[0],
                DomainControlOp::SetGroupMember {
                    group: grp,
                    user: u4,
                    present: true,
                },
            ),
            cid(2),
        ));
        dag_steps.push((
            test_ctrl(
                dom,
                &[cid(2)],
                3,
                0,
                None,
                devs[1],
                DomainControlOp::AdmitByGrant { grant_id, user: u4 },
            ),
            cid(3),
        ));
        // Concurrent fork off depth 3:
        //  - cid(4): Manager u1 demotes u3 to Viewer
        //  - cid(5): Owner u0 demotes u1 to Editor (preempting cid(4)!)
        //  - cid(6): Manager u2 removes u4 (rotates)
        dag_steps.push((
            test_ctrl(
                dom,
                &[cid(3)],
                4,
                0,
                None,
                devs[1],
                DomainControlOp::SetMemberRole {
                    user: u3,
                    role: GrantableRole::Viewer,
                },
            ),
            cid(4),
        ));
        dag_steps.push((
            test_ctrl(
                dom,
                &[cid(3)],
                4,
                0,
                None,
                devs[0],
                DomainControlOp::SetMemberRole {
                    user: u1,
                    role: GrantableRole::Editor,
                },
            ),
            cid(5),
        ));
        dag_steps.push((
            test_rot_ctrl(
                dom,
                &[cid(3)],
                4,
                0,
                None,
                devs[2],
                DomainControlOp::RemoveMember { user: u4 },
                &[devs[0], devs[1], devs[2], devs[3]],
                0x61,
            ),
            cid(6),
        ));
        // Merge + skip-edge back to cid(1) + re-admit u4 across divergent unsealed epochs
        // (cid(5) on epoch 0x01 and cid(6) on epoch 0x61): MUST rotate!
        dag_steps.push((
            test_rot_ctrl(
                dom,
                &[cid(1), cid(4), cid(5), cid(6)],
                5,
                0,
                None,
                devs[0],
                DomainControlOp::SetMemberRole {
                    user: u4,
                    role: GrantableRole::Editor,
                },
                &[devs[0], devs[1], devs[2], devs[3], devs[4]],
                0x63,
            ),
            cid(7),
        ));
        dag_steps.push((
            test_rot_ctrl(
                dom,
                &[cid(7)],
                6,
                1,
                None,
                devs[0],
                DomainControlOp::TransferOwnership { new_owner: u2 },
                &[devs[0], devs[1], devs[2], devs[3], devs[4]],
                0x62,
            ),
            cid(8),
        ));
        // New owner u2 modifies label & removes u4 from group
        dag_steps.push((
            test_ctrl(
                dom,
                &[cid(8)],
                7,
                1,
                None,
                devs[2],
                DomainControlOp::SetDomainMeta {
                    label: Some("post-transfer".into()),
                    app_tag: Some("app.test".into()),
                },
            ),
            cid(9),
        ));

        for (rec, id) in &dag_steps {
            base_st
                .apply_control_verified(rec.clone(), *id, &users, None, false)
                .expect("apply canonical");
            assert_domain_state_matches_bruteforce(&base_st, None, &all_users);
        }

        // Replay in 24 distinct deterministic topological orders (permuting the concurrent fork
        // {cid(4), cid(5), cid(6)} and validating exact DomainState == DomainState convergence!).
        let fork_perms: [[usize; 3]; 6] = [
            [3, 4, 5],
            [3, 5, 4],
            [4, 3, 5],
            [4, 5, 3],
            [5, 3, 4],
            [5, 4, 3],
        ];
        for perm in fork_perms {
            let mut order = vec![0usize, 1, 2];
            order.extend_from_slice(&perm);
            order.extend_from_slice(&[6, 7, 8]);
            let mut rep = DomainState::from_genesis_verified(r0.clone(), cid(0), &users, None)
                .expect("rep r0");
            for idx in order {
                let (rec, id) = &dag_steps[idx];
                rep.apply_control_verified(rec.clone(), *id, &users, None, false)
                    .expect("apply perm");
                assert_domain_state_matches_bruteforce(&rep, None, &all_users);
            }
            assert_eq!(
                rep, base_st,
                "DomainState MUST be 100% identical across all topological arrival orders"
            );
        }
    }

    #[test]
    fn non_rotating_inherit_rejects_epoch_rollback_divergent_merge_and_local_decode_asymmetry() {
        let dom = AccessDomainId::from_bytes([0xA1; 32]);
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([11; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([12; 32]),
        };
        let users = test_users_from_devs(&[a_dev, b_dev]);
        let c0 = DomainControlId::from_bytes([0x01; 32]);
        let c1_rot_a = DomainControlId::from_bytes([0x02; 32]);
        let c1_rot_b = DomainControlId::from_bytes([0x03; 32]);
        let c2_merge = DomainControlId::from_bytes([0x04; 32]);
        let c2_rot_merge = DomainControlId::from_bytes([0x05; 32]);

        let g = test_ctrl(
            dom,
            &[],
            0,
            0,
            None,
            a_dev,
            DomainControlOp::Genesis {
                spec: test_root_spec(dom, alice),
                initial_members: BTreeMap::from([(bob, GrantableRole::Manager)]),
            },
        );
        let mut st = DomainState::from_genesis_verified(g, c0, &users, None).expect("genesis");

        // Two concurrent rotations creating divergent unsealed epochs (0x22 vs 0x44).
        let rot_a = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            a_dev,
            DomainControlOp::RotatePhase,
            &[a_dev, b_dev],
            0x22,
        );
        let rot_b = test_rot_ctrl(
            dom,
            &[c0],
            1,
            0,
            None,
            b_dev,
            DomainControlOp::RotatePhase,
            &[a_dev, b_dev],
            0x44,
        );
        st.apply_control_verified(rot_a, c1_rot_a, &users, None, false)
            .expect("rot_a");
        st.apply_control_verified(rot_b, c1_rot_b, &users, None, false)
            .expect("rot_b");
        assert!(st.has_divergent_unsealed_epochs(&[c1_rot_a, c1_rot_b], None));

        // 1. Merging divergent unsealed epochs via Inherit MUST fail closed.
        let bad_merge = test_ctrl(
            dom,
            &[c1_rot_a, c1_rot_b],
            2,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("bad-inherit".into()),
                app_tag: None,
            },
        );
        assert_eq!(
            st.apply_control_verified(bad_merge, c2_merge, &users, None, false),
            Err(KernelError::InvalidControlChain)
        );

        // 2. Non-Genesis record attempting to use KeyEpochTransition::Establish MUST fail closed
        //    at both apply and canonical wire decode boundaries.
        let mut bad_est = test_ctrl(
            dom,
            &[c1_rot_a],
            2,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("rollback".into()),
                app_tag: None,
            },
        );
        bad_est.key_epoch = KeyEpochTransition::Establish {
            commit: ContentHash::from_bytes([0x01; 32]),
            distribution: None,
        };
        assert_eq!(
            st.apply_control_verified(bad_est.clone(), c2_merge, &users, None, false),
            Err(KernelError::InvalidControlChain)
        );
        assert!(
            DomainControlRecordV1::from_canonical_bytes(&bad_est.to_canonical_bytes()).is_err()
        );

        // 3. Merging divergent unsealed epochs WITH Rotate succeeds cleanly.
        let good_merge = test_rot_ctrl(
            dom,
            &[c1_rot_a, c1_rot_b],
            2,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("rotated-merge".into()),
                app_tag: None,
            },
            &[a_dev, b_dev],
            0x33,
        );
        st.apply_control_verified(good_merge, c2_rot_merge, &users, None, false)
            .expect("rotated merge");
        assert_eq!(
            st.effective_phase_secret_commit(c2_rot_merge),
            Some(ContentHash::from_bytes([0x33; 32]))
        );

        // 4. Decode-vs-apply symmetry: self-parenting DomainGenesisV1, oversized label, oversized envelope.
        let self_parent = DomainGenesisV1 {
            domain: dom,
            topology: DomainTopology::ManagedChild {
                parent_domain: dom,
                parent_control_anchor: c0,
            },
            founder: alice,
        };
        assert!(DomainGenesisV1::from_canonical_bytes(&self_parent.to_canonical_bytes()).is_err());

        let long_label = test_ctrl(
            dom,
            &[c2_rot_merge],
            3,
            0,
            None,
            a_dev,
            DomainControlOp::SetDomainMeta {
                label: Some("x".repeat(MAX_DOMAIN_LABEL_BYTES + 1)),
                app_tag: None,
            },
        );
        assert_eq!(
            st.apply_control_verified(
                long_label.clone(),
                DomainControlId::from_bytes([0x06; 32]),
                &users,
                None,
                false
            ),
            Err(KernelError::InvalidControlChain)
        );
        assert!(
            DomainControlRecordV1::from_canonical_bytes(&long_label.to_canonical_bytes()).is_err()
        );

        let oversized_env = HpkeBox::from_parts(
            [0x44; 32],
            vec![0x55; MAX_GRANT_PHASE_ACCESS_ENVELOPE_BYTES + 1],
        )
        .expect("box");
        let bad_grant = test_ctrl(
            dom,
            &[c2_rot_merge],
            3,
            0,
            None,
            a_dev,
            DomainControlOp::GrantPhaseAccess {
                target_phase: c0,
                recipient: b_dev,
                envelope: oversized_env,
            },
        );
        assert_eq!(
            st.apply_control_verified(
                bad_grant.clone(),
                DomainControlId::from_bytes([0x07; 32]),
                &users,
                None,
                false
            ),
            Err(KernelError::InvalidControlChain)
        );
        assert!(
            DomainControlRecordV1::from_canonical_bytes(&bad_grant.to_canonical_bytes()).is_err()
        );
    }

    #[test]
    fn managed_child_fails_closed_without_parent_and_rejects_single_node_strip_and_readd() {
        let parent_id = AccessDomainId::from_bytes([0xB1; 32]);
        let child_id = AccessDomainId::from_bytes([0xB2; 32]);
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([21; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([22; 32]),
        };
        let users = test_users_from_devs(&[a_dev, b_dev]);

        let p0 = DomainControlId::from_bytes([0x10; 32]);
        let p1_remove = DomainControlId::from_bytes([0x11; 32]);
        let p2_readd = DomainControlId::from_bytes([0x12; 32]);
        let c0 = DomainControlId::from_bytes([0x20; 32]);
        let c1_grp = DomainControlId::from_bytes([0x21; 32]);
        let c2_attack = DomainControlId::from_bytes([0x22; 32]);
        let grp = GroupId::from_bytes([0x30; 32]);

        let mut parent = DomainState::from_genesis_verified(
            test_ctrl(
                parent_id,
                &[],
                0,
                0,
                None,
                a_dev,
                DomainControlOp::Genesis {
                    spec: test_root_spec(parent_id, alice),
                    initial_members: BTreeMap::from([(bob, GrantableRole::Editor)]),
                },
            ),
            p0,
            &users,
            None,
        )
        .expect("parent genesis");

        let mut child = DomainState::from_genesis_verified(
            test_ctrl(
                child_id,
                &[],
                0,
                0,
                Some(p0),
                a_dev,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain: child_id,
                        topology: DomainTopology::ManagedChild {
                            parent_domain: parent_id,
                            parent_control_anchor: p0,
                        },
                        founder: alice,
                    },
                    initial_members: BTreeMap::from([(bob, GrantableRole::Editor)]),
                },
            ),
            c0,
            &users,
            Some(&parent),
        )
        .expect("child genesis");

        child
            .apply_control_verified(
                test_ctrl(
                    child_id,
                    &[c0],
                    1,
                    0,
                    Some(p0),
                    a_dev,
                    DomainControlOp::SetGroupMember {
                        group: grp,
                        user: bob,
                        present: true,
                    },
                ),
                c1_grp,
                &users,
                Some(&parent),
                false,
            )
            .expect("group add");

        // With parent present: all historical queries and cone evaluation succeed.
        assert_eq!(child.owner_at(c1_grp, Some(&parent)), Some(alice));
        assert_eq!(child.owner_epoch_at(c1_grp, Some(&parent)), Some(0));
        assert_eq!(
            child.member_role_at(c1_grp, bob, Some(&parent)),
            Some(Role::Editor)
        );
        assert!(child.is_user_in_group_at(c1_grp, grp, bob, Some(&parent)));
        assert!(!child.has_unrotated_parent_revocation(Some(&parent)));

        // With parent MISSING (`None`): EVERY evaluation & query MUST fail closed!
        let all_ids: BTreeSet<DomainControlId> = child.nodes.keys().copied().collect();
        assert_eq!(
            evaluate_cone(
                &child.genesis,
                child.genesis_id,
                &child.nodes,
                &all_ids,
                None
            ),
            None
        );
        assert!(child.has_unrotated_parent_revocation(None));
        assert_eq!(child.owner_at(c1_grp, None), None);
        assert_eq!(child.owner_epoch_at(c1_grp, None), None);
        assert_eq!(child.member_role_at(c1_grp, bob, None), None);
        assert!(!child.is_user_in_group_at(c1_grp, grp, bob, None));
        assert_eq!(child.effective_role(bob, None), None);
        assert_eq!(child.effective_role_at_phase(bob, c1_grp, None), None);

        // Parent removes Bob at p1_remove, then re-adds Bob at p2_readd.
        parent
            .apply_control_verified(
                test_rot_ctrl(
                    parent_id,
                    &[p0],
                    1,
                    0,
                    None,
                    a_dev,
                    DomainControlOp::RemoveMember { user: bob },
                    &[a_dev],
                    0x51,
                ),
                p1_remove,
                &users,
                None,
                false,
            )
            .expect("parent remove");
        parent
            .apply_control_verified(
                test_ctrl(
                    parent_id,
                    &[p1_remove],
                    2,
                    0,
                    None,
                    a_dev,
                    DomainControlOp::SetMemberRole {
                        user: bob,
                        role: GrantableRole::Editor,
                    },
                ),
                p2_readd,
                &users,
                None,
                false,
            )
            .expect("parent readd");

        // Child sees unrotated parent revocation (revoke-then-reinvite gap).
        assert!(child.has_unrotated_parent_revocation(Some(&parent)));

        // Single child node advancing parent anchor to p2_readd (which strips bob!) AND
        // simultaneously re-adding bob via SetMemberRole MUST be rejected!
        let strip_and_readd = test_rot_ctrl(
            child_id,
            &[c1_grp],
            2,
            0,
            Some(p2_readd),
            a_dev,
            DomainControlOp::SetMemberRole {
                user: bob,
                role: GrantableRole::Editor,
            },
            &[a_dev, b_dev],
            0x61,
        );
        assert_eq!(
            child.apply_control_verified(strip_and_readd, c2_attack, &users, Some(&parent), false),
            Err(KernelError::InvalidControlChain)
        );
    }

    #[test]
    fn dominator_snapshots_materialize_on_merges_and_recover_on_delayed_historical_fork() {
        let dom = AccessDomainId::from_bytes([0xC1; 32]);
        let alice = UserId::from_bytes([1; 32]);
        let bob = UserId::from_bytes([2; 32]);
        let carol = UserId::from_bytes([3; 32]);
        let a_dev = DeviceRef {
            user: alice,
            device: DeviceId::from_bytes([31; 32]),
        };
        let b_dev = DeviceRef {
            user: bob,
            device: DeviceId::from_bytes([32; 32]),
        };
        let c_dev = DeviceRef {
            user: carol,
            device: DeviceId::from_bytes([33; 32]),
        };
        let users = test_users_from_devs(&[a_dev, b_dev, c_dev]);
        let cid = |n: u8| DomainControlId::from_bytes([0xD0 + n; 32]);

        let mut st = DomainState::from_genesis_verified(
            test_ctrl(
                dom,
                &[],
                0,
                0,
                None,
                a_dev,
                DomainControlOp::Genesis {
                    spec: test_root_spec(dom, alice),
                    initial_members: BTreeMap::from([
                        (bob, GrantableRole::Manager),
                        (carol, GrantableRole::Editor),
                    ]),
                },
            ),
            cid(0),
            &users,
            None,
        )
        .expect("genesis");
        assert_eq!(st.dominator_cache.boundaries, vec![cid(0)]);

        // Fork 1: cid(1) and cid(2) off cid(0) -> 2 tips, no new dominator yet.
        st.apply_control_verified(
            test_ctrl(
                dom,
                &[cid(0)],
                1,
                0,
                None,
                a_dev,
                DomainControlOp::SetDomainMeta {
                    label: Some("f1".into()),
                    app_tag: None,
                },
            ),
            cid(1),
            &users,
            None,
            false,
        )
        .expect("c1");
        st.apply_control_verified(
            test_ctrl(
                dom,
                &[cid(0)],
                1,
                0,
                None,
                b_dev,
                DomainControlOp::SetMemberRole {
                    user: carol,
                    role: GrantableRole::Viewer,
                },
            ),
            cid(2),
            &users,
            None,
            false,
        )
        .expect("c2");
        assert_eq!(st.tips.len(), 2);
        assert_domain_state_matches_bruteforce(&st, None, &[alice, bob, carol]);

        // Merge cid(3) over {cid(1), cid(2)} -> single tip! Materializes new dominator snapshot!
        st.apply_control_verified(
            test_ctrl(
                dom,
                &[cid(1), cid(2)],
                2,
                0,
                None,
                a_dev,
                DomainControlOp::SetDomainMeta {
                    label: Some("merged".into()),
                    app_tag: None,
                },
            ),
            cid(3),
            &users,
            None,
            false,
        )
        .expect("c3");
        assert_eq!(st.tips.len(), 1);
        assert!(st.dominator_cache.boundaries.contains(&cid(3)));
        assert!(st.dominator_cache.active_segment_ids.is_empty());
        assert_domain_state_matches_bruteforce(&st, None, &[alice, bob, carol]);

        // Post-merge fork cid(4) and cid(5) off cid(3): evaluated strictly from dominator cid(3)!
        st.apply_control_verified(
            test_ctrl(
                dom,
                &[cid(3)],
                3,
                0,
                None,
                a_dev,
                DomainControlOp::SetDomainMeta {
                    label: Some("post-a".into()),
                    app_tag: None,
                },
            ),
            cid(4),
            &users,
            None,
            false,
        )
        .expect("c4");
        st.apply_control_verified(
            test_ctrl(
                dom,
                &[cid(3)],
                3,
                0,
                None,
                b_dev,
                DomainControlOp::SetMemberRole {
                    user: carol,
                    role: GrantableRole::Editor,
                },
            ),
            cid(5),
            &users,
            None,
            false,
        )
        .expect("c5");
        assert_domain_state_matches_bruteforce(&st, None, &[alice, bob, carol]);

        // Delayed historical fork cid(6) branching off cid(0) (BEFORE dominator cid(3))!
        // Dominator cache MUST truncate losslessly and remain bit-identical to brute-force!
        st.apply_control_verified(
            test_ctrl(
                dom,
                &[cid(0)],
                1,
                0,
                None,
                a_dev,
                DomainControlOp::SetMemberRole {
                    user: bob,
                    role: GrantableRole::Editor,
                },
            ),
            cid(6),
            &users,
            None,
            false,
        )
        .expect("c6 delayed historical fork");
        assert!(!st.dominator_cache.boundaries.contains(&cid(3)));
        assert_domain_state_matches_bruteforce(&st, None, &[alice, bob, carol]);
    }

    #[test]
    fn frontier_seal_multi_clause_concurrent_sealer_intersection_matches_causal_past() {
        let obj = ObjectId::from_bytes([0xE0; 32]);
        let r0 = RecordId::from_bytes([0x01; 32]);
        let r1 = RecordId::from_bytes([0x02; 32]);
        let r2_a = RecordId::from_bytes([0x03; 32]);
        let r2_b = RecordId::from_bytes([0x04; 32]);
        let r_out = RecordId::from_bytes([0x05; 32]);

        let parents: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::from([
            (r0, vec![]),
            (r1, vec![r0]),
            (r2_a, vec![r1]),
            (r2_b, vec![r1]),
            (r_out, vec![r0]),
        ]);

        let seal_a = Arc::new(PhaseFrontierSeal::from_tips([ObjectFrontierTipV1 {
            object: obj,
            tip: r2_a,
        }]));
        let seal_b = Arc::new(PhaseFrontierSeal::from_tips([ObjectFrontierTipV1 {
            object: obj,
            tip: r2_b,
        }]));
        let combined = PhaseFrontierSeal::intersect([seal_a, seal_b]);

        let eval = combined.evaluate_object(obj, |rid| parents.get(&rid).map(Vec::as_slice));
        assert!(eval.complete);
        assert_eq!(eval.included, BTreeSet::from([r0, r1]));
        assert_eq!(eval.membership(r0), SealedMembership::Included);
        assert_eq!(eval.membership(r1), SealedMembership::Included);
        assert_eq!(eval.membership(r2_a), SealedMembership::Excluded);
        assert_eq!(eval.membership(r2_b), SealedMembership::Excluded);
        assert_eq!(eval.membership(r_out), SealedMembership::Excluded);
    }
}
