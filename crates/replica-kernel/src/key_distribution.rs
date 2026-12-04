//! Pure synchronous Content-Addressed Sharded HPKE Key Distribution Tree (10,000+ member Spaces).
//!
//! Design invariants:
//! - Deterministic sharding along complete `UserId` boundaries (`KEY_SHARD_TARGET_RECIPIENTS = 64`):
//!   a single user's devices are NEVER split across two shards, so locating any member's shard is
//!   an exact $O(\log S)$ range lookup over `[first_user, last_user]`.
//! - Acyclic dual-root 16-ary range-authenticated BLAKE3 Merkle tree:
//!   1. `plan_root`: commits to the deterministic `(domain, parents_digest, owner_epoch,
//!      phase_secret_commit, shard_ranges, recipient_sets)` plan BEFORE any HPKE encryption and
//!      is bound in every HPKE AAD.
//!   2. `shards_root`: 16-ary range-authenticated BLAKE3 Merkle root over sealed `KeyShardV1` leaves,
//!      signed inside `DomainControlRecordV1` via `KeyDistributionPayloadV1::External`.
//! - Decoupled from authority evaluation via the pure-value `RotationContext` contract.
//! - Small domains (`<= 64` recipients) use `KeyDistributionPayloadV1::Inline` (zero extra hops);
//!   large domains (`> 64` recipients) keep `DomainControlRecordV1` O(1) (~80 bytes) while each
//!   member fetches only its own ~6 KiB shard + ~1.2 KiB Merkle inclusion proof.
//! - Zero async, zero IO, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use protocol_core::{
    AccessDomainId, ContentHash, DecodeError, Decoder, DeviceRef, DomainControlId, Encoder,
    HpkeBox, HpkePublicKey, PhaseSecret, SchemaVersion, UserId, WireValue,
    derive_content_hash_wire, domain_separated_hash, hpke_seal,
};
use zeroize::Zeroizing;

use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlState};

/// Soft recipient-device target per shard along complete `UserId` boundaries.
pub const KEY_SHARD_TARGET_RECIPIENTS: usize = 64;

/// Maximum recipient devices carried inline in `KeyDistributionPayloadV1::Inline`.
pub const KEY_DIST_INLINE_MAX_RECIPIENTS: usize = KEY_SHARD_TARGET_RECIPIENTS;

/// Maximum recipient devices accepted inside a single decoded `KeyShardV1` (allows a single user
/// with >64 devices in their own dedicated shard while preventing unbounded DoS allocations).
pub const MAX_RECIPIENTS_PER_KEY_SHARD: usize = 1_024;

/// Branching factor of the range-authenticated BLAKE3 Merkle tree over key shards.
pub const KEY_SHARD_MERKLE_FANOUT: usize = 16;

/// Maximum Merkle tree depth (`16^4 = 65,536` shards -> ~4.2M recipient devices).
pub const MAX_KEY_SHARD_MERKLE_DEPTH: usize = 4;

/// Maximum total shards permitted in one sharded key distribution tree (`16^4`).
pub const MAX_KEY_SHARDS: u32 = 65_536;

const PURPOSE_KEY_DIST_PARENTS: &[u8] = b"spacekernel/key-dist-parents/v1";
const PURPOSE_KEY_DIST_PLAN_LEAF: &[u8] = b"spacekernel/key-dist-plan-leaf/v1";
const PURPOSE_KEY_DIST_PLAN_ROOT: &[u8] = b"spacekernel/key-dist-plan-root/v1";
const PURPOSE_KEY_DIST_HPKE_INFO: &[u8] = b"spacekernel/key-dist-hpke-info/v1";
const PURPOSE_KEY_DIST_HPKE_AAD: &[u8] = b"spacekernel/key-dist-hpke-aad/v1";
const PURPOSE_KEY_SHARD_LEAF: &[u8] = b"spacekernel/key-shard-leaf/v1";
const PURPOSE_KEY_SHARD_NODE: &[u8] = b"spacekernel/key-shard-node/v1";
const PURPOSE_GRANT_PHASE_INFO: &[u8] = b"spacekernel/grant-phase-access-info/v1";
const PURPOSE_GRANT_PHASE_AAD: &[u8] = b"spacekernel/grant-phase-access-aad/v1";

/// Pure-value decoupling contract emitted by `authority` and consumed by `key_distribution`.
/// Isolates authority DAG semantics from key-distribution mechanisms so future tree-based
/// rekeying schemes can plug in without modifying the authority DAG or data plane.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationContext {
    pub domain: AccessDomainId,
    pub parents_digest: ContentHash,
    pub owner_epoch: u64,
    pub requires_rotation: bool,
    /// True whenever a `Manager`/`Owner` is revoked/demoted, ownership transfers, or an explicit
    /// admin rotation occurs (signals future admin-tree key state invalidation).
    pub invalidates_admin_state: bool,
    pub owner: UserId,
    /// Post-transition member set; populated whenever `requires_rotation` is `true`
    /// (empty on non-rotating transitions and idempotent replays to avoid $O(N)$ allocations).
    pub post_members: BTreeSet<UserId>,
    pub revoked_users: BTreeSet<UserId>,
    pub added_users: BTreeSet<UserId>,
}

/// Computes the canonical digest over a sorted slice of causal parent `DomainControlId`s.
pub fn derive_parents_digest(parents: &[DomainControlId]) -> ContentHash {
    let mut enc = Encoder::with_capacity(parents.len().saturating_mul(34).saturating_add(16));
    enc.array(parents.len() as u64);
    for p in parents {
        p.encode(&mut enc);
    }
    ContentHash::from_bytes(domain_separated_hash(
        PURPOSE_KEY_DIST_PARENTS,
        &[enc.as_bytes()],
    ))
}

/// One sealed HPKE envelope targeting a specific `DeviceRef` inside a `KeyShardV1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardEntryV1 {
    pub recipient: DeviceRef,
    pub envelope: HpkeBox,
}

impl WireValue for KeyShardEntryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.recipient.encode(encoder);
        self.envelope.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let recipient = DeviceRef::decode(decoder)?;
        let envelope = HpkeBox::decode(decoder)?;
        // Sealed 32-byte PhaseSecret + 16-byte AEAD tag = 48 bytes (cap tightly against DoS).
        if envelope.ciphertext().len() > 128 {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self {
            recipient,
            envelope,
        })
    }
}

/// Content-addressed key distribution shard covering a contiguous, complete `UserId` range
/// `[first_user, last_user]` with strictly sorted, deduplicated `(UserId, DeviceId)` entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardV1 {
    shard_index: u32,
    first_user: UserId,
    last_user: UserId,
    entries: Vec<KeyShardEntryV1>,
}

impl KeyShardV1 {
    pub fn new(
        shard_index: u32,
        first_user: UserId,
        last_user: UserId,
        entries: Vec<KeyShardEntryV1>,
    ) -> Result<Self, DecodeError> {
        if shard_index >= MAX_KEY_SHARDS
            || entries.is_empty()
            || entries.len() > MAX_RECIPIENTS_PER_KEY_SHARD
            || first_user > last_user
        {
            return Err(DecodeError::InvalidValue);
        }
        let mut prev: Option<DeviceRef> = None;
        for entry in &entries {
            if entry.recipient.user < first_user || entry.recipient.user > last_user {
                return Err(DecodeError::InvalidValue);
            }
            if let Some(p) = prev
                && entry.recipient <= p
            {
                return Err(DecodeError::NonCanonical);
            }
            prev = Some(entry.recipient);
        }
        let Some(first) = entries.first() else {
            return Err(DecodeError::InvalidValue);
        };
        let Some(last) = entries.last() else {
            return Err(DecodeError::InvalidValue);
        };
        if first.recipient.user != first_user || last.recipient.user != last_user {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            shard_index,
            first_user,
            last_user,
            entries,
        })
    }

    pub const fn shard_index(&self) -> u32 {
        self.shard_index
    }

    pub const fn first_user(&self) -> UserId {
        self.first_user
    }

    pub const fn last_user(&self) -> UserId {
        self.last_user
    }

    pub fn entries(&self) -> &[KeyShardEntryV1] {
        &self.entries
    }

    pub fn contains_user(&self, user: UserId) -> bool {
        self.first_user <= user && user <= self.last_user
    }

    /// Binary search for a specific recipient device's sealed `HpkeBox` in $O(\log |shard|)$.
    pub fn find_entry(&self, recipient: DeviceRef) -> Option<&KeyShardEntryV1> {
        self.entries
            .binary_search_by_key(&recipient, |e| e.recipient)
            .ok()
            .and_then(|idx| self.entries.get(idx))
    }

    /// Computes the range-authenticated Merkle leaf digest for this shard.
    pub fn merkle_leaf_digest(&self) -> RangeNodeDigest {
        let content_hash = derive_content_hash_wire(self);
        let idx_bytes = self.shard_index.to_be_bytes();
        let digest = domain_separated_hash(
            PURPOSE_KEY_SHARD_LEAF,
            &[
                &idx_bytes,
                self.first_user.as_bytes(),
                self.last_user.as_bytes(),
                content_hash.as_bytes(),
            ],
        );
        RangeNodeDigest {
            first_user: self.first_user,
            last_user: self.last_user,
            hash: ContentHash::from_bytes(digest),
        }
    }
}

impl WireValue for KeyShardV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.unsigned(u64::from(self.shard_index));
        self.first_user.encode(encoder);
        self.last_user.encode(encoder);
        encoder.array(self.entries.len() as u64);
        for entry in &self.entries {
            entry.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let shard_index =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let first_user = UserId::decode(decoder)?;
        let last_user = UserId::decode(decoder)?;
        let count = decoder.bounded_array_len_max(MAX_RECIPIENTS_PER_KEY_SHARD)?;
        let mut entries = Vec::new();
        for _ in 0..count {
            entries.push(KeyShardEntryV1::decode(decoder)?);
        }
        Self::new(shard_index, first_user, last_user, entries)
    }
}

/// Range-authenticated Merkle node summary binding `[first_user, last_user]` to `hash`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeNodeDigest {
    pub first_user: UserId,
    pub last_user: UserId,
    pub hash: ContentHash,
}

impl RangeNodeDigest {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.first_user > self.last_user {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for RangeNodeDigest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        self.first_user.encode(encoder);
        self.last_user.encode(encoder);
        self.hash.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        let first_user = UserId::decode(decoder)?;
        let last_user = UserId::decode(decoder)?;
        let hash = ContentHash::decode(decoder)?;
        let node = Self {
            first_user,
            last_user,
            hash,
        };
        node.validate()?;
        Ok(node)
    }
}

/// Computes the parent `RangeNodeDigest` of `1..=KEY_SHARD_MERKLE_FANOUT` strictly disjoint,
/// ascending child ranges (`children[i].last_user < children[i+1].first_user`).
pub fn combine_range_merkle_children(
    height: u8,
    children: &[RangeNodeDigest],
) -> Result<RangeNodeDigest, DecodeError> {
    if children.is_empty() || children.len() > KEY_SHARD_MERKLE_FANOUT {
        return Err(DecodeError::InvalidValue);
    }
    let mut prev_last: Option<UserId> = None;
    for child in children {
        child.validate()?;
        if let Some(pl) = prev_last
            && child.first_user <= pl
        {
            return Err(DecodeError::InvalidValue);
        }
        prev_last = Some(child.last_user);
    }
    let mut enc = Encoder::with_capacity(children.len().saturating_mul(104).saturating_add(16));
    enc.unsigned(u64::from(height));
    enc.unsigned(children.len() as u64);
    for child in children {
        child.encode(&mut enc);
    }
    let hash = ContentHash::from_bytes(domain_separated_hash(
        PURPOSE_KEY_SHARD_NODE,
        &[enc.as_bytes()],
    ));
    Ok(RangeNodeDigest {
        first_user: children[0].first_user,
        last_user: children[children.len() - 1].last_user,
        hash,
    })
}

/// One level of a 16-ary range-authenticated Merkle inclusion proof:
/// `position` is the child's slot (`0..=siblings.len()`), and `siblings` holds the other
/// children of the parent node in canonical left-to-right order (excluding the child itself).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardProofLevelV1 {
    pub position: u8,
    pub siblings: Vec<RangeNodeDigest>,
}

impl KeyShardProofLevelV1 {
    pub fn new(position: u8, siblings: Vec<RangeNodeDigest>) -> Result<Self, DecodeError> {
        let total = siblings.len().saturating_add(1);
        if total > KEY_SHARD_MERKLE_FANOUT || usize::from(position) >= total {
            return Err(DecodeError::InvalidValue);
        }
        let mut prev_last: Option<UserId> = None;
        for s in &siblings {
            s.validate()?;
            if let Some(pl) = prev_last
                && s.first_user <= pl
            {
                return Err(DecodeError::InvalidValue);
            }
            prev_last = Some(s.last_user);
        }
        Ok(Self { position, siblings })
    }
}

impl WireValue for KeyShardProofLevelV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.unsigned(u64::from(self.position));
        encoder.array(self.siblings.len() as u64);
        for s in &self.siblings {
            s.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let position = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let count = decoder.bounded_array_len_max(KEY_SHARD_MERKLE_FANOUT - 1)?;
        let mut siblings = Vec::new();
        for _ in 0..count {
            siblings.push(RangeNodeDigest::decode(decoder)?);
        }
        Self::new(position, siblings)
    }
}

/// $O(\log_{16} S)$ range-authenticated Merkle inclusion proof authenticating a `KeyShardV1`
/// against the signed `shards_root` in `DomainControlRecordV1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardInclusionProofV1 {
    levels: Vec<KeyShardProofLevelV1>,
}

impl KeyShardInclusionProofV1 {
    pub fn new(levels: Vec<KeyShardProofLevelV1>) -> Result<Self, DecodeError> {
        if levels.len() > MAX_KEY_SHARD_MERKLE_DEPTH {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { levels })
    }

    pub fn levels(&self) -> &[KeyShardProofLevelV1] {
        &self.levels
    }

    /// Reconstructs the 16-ary range-authenticated Merkle root from `leaf`, rejecting any
    /// overlapping/non-monotonic user ranges or root mismatch.
    pub fn verify_leaf_digest(
        &self,
        expected_root: ContentHash,
        leaf: RangeNodeDigest,
    ) -> Result<(), KernelError> {
        leaf.validate()?;
        let mut current = leaf;
        for (depth_idx, lvl) in self.levels.iter().enumerate() {
            let height = u8::try_from(depth_idx + 1).map_err(|_| DecodeError::InvalidValue)?;
            let pos = usize::from(lvl.position);
            if pos > lvl.siblings.len() {
                return Err(KernelError::InvalidControlChain);
            }
            let total = lvl.siblings.len().saturating_add(1);
            let mut children = Vec::with_capacity(total);
            for out_idx in 0..total {
                let item = if out_idx < pos {
                    lvl.siblings[out_idx]
                } else if out_idx == pos {
                    current
                } else {
                    lvl.siblings[out_idx - 1]
                };
                children.push(item);
            }
            current = combine_range_merkle_children(height, &children)
                .map_err(|_| KernelError::InvalidControlChain)?;
        }
        if current.hash != expected_root {
            return Err(KernelError::ContentRootMismatch);
        }
        Ok(())
    }

    pub fn verify_shard(
        &self,
        expected_root: ContentHash,
        shard: &KeyShardV1,
    ) -> Result<(), KernelError> {
        self.verify_leaf_digest(expected_root, shard.merkle_leaf_digest())
    }
}

impl WireValue for KeyShardInclusionProofV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.array(self.levels.len() as u64);
        for lvl in &self.levels {
            lvl.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let count = decoder.bounded_array_len_max(MAX_KEY_SHARD_MERKLE_DEPTH)?;
        let mut levels = Vec::new();
        for _ in 0..count {
            levels.push(KeyShardProofLevelV1::decode(decoder)?);
        }
        Self::new(levels)
    }
}

/// Signed key distribution commitment carried inside `DomainControlRecordV1`.
/// - `Inline`: small domains (`<= 64` recipients) carry the single shard inline.
/// - `External`: large domains (`> 64` recipients) carry an O(1) dual-root Merkle commitment plus
///   an inline Merkle-authenticated Owner coverage shard so a rogue Manager cannot lock out the
///   sovereign Owner in large domains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyDistributionPayloadV1 {
    Inline {
        plan_root: ContentHash,
        shard: KeyShardV1,
    },
    External {
        plan_root: ContentHash,
        shards_root: ContentHash,
        shard_count: NonZeroU32,
        recipient_count: NonZeroU32,
        owner_shard: Box<KeyShardV1>,
        owner_proof: KeyShardInclusionProofV1,
    },
}

impl KeyDistributionPayloadV1 {
    /// Constructs a validated `External` sharded key-distribution commitment, rejecting zero,
    /// inconsistent `(shard_count, recipient_count)` bounds, or non-single-user `owner_shard`
    /// at construction and decode time.
    pub fn new_external(
        plan_root: ContentHash,
        shards_root: ContentHash,
        shard_count: u32,
        recipient_count: u32,
        owner_shard: KeyShardV1,
        owner_proof: KeyShardInclusionProofV1,
    ) -> Result<Self, DecodeError> {
        let sc = NonZeroU32::new(shard_count).ok_or(DecodeError::InvalidValue)?;
        if sc.get() > MAX_KEY_SHARDS {
            return Err(DecodeError::LimitExceeded);
        }
        let rc = NonZeroU32::new(recipient_count).ok_or(DecodeError::InvalidValue)?;
        let max_recips = u64::from(sc.get())
            .saturating_mul(u64::try_from(MAX_RECIPIENTS_PER_KEY_SHARD).unwrap_or(1_024));
        if rc.get() < sc.get() || u64::from(rc.get()) > max_recips {
            return Err(DecodeError::InvalidValue);
        }
        if owner_shard.shard_index() >= sc.get()
            || owner_shard.first_user() != owner_shard.last_user()
            || owner_shard.entries().len() > (rc.get() as usize)
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self::External {
            plan_root,
            shards_root,
            shard_count: sc,
            recipient_count: rc,
            owner_shard: Box::new(owner_shard),
            owner_proof,
        })
    }

    pub const fn plan_root(&self) -> ContentHash {
        match self {
            Self::Inline { plan_root, .. } | Self::External { plan_root, .. } => *plan_root,
        }
    }

    pub fn shards_root(&self) -> ContentHash {
        match self {
            Self::Inline { shard, .. } => shard.merkle_leaf_digest().hash,
            Self::External { shards_root, .. } => *shards_root,
        }
    }

    pub fn shard_count(&self) -> u32 {
        match self {
            Self::Inline { .. } => 1,
            Self::External { shard_count, .. } => shard_count.get(),
        }
    }

    pub fn recipient_count(&self) -> u32 {
        match self {
            Self::Inline { shard, .. } => u32::try_from(shard.entries().len()).unwrap_or(u32::MAX),
            Self::External {
                recipient_count, ..
            } => recipient_count.get(),
        }
    }
}

impl WireValue for KeyDistributionPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Inline { plan_root, shard } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                plan_root.encode(encoder);
                shard.encode(encoder);
            }
            Self::External {
                plan_root,
                shards_root,
                shard_count,
                recipient_count,
                owner_shard,
                owner_proof,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                plan_root.encode(encoder);
                shards_root.encode(encoder);
                encoder.unsigned(u64::from(shard_count.get()));
                encoder.unsigned(u64::from(recipient_count.get()));
                owner_shard.encode(encoder);
                owner_proof.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(8)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 4) => {
                let plan_root = ContentHash::decode(decoder)?;
                let shard = KeyShardV1::decode(decoder)?;
                if shard.shard_index() != 0
                    || shard.entries().len() > KEY_DIST_INLINE_MAX_RECIPIENTS
                {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Inline { plan_root, shard })
            }
            (1, 8) => {
                let plan_root = ContentHash::decode(decoder)?;
                let shards_root = ContentHash::decode(decoder)?;
                let sc =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                let rc =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                let owner_shard = KeyShardV1::decode(decoder)?;
                let owner_proof = KeyShardInclusionProofV1::decode(decoder)?;
                Self::new_external(plan_root, shards_root, sc, rc, owner_shard, owner_proof)
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Deterministic user-boundary shard partitioner:
/// groups recipients strictly by `UserId` (sorted ascending) and packs complete user groups into
/// shards of soft target `KEY_SHARD_TARGET_RECIPIENTS` (64). A single user's devices are NEVER
/// split across shards.
pub fn partition_recipients_into_shards(
    recipients: &[(DeviceRef, HpkePublicKey)],
) -> Result<Vec<Vec<(DeviceRef, HpkePublicKey)>>, KernelError> {
    partition_recipients_with_target(recipients, KEY_SHARD_TARGET_RECIPIENTS)
}

/// Core user-boundary shard partitioner parameterized by soft target `target_recipients`
/// (`1..=MAX_RECIPIENTS_PER_KEY_SHARD`). Sorts and deduplicates recipients canonically by
/// `(UserId, DeviceId)` (last key wins on duplicate `DeviceRef`) without per-user map allocations.
pub fn partition_recipients_with_target(
    recipients: &[(DeviceRef, HpkePublicKey)],
    target_recipients: usize,
) -> Result<Vec<Vec<(DeviceRef, HpkePublicKey)>>, KernelError> {
    if recipients.is_empty()
        || target_recipients == 0
        || target_recipients > MAX_RECIPIENTS_PER_KEY_SHARD
    {
        return Err(KernelError::InvalidControlChain);
    }
    let mut sorted = recipients.to_vec();
    sorted.sort_by_key(|(d, _)| *d);
    // Keep the last entry for any duplicate `DeviceRef` (matching BTreeMap::insert semantics).
    let mut write = 0usize;
    for read in 0..sorted.len() {
        if write > 0 && sorted[write - 1].0 == sorted[read].0 {
            sorted[write - 1] = sorted[read];
        } else {
            sorted[write] = sorted[read];
            write += 1;
        }
    }
    sorted.truncate(write);
    partition_sorted_recipients_with_target(&sorted, target_recipients)
}

/// Pure, allocation-free user-boundary shard splitter: given a strictly ascending, deduplicated
/// `sorted` recipient slice and `start < sorted.len()`, returns the exclusive `end` index of the
/// next shard (`start < end <= sorted.len()`) that packs complete `UserId` groups up to soft
/// target `target_recipients` without EVER splitting a `UserId` across shards.
pub fn next_user_boundary_shard_end(
    sorted: &[(DeviceRef, HpkePublicKey)],
    start: usize,
    target_recipients: usize,
) -> Result<usize, KernelError> {
    if start >= sorted.len()
        || target_recipients == 0
        || target_recipients > MAX_RECIPIENTS_PER_KEY_SHARD
    {
        return Err(KernelError::InvalidControlChain);
    }
    let mut end = start;
    while end < sorted.len() {
        let user = sorted[end].0.user;
        let mut group_end = end + 1;
        while group_end < sorted.len() && sorted[group_end].0.user == user {
            group_end += 1;
        }
        let group_len = group_end - end;
        if group_len > MAX_RECIPIENTS_PER_KEY_SHARD {
            return Err(KernelError::QuotaExceeded);
        }
        let next_len = group_end - start;
        if end > start && next_len > target_recipients {
            break;
        }
        end = group_end;
    }
    Ok(end)
}

/// Linear-pass user-boundary shard partitioner over a strictly ascending, deduplicated
/// `sorted` recipient slice. Guarantees NO `UserId` is ever split across two shards.
pub fn partition_sorted_recipients_with_target(
    sorted: &[(DeviceRef, HpkePublicKey)],
    target_recipients: usize,
) -> Result<Vec<Vec<(DeviceRef, HpkePublicKey)>>, KernelError> {
    if sorted.is_empty()
        || target_recipients == 0
        || target_recipients > MAX_RECIPIENTS_PER_KEY_SHARD
    {
        return Err(KernelError::InvalidControlChain);
    }
    let mut prev: Option<DeviceRef> = None;
    for (dev_ref, _) in sorted {
        if let Some(p) = prev
            && *dev_ref <= p
        {
            return Err(KernelError::InvalidControlChain);
        }
        prev = Some(*dev_ref);
    }

    let mut shards: Vec<Vec<(DeviceRef, HpkePublicKey)>> = Vec::new();
    let mut start = 0usize;
    while start < sorted.len() {
        let end = next_user_boundary_shard_end(sorted, start, target_recipients)?;
        shards.push(sorted[start..end].to_vec());
        start = end;
    }
    if shards.len() > (MAX_KEY_SHARDS as usize) {
        return Err(KernelError::QuotaExceeded);
    }
    Ok(shards)
}

/// Computes the deterministic acyclic `plan_root` BEFORE any HPKE sealing, anchored to
/// the canonical DAG `parents_digest` and `owner_epoch`.
pub fn compute_key_distribution_plan_root(
    domain: AccessDomainId,
    parents_digest: ContentHash,
    owner_epoch: u64,
    phase_secret_commit: ContentHash,
    planned_shards: &[Vec<(DeviceRef, HpkePublicKey)>],
) -> Result<ContentHash, KernelError> {
    let ref_shards: Vec<Vec<DeviceRef>> = planned_shards
        .iter()
        .map(|shard| shard.iter().map(|(dev_ref, _)| *dev_ref).collect())
        .collect();
    compute_key_distribution_plan_root_refs(
        domain,
        parents_digest,
        owner_epoch,
        phase_secret_commit,
        &ref_shards,
    )
}

fn compute_key_distribution_plan_root_refs(
    domain: AccessDomainId,
    parents_digest: ContentHash,
    owner_epoch: u64,
    phase_secret_commit: ContentHash,
    planned_shards: &[Vec<DeviceRef>],
) -> Result<ContentHash, KernelError> {
    if planned_shards.is_empty() {
        return Err(KernelError::InvalidControlChain);
    }
    let mut root_enc =
        Encoder::with_capacity(planned_shards.len().saturating_mul(36).saturating_add(128));
    domain.encode(&mut root_enc);
    parents_digest.encode(&mut root_enc);
    root_enc.unsigned(owner_epoch);
    phase_secret_commit.encode(&mut root_enc);
    root_enc.unsigned(planned_shards.len() as u64);

    for (idx, shard) in planned_shards.iter().enumerate() {
        let Some(first) = shard.first() else {
            return Err(KernelError::InvalidControlChain);
        };
        let Some(last) = shard.last() else {
            return Err(KernelError::InvalidControlChain);
        };
        let mut leaf_enc =
            Encoder::with_capacity(shard.len().saturating_mul(68).saturating_add(72));
        leaf_enc.unsigned(idx as u64);
        first.user.encode(&mut leaf_enc);
        last.user.encode(&mut leaf_enc);
        leaf_enc.unsigned(shard.len() as u64);
        for dev_ref in shard {
            dev_ref.encode(&mut leaf_enc);
        }
        let leaf_hash = domain_separated_hash(PURPOSE_KEY_DIST_PLAN_LEAF, &[leaf_enc.as_bytes()]);
        root_enc.bytes(&leaf_hash);
    }
    Ok(ContentHash::from_bytes(domain_separated_hash(
        PURPOSE_KEY_DIST_PLAN_ROOT,
        &[root_enc.as_bytes()],
    )))
}

/// Computes the canonical HPKE AAD binding an envelope to
/// `(domain, parents_digest, owner_epoch, commit, plan_root, shard_index, recipient)`.
pub fn derive_key_distribution_aad(
    domain: AccessDomainId,
    parents_digest: ContentHash,
    owner_epoch: u64,
    phase_secret_commit: ContentHash,
    plan_root: ContentHash,
    shard_index: u32,
    recipient: DeviceRef,
) -> [u8; 32] {
    let epoch_b = owner_epoch.to_be_bytes();
    let idx_b = shard_index.to_be_bytes();
    domain_separated_hash(
        PURPOSE_KEY_DIST_HPKE_AAD,
        &[
            domain.as_bytes(),
            parents_digest.as_bytes(),
            &epoch_b,
            phase_secret_commit.as_bytes(),
            plan_root.as_bytes(),
            &idx_b,
            recipient.user.as_bytes(),
            recipient.device.as_bytes(),
        ],
    )
}

/// Validates a `KeyDistributionPayloadV1` strictly against a `RotationContext`.
/// Enforces post-membership, active/ever-authorized devices, fail-closed unknown-user rejection
/// during non-replay validation, sovereign `Owner` cryptographic coverage on BOTH `Inline` and
/// `External` payloads (preventing a `Manager` from locking out `Owner` in any domain size),
/// unconditional `plan_root` equality on `Inline`, and non-bypassable threshold/root/cardinality
/// invariants on `External`.
pub fn validate_key_distribution_payload(
    ctx: &RotationContext,
    phase_secret_commit: ContentHash,
    payload: &KeyDistributionPayloadV1,
    users: &BTreeMap<UserId, UserControlState>,
    replay_prefix: bool,
) -> Result<(), KernelError> {
    let zero_hash = ContentHash::from_bytes([0u8; 32]);
    if phase_secret_commit == zero_hash {
        return Err(KernelError::InvalidControlChain);
    }
    match payload {
        KeyDistributionPayloadV1::Inline { plan_root, shard } => {
            if *plan_root == zero_hash {
                return Err(KernelError::InvalidControlChain);
            }
            let mut owner_covered = false;
            let mut recipient_refs = Vec::with_capacity(shard.entries().len());
            for entry in shard.entries() {
                if !ctx.post_members.contains(&entry.recipient.user) {
                    return Err(KernelError::Unauthorized);
                }
                if entry.recipient.user == ctx.owner {
                    owner_covered = true;
                }
                if let Some(u) = users.get(&entry.recipient.user) {
                    let dev_ok = if replay_prefix {
                        u.was_device_ever_authorized(entry.recipient.device)
                    } else {
                        u.is_device_active(entry.recipient.device)
                    };
                    if !dev_ok {
                        return Err(KernelError::DeviceRetired);
                    }
                } else if !replay_prefix {
                    return Err(KernelError::UnknownUser);
                }
                recipient_refs.push(entry.recipient);
            }
            if !owner_covered {
                return Err(KernelError::Unauthorized);
            }
            let expected = compute_key_distribution_plan_root_refs(
                ctx.domain,
                ctx.parents_digest,
                ctx.owner_epoch,
                phase_secret_commit,
                &[recipient_refs],
            )?;
            if expected != *plan_root {
                return Err(KernelError::InvalidControlChain);
            }
            Ok(())
        }
        KeyDistributionPayloadV1::External {
            plan_root,
            shards_root,
            shard_count,
            recipient_count,
            owner_shard,
            owner_proof,
        } => {
            if *plan_root == zero_hash || *shards_root == zero_hash {
                return Err(KernelError::InvalidControlChain);
            }
            let sc = shard_count.get();
            let rc = recipient_count.get();
            // External distribution is only permitted above the Inline threshold so small
            // domains cannot use External to evade Inline owner/device/plan_root checks.
            if (rc as usize) <= KEY_DIST_INLINE_MAX_RECIPIENTS {
                return Err(KernelError::InvalidControlChain);
            }
            if sc > MAX_KEY_SHARDS
                || (sc as usize) > ctx.post_members.len()
                || rc < sc
                || u64::from(rc) > u64::from(sc).saturating_mul(MAX_RECIPIENTS_PER_KEY_SHARD as u64)
            {
                return Err(KernelError::InvalidControlChain);
            }
            // Cryptographically verify inline Owner coverage against the signed `shards_root` so
            // a rogue Manager cannot lock out the sovereign Owner in >64-device domains.
            if owner_shard.shard_index() >= sc
                || owner_shard.first_user() != ctx.owner
                || owner_shard.last_user() != ctx.owner
                || owner_shard.entries().len() > (rc as usize)
            {
                return Err(KernelError::Unauthorized);
            }
            owner_proof.verify_shard(*shards_root, owner_shard)?;
            if !replay_prefix {
                let owner_state = users.get(&ctx.owner).ok_or(KernelError::UnknownUser)?;
                for entry in owner_shard.entries() {
                    if !owner_state.is_device_active(entry.recipient.device) {
                        return Err(KernelError::DeviceRetired);
                    }
                }
            } else if let Some(owner_state) = users.get(&ctx.owner) {
                for entry in owner_shard.entries() {
                    if !owner_state.was_device_ever_authorized(entry.recipient.device) {
                        return Err(KernelError::DeviceRetired);
                    }
                }
            }
            if ctx.post_members.iter().all(|u| users.contains_key(u)) {
                let known_ever_devices: usize = ctx
                    .post_members
                    .iter()
                    .filter_map(|u| users.get(u))
                    .map(|st| st.devices().len())
                    .sum();
                if (rc as usize) > known_ever_devices {
                    return Err(KernelError::InvalidControlChain);
                }
            }
            Ok(())
        }
    }
}

/// Builds a 16-ary range-authenticated Merkle tree over `shards`, returning `(shards_root, proofs)`.
pub fn build_key_shard_merkle_tree(
    shards: &[KeyShardV1],
) -> Result<(ContentHash, Vec<KeyShardInclusionProofV1>), KernelError> {
    if shards.is_empty() || shards.len() > (MAX_KEY_SHARDS as usize) {
        return Err(KernelError::InvalidControlChain);
    }
    let mut levels: Vec<Vec<RangeNodeDigest>> = Vec::new();
    let leaves: Vec<RangeNodeDigest> = shards.iter().map(KeyShardV1::merkle_leaf_digest).collect();
    // Validate strict ascending disjoint ranges across all leaves.
    for pair in leaves.windows(2) {
        if pair[0].last_user >= pair[1].first_user {
            return Err(KernelError::InvalidControlChain);
        }
    }
    levels.push(leaves);

    while levels.last().is_some_and(|lvl| lvl.len() > 1) {
        let height = u8::try_from(levels.len()).map_err(|_| KernelError::InvalidControlChain)?;
        if usize::from(height) > MAX_KEY_SHARD_MERKLE_DEPTH {
            return Err(KernelError::QuotaExceeded);
        }
        let prev = &levels[levels.len() - 1];
        let mut next = Vec::with_capacity(prev.len().div_ceil(KEY_SHARD_MERKLE_FANOUT));
        for group in prev.chunks(KEY_SHARD_MERKLE_FANOUT) {
            next.push(
                combine_range_merkle_children(height, group)
                    .map_err(|_| KernelError::InvalidControlChain)?,
            );
        }
        levels.push(next);
    }

    let root = levels
        .last()
        .and_then(|top| top.first())
        .ok_or(KernelError::InvalidControlChain)?
        .hash;

    let mut proofs = Vec::with_capacity(shards.len());
    for leaf_idx in 0..shards.len() {
        let mut cur_idx = leaf_idx;
        let mut proof_levels = Vec::with_capacity(levels.len().saturating_sub(1));
        for level in levels.iter().take(levels.len().saturating_sub(1)) {
            let group_start = (cur_idx / KEY_SHARD_MERKLE_FANOUT) * KEY_SHARD_MERKLE_FANOUT;
            let group_end = group_start
                .saturating_add(KEY_SHARD_MERKLE_FANOUT)
                .min(level.len());
            let pos = cur_idx - group_start;
            let mut siblings = Vec::with_capacity((group_end - group_start).saturating_sub(1));
            for (offset, digest) in level[group_start..group_end].iter().enumerate() {
                if offset != pos {
                    siblings.push(*digest);
                }
            }
            let pos_u8 = u8::try_from(pos).map_err(|_| KernelError::InvalidControlChain)?;
            proof_levels.push(
                KeyShardProofLevelV1::new(pos_u8, siblings)
                    .map_err(|_| KernelError::InvalidControlChain)?,
            );
            cur_idx /= KEY_SHARD_MERKLE_FANOUT;
        }
        proofs.push(
            KeyShardInclusionProofV1::new(proof_levels)
                .map_err(|_| KernelError::InvalidControlChain)?,
        );
    }

    Ok((root, proofs))
}

/// Complete output of sealing a `PhaseSecret` for all active recipients of a domain phase.
#[derive(Clone, Debug)]
pub struct SealedKeyDistribution {
    pub payload: KeyDistributionPayloadV1,
    /// Non-empty for `External` trees (and contains the single shard + empty proof for `Inline`).
    pub shards: Vec<(KeyShardV1, KeyShardInclusionProofV1)>,
}

/// Seals `phase_secret` for all `recipients` into either `KeyDistributionPayloadV1::Inline`
/// (`<= 64` recipients) or a content-addressed 16-ary sharded HPKE Merkle tree (`> 64` recipients)
/// with a dedicated single-user `owner_shard` + Merkle proof embedded in `External`.
#[expect(
    clippy::too_many_arguments,
    reason = "sealing requires domain, sovereign owner, DAG anchor, epoch, secret, commit, recipients, and RNG"
)]
pub fn seal_sharded_key_distribution<R>(
    domain: AccessDomainId,
    owner: UserId,
    parents_digest: ContentHash,
    owner_epoch: u64,
    phase_secret: &PhaseSecret,
    phase_secret_commit: ContentHash,
    recipients: &[(DeviceRef, HpkePublicKey)],
    mut next_ephemeral_seed: R,
) -> Result<SealedKeyDistribution, KernelError>
where
    R: FnMut() -> [u8; 32],
{
    if recipients.is_empty() {
        return Err(KernelError::InvalidControlChain);
    }
    let mut sorted = recipients.to_vec();
    sorted.sort_by_key(|(d, _)| *d);
    let mut write = 0usize;
    for read in 0..sorted.len() {
        if write > 0 && sorted[write - 1].0 == sorted[read].0 {
            sorted[write - 1] = sorted[read];
        } else {
            sorted[write] = sorted[read];
            write += 1;
        }
    }
    sorted.truncate(write);

    let (planned, owner_shard_idx) = if sorted.len() <= KEY_DIST_INLINE_MAX_RECIPIENTS {
        (vec![sorted], 0usize)
    } else {
        let owner_start = sorted.partition_point(|(d, _)| d.user < owner);
        let owner_end = sorted.partition_point(|(d, _)| d.user <= owner);
        if owner_start >= owner_end {
            return Err(KernelError::Unauthorized);
        }
        let owner_slice = &sorted[owner_start..owner_end];
        if owner_slice.len() > MAX_RECIPIENTS_PER_KEY_SHARD {
            return Err(KernelError::QuotaExceeded);
        }
        let mut shards: Vec<Vec<(DeviceRef, HpkePublicKey)>> = Vec::new();
        if owner_start > 0 {
            shards.extend(partition_sorted_recipients_with_target(
                &sorted[..owner_start],
                KEY_SHARD_TARGET_RECIPIENTS,
            )?);
        }
        let owner_idx = shards.len();
        shards.push(owner_slice.to_vec());
        if owner_end < sorted.len() {
            shards.extend(partition_sorted_recipients_with_target(
                &sorted[owner_end..],
                KEY_SHARD_TARGET_RECIPIENTS,
            )?);
        }
        if shards.len() > (MAX_KEY_SHARDS as usize) {
            return Err(KernelError::QuotaExceeded);
        }
        (shards, owner_idx)
    };

    let plan_root = compute_key_distribution_plan_root(
        domain,
        parents_digest,
        owner_epoch,
        phase_secret_commit,
        &planned,
    )?;

    let mut total_recipients: u32 = 0;
    let mut sealed_shards = Vec::with_capacity(planned.len());
    for (idx, shard_plan) in planned.iter().enumerate() {
        let shard_idx = u32::try_from(idx).map_err(|_| KernelError::QuotaExceeded)?;
        let Some(first) = shard_plan.first() else {
            return Err(KernelError::InvalidControlChain);
        };
        let Some(last) = shard_plan.last() else {
            return Err(KernelError::InvalidControlChain);
        };
        let mut entries = Vec::with_capacity(shard_plan.len());
        for &(recipient, pk) in shard_plan {
            let aad = derive_key_distribution_aad(
                domain,
                parents_digest,
                owner_epoch,
                phase_secret_commit,
                plan_root,
                shard_idx,
                recipient,
            );
            let eph_seed = Zeroizing::new(next_ephemeral_seed());
            let envelope = hpke_seal(
                &pk,
                PURPOSE_KEY_DIST_HPKE_INFO,
                &aad,
                phase_secret.expose_secret(),
                *eph_seed,
            )?;
            entries.push(KeyShardEntryV1 {
                recipient,
                envelope,
            });
            total_recipients = total_recipients
                .checked_add(1)
                .ok_or(KernelError::QuotaExceeded)?;
        }
        let shard = KeyShardV1::new(shard_idx, first.0.user, last.0.user, entries)
            .map_err(|_| KernelError::InvalidControlChain)?;
        sealed_shards.push(shard);
    }

    let (shards_root, proofs) = build_key_shard_merkle_tree(&sealed_shards)?;
    let payload = if sealed_shards.len() == 1
        && sealed_shards[0].entries().len() <= KEY_DIST_INLINE_MAX_RECIPIENTS
    {
        KeyDistributionPayloadV1::Inline {
            plan_root,
            shard: sealed_shards[0].clone(),
        }
    } else {
        let shard_count = u32::try_from(sealed_shards.len())
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or(KernelError::QuotaExceeded)?;
        let recipient_count =
            NonZeroU32::new(total_recipients).ok_or(KernelError::InvalidControlChain)?;
        let owner_shard = sealed_shards
            .get(owner_shard_idx)
            .cloned()
            .ok_or(KernelError::Unauthorized)?;
        let owner_proof = proofs
            .get(owner_shard_idx)
            .cloned()
            .ok_or(KernelError::Unauthorized)?;
        KeyDistributionPayloadV1::External {
            plan_root,
            shards_root,
            shard_count,
            recipient_count,
            owner_shard: Box::new(owner_shard),
            owner_proof,
        }
    };

    let shards_with_proofs = sealed_shards.into_iter().zip(proofs).collect();
    Ok(SealedKeyDistribution {
        payload,
        shards: shards_with_proofs,
    })
}

/// Verifies `proof` against `expected_shards_root`, locates `device`'s HPKE envelope inside `shard`,
/// decrypts with `plan_root`-bound AAD, and verifies `derive_phase_secret_commit == phase_secret_commit`.
#[expect(
    clippy::too_many_arguments,
    reason = "verification requires exact authenticated control header + proof + device secret"
)]
pub fn open_key_distribution_shard(
    device: &DeviceIdentity,
    domain: AccessDomainId,
    parents_digest: ContentHash,
    owner_epoch: u64,
    phase_secret_commit: ContentHash,
    plan_root: ContentHash,
    expected_shards_root: ContentHash,
    shard: &KeyShardV1,
    proof: &KeyShardInclusionProofV1,
) -> Result<PhaseSecret, KernelError> {
    open_key_distribution_shard_with_opener(
        device.device_ref(),
        domain,
        parents_digest,
        owner_epoch,
        phase_secret_commit,
        plan_root,
        expected_shards_root,
        shard,
        proof,
        |envelope, info, aad| {
            let plain = device.hpke_key().open(envelope, info, aad)?;
            plain
                .as_slice()
                .try_into()
                .map_err(|_| KernelError::Core(protocol_core::CoreError::AeadDecryptFailed))
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "verification requires exact authenticated control header + proof + opener"
)]
pub(crate) fn open_key_distribution_shard_with_opener<F>(
    recipient: DeviceRef,
    domain: AccessDomainId,
    parents_digest: ContentHash,
    owner_epoch: u64,
    phase_secret_commit: ContentHash,
    plan_root: ContentHash,
    expected_shards_root: ContentHash,
    shard: &KeyShardV1,
    proof: &KeyShardInclusionProofV1,
    mut open_envelope: F,
) -> Result<PhaseSecret, KernelError>
where
    F: FnMut(&HpkeBox, &[u8], &[u8]) -> Result<[u8; 32], KernelError>,
{
    if !shard.contains_user(recipient.user) {
        return Err(KernelError::Unauthorized);
    }
    proof.verify_shard(expected_shards_root, shard)?;
    let entry = shard
        .find_entry(recipient)
        .ok_or(KernelError::Unauthorized)?;
    let aad = derive_key_distribution_aad(
        domain,
        parents_digest,
        owner_epoch,
        phase_secret_commit,
        plan_root,
        shard.shard_index(),
        recipient,
    );
    let raw = open_envelope(&entry.envelope, PURPOSE_KEY_DIST_HPKE_INFO, &aad)?;
    let secret = PhaseSecret::from_bytes(raw);
    if protocol_core::derive_phase_secret_commit(domain, &secret) != phase_secret_commit {
        return Err(KernelError::ContentRootMismatch);
    }
    Ok(secret)
}

/// Computes canonical HPKE AAD for non-blocking incremental device admission (`GrantPhaseAccess`).
pub fn derive_grant_phase_access_aad(
    domain: AccessDomainId,
    target_phase: DomainControlId,
    recipient: DeviceRef,
) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_GRANT_PHASE_AAD,
        &[
            domain.as_bytes(),
            target_phase.as_bytes(),
            recipient.user.as_bytes(),
            recipient.device.as_bytes(),
        ],
    )
}

/// Seals `phase_secret` for a newly added active device of an existing member (`GrantPhaseAccess`)
/// without rotating or invalidating the Space's existing sharded key distribution tree.
pub fn seal_grant_phase_access_envelope(
    domain: AccessDomainId,
    target_phase: DomainControlId,
    recipient: DeviceRef,
    recipient_hpke: &HpkePublicKey,
    phase_secret: &PhaseSecret,
    ephemeral_seed: [u8; 32],
) -> Result<HpkeBox, KernelError> {
    let aad = derive_grant_phase_access_aad(domain, target_phase, recipient);
    Ok(hpke_seal(
        recipient_hpke,
        PURPOSE_GRANT_PHASE_INFO,
        &aad,
        phase_secret.expose_secret(),
        ephemeral_seed,
    )?)
}

/// Opens a `GrantPhaseAccess` HPKE envelope for `device` and verifies `expected_commit` if present.
pub fn open_grant_phase_access_envelope(
    device: &DeviceIdentity,
    domain: AccessDomainId,
    target_phase: DomainControlId,
    envelope: &HpkeBox,
    expected_commit: Option<ContentHash>,
) -> Result<PhaseSecret, KernelError> {
    let aad = derive_grant_phase_access_aad(domain, target_phase, device.device_ref());
    let plain = device
        .hpke_key()
        .open(envelope, PURPOSE_GRANT_PHASE_INFO, &aad)?;
    let raw: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| KernelError::Core(protocol_core::CoreError::AeadDecryptFailed))?;
    let secret = PhaseSecret::from_bytes(raw);
    if let Some(commit) = expected_commit
        && protocol_core::derive_phase_secret_commit(domain, &secret) != commit
    {
        return Err(KernelError::ContentRootMismatch);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_core::DeviceId;

    #[test]
    fn validate_key_distribution_rejects_forged_external_and_verifies_inline_plan_root_always() {
        let owner = UserId::from_bytes([1; 32]);
        let passive = UserId::from_bytes([2; 32]);
        let owner_dev = DeviceRef {
            user: owner,
            device: DeviceId::from_bytes([11; 32]),
        };
        let passive_dev = DeviceRef {
            user: passive,
            device: DeviceId::from_bytes([12; 32]),
        };
        let dom = AccessDomainId::from_bytes([0xAA; 32]);
        let parents_digest = derive_parents_digest(&[DomainControlId::from_bytes([0x01; 32])]);
        let commit = ContentHash::from_bytes([0x55; 32]);
        let ctx = RotationContext {
            domain: dom,
            parents_digest,
            owner_epoch: 0,
            requires_rotation: true,
            invalidates_admin_state: false,
            owner,
            post_members: BTreeSet::from([owner, passive]),
            revoked_users: BTreeSet::new(),
            added_users: BTreeSet::new(),
        };

        let mut all_users = BTreeMap::new();
        all_users.insert(
            owner,
            UserControlState::from_test_active_devices(owner, &[owner_dev.device]),
        );
        all_users.insert(
            passive,
            UserControlState::from_test_active_devices(passive, &[passive_dev.device]),
        );

        let owner_only_shard = KeyShardV1::new(
            0,
            owner,
            owner,
            vec![KeyShardEntryV1 {
                recipient: owner_dev,
                envelope: HpkeBox::from_parts([0x11; 32], vec![0x22; 48]).expect("box"),
            }],
        )
        .expect("owner shard");
        let empty_proof = KeyShardInclusionProofV1::new(Vec::new()).expect("empty proof");

        // 1. External payload on a small 2-member domain (rc <= 64) MUST be rejected.
        let small_ext = KeyDistributionPayloadV1::new_external(
            ContentHash::from_bytes([0x11; 32]),
            ContentHash::from_bytes([0x22; 32]),
            1,
            2,
            owner_only_shard.clone(),
            empty_proof.clone(),
        )
        .expect("structurally valid");
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &small_ext, &all_users, false),
            Err(KernelError::InvalidControlChain)
        );

        // 2. External payload claiming rc=65 on a fully-known 2-device domain MUST be rejected.
        let inflated_ext = KeyDistributionPayloadV1::new_external(
            ContentHash::from_bytes([0x11; 32]),
            owner_only_shard.merkle_leaf_digest().hash,
            2,
            65,
            owner_only_shard.clone(),
            empty_proof.clone(),
        )
        .expect("structurally valid");
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &inflated_ext, &all_users, false),
            Err(KernelError::InvalidControlChain)
        );

        // 3. External payload with zero plan_root or zero shards_root MUST be rejected.
        let zero_root_ext = KeyDistributionPayloadV1::new_external(
            ContentHash::from_bytes([0; 32]),
            ContentHash::from_bytes([0x22; 32]),
            2,
            70,
            owner_only_shard.clone(),
            empty_proof.clone(),
        )
        .expect("structurally valid");
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &zero_root_ext, &all_users, false),
            Err(KernelError::InvalidControlChain)
        );

        // 4. Inline payload MUST fail closed (`UnknownUser`) if ANY recipient user is absent from
        //    `users` during non-replay validation so peers never diverge, and MUST enforce exact
        //    `plan_root` equality even during replay.
        let mut lazy_users = BTreeMap::new();
        lazy_users.insert(
            owner,
            UserControlState::from_test_active_devices(owner, &[owner_dev.device]),
        );
        let shard = KeyShardV1::new(
            0,
            owner,
            passive,
            vec![
                KeyShardEntryV1 {
                    recipient: owner_dev,
                    envelope: HpkeBox::from_parts([0x11; 32], vec![0x22; 48]).expect("box"),
                },
                KeyShardEntryV1 {
                    recipient: passive_dev,
                    envelope: HpkeBox::from_parts([0x12; 32], vec![0x23; 48]).expect("box"),
                },
            ],
        )
        .expect("shard");
        let forged_inline = KeyDistributionPayloadV1::Inline {
            plan_root: ContentHash::from_bytes([0x99; 32]),
            shard: shard.clone(),
        };
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &forged_inline, &all_users, false),
            Err(KernelError::InvalidControlChain)
        );
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &forged_inline, &lazy_users, true),
            Err(KernelError::InvalidControlChain)
        );

        let exact_root = compute_key_distribution_plan_root_refs(
            dom,
            parents_digest,
            0,
            commit,
            &[vec![owner_dev, passive_dev]],
        )
        .expect("root");
        let valid_inline = KeyDistributionPayloadV1::Inline {
            plan_root: exact_root,
            shard,
        };
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &valid_inline, &all_users, false),
            Ok(())
        );
        // Non-replay validation with a missing passive member MUST fail closed (`UnknownUser`).
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &valid_inline, &lazy_users, false),
            Err(KernelError::UnknownUser)
        );
        // Certified replay prefix permits missing passive user while still checking plan_root.
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &valid_inline, &lazy_users, true),
            Ok(())
        );
        assert_eq!(
            validate_key_distribution_payload(&ctx, commit, &valid_inline, &BTreeMap::new(), false),
            Err(KernelError::UnknownUser)
        );

        // 5. Large External (>64 recipients) verifies inline Owner shard + Merkle proof against
        //    `shards_root` and rejects Owner substitution or forged Merkle proofs!
        let mut large_members = BTreeSet::from([owner]);
        let mut large_recips = vec![(owner_dev, HpkePublicKey::from_bytes([0x01; 32]))];
        for idx in 1u8..=70 {
            let u = UserId::from_bytes([idx + 10; 32]);
            let d = DeviceRef {
                user: u,
                device: DeviceId::from_bytes([idx + 100; 32]),
            };
            large_members.insert(u);
            large_recips.push((d, HpkePublicKey::from_bytes([idx + 1; 32])));
        }
        let secret = PhaseSecret::from_bytes([0x77; 32]);
        let secret_commit = protocol_core::derive_phase_secret_commit(dom, &secret);
        let mut seed_n = 1u8;
        let sealed = seal_sharded_key_distribution(
            dom,
            owner,
            parents_digest,
            0,
            &secret,
            secret_commit,
            &large_recips,
            || {
                seed_n = seed_n.wrapping_add(1);
                [seed_n; 32]
            },
        )
        .expect("seal large external");
        let large_ctx = RotationContext {
            domain: dom,
            parents_digest,
            owner_epoch: 0,
            requires_rotation: true,
            invalidates_admin_state: false,
            owner,
            post_members: large_members,
            revoked_users: BTreeSet::new(),
            added_users: BTreeSet::new(),
        };
        // Valid External passes with ONLY Owner's UCR in `lazy_users`!
        assert_eq!(
            validate_key_distribution_payload(
                &large_ctx,
                secret_commit,
                &sealed.payload,
                &lazy_users,
                false,
            ),
            Ok(())
        );
        // Substituting a non-owner shard into External MUST be rejected (`Unauthorized`)!
        let non_owner_shard = sealed
            .shards
            .iter()
            .find(|(s, _)| s.first_user() != owner && s.first_user() == s.last_user())
            .cloned();
        let (other_user, other_dev) = (large_recips[1].0.user, large_recips[1].0);
        let fake_owner_shard = KeyShardV1::new(
            0,
            other_user,
            other_user,
            vec![KeyShardEntryV1 {
                recipient: other_dev,
                envelope: HpkeBox::from_parts([0x11; 32], vec![0x22; 48]).expect("box"),
            }],
        )
        .expect("fake shard");
        if let KeyDistributionPayloadV1::External {
            plan_root,
            shards_root,
            shard_count,
            recipient_count,
            owner_shard,
            owner_proof,
        } = &sealed.payload
        {
            let _ = non_owner_shard;
            let wrong_owner_payload = KeyDistributionPayloadV1::External {
                plan_root: *plan_root,
                shards_root: *shards_root,
                shard_count: *shard_count,
                recipient_count: *recipient_count,
                owner_shard: Box::new(fake_owner_shard),
                owner_proof: owner_proof.clone(),
            };
            assert_eq!(
                validate_key_distribution_payload(
                    &large_ctx,
                    secret_commit,
                    &wrong_owner_payload,
                    &lazy_users,
                    false,
                ),
                Err(KernelError::Unauthorized)
            );
            // Tampering with shards_root (invalidating owner_proof) MUST fail with ContentRootMismatch!
            let bad_proof_payload = KeyDistributionPayloadV1::External {
                plan_root: *plan_root,
                shards_root: ContentHash::from_bytes([0xFE; 32]),
                shard_count: *shard_count,
                recipient_count: *recipient_count,
                owner_shard: owner_shard.clone(),
                owner_proof: owner_proof.clone(),
            };
            assert_eq!(
                validate_key_distribution_payload(
                    &large_ctx,
                    secret_commit,
                    &bad_proof_payload,
                    &lazy_users,
                    false,
                ),
                Err(KernelError::ContentRootMismatch)
            );
        } else {
            panic!("expected External payload");
        }
    }
}
