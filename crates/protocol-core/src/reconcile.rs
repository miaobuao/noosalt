//! Pure synchronous Range-Based Set Reconciliation (RBSR / Negentropy-style) primitives.
//!
//! - Uses 256-bit modular addition ($\mathbb{Z}/2^{256}\mathbb{Z}$) over uniformly distributed
//!   32-byte `RecordId`s, finalized with domain-separated BLAKE3 + exact item count into a
//!   128-bit `RangeFingerprint` (commutative, associative, order-independent, O(1) prefix-sum query).
//! - Enforces strict structural invariants at decode time: strictly ascending range bounds,
//!   complete `[0, ∞)` coverage, bounded range & ID counts, and strictly in-range sorted `IdList`s.

use crate::cbor::{Decoder, Encoder, SchemaVersion, WireValue};
use crate::error::DecodeError;
use crate::ids::RecordId;

/// Maximum number of ranges permitted in a single `ReconcileMessageV1` wire frame.
pub const MAX_RECONCILE_RANGES_PER_FRAME: usize = 512;

/// Maximum number of `RecordId`s permitted inside a single `IdList` range payload.
pub const MAX_RECONCILE_IDS_PER_RANGE: usize = 64;

/// Maximum total `RecordId`s permitted across all `IdList`s in one wire frame (DoS bound).
pub const MAX_RECONCILE_TOTAL_IDS_PER_FRAME: usize = 2_048;

/// Local slice size threshold below which a peer emits `IdList` directly instead of splitting.
pub const RECONCILE_ID_LIST_THRESHOLD: usize = 32;

/// Branching factor when splitting a mismatched `Fingerprint` range.
pub const RECONCILE_SPLIT_FACTOR: usize = 4;

/// Maximum IDs emitted into `have_for_peer` in a single reconciliation step before yielding
/// the remainder as a `Fingerprint` tail for the next round.
pub const MAX_RECONCILE_OFFER_IDS_PER_STEP: usize = 1_024;

/// 128-bit cryptographic range fingerprint over an ordered `RecordId` slice.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct RangeFingerprint([u8; 16]);

impl RangeFingerprint {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl WireValue for RangeFingerprint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes::<16>()?))
    }
}

/// Converts a 32-byte `RecordId` into four little-endian 64-bit limbs.
pub const fn record_id_to_u256(id: RecordId) -> [u64; 4] {
    let b = id.as_bytes();
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

/// Exact addition modulo $2^{256}$ on four little-endian `u64` limbs.
pub const fn add_u256_mod(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (s0, c0) = a[0].overflowing_add(b[0]);
    let (t1, c1a) = a[1].overflowing_add(b[1]);
    let (s1, c1b) = t1.overflowing_add(c0 as u64);
    let c1 = c1a || c1b;
    let (t2, c2a) = a[2].overflowing_add(b[2]);
    let (s2, c2b) = t2.overflowing_add(c1 as u64);
    let c2 = c2a || c2b;
    let s3 = a[3].wrapping_add(b[3]).wrapping_add(c2 as u64);
    [s0, s1, s2, s3]
}

/// Exact subtraction modulo $2^{256}$ on four little-endian `u64` limbs (`(a - b) mod 2^256`).
pub const fn sub_u256_mod(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (d0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (d1, b1b) = t1.overflowing_sub(b0 as u64);
    let b1 = b1a || b1b;
    let (t2, b2a) = a[2].overflowing_sub(b[2]);
    let (d2, b2b) = t2.overflowing_sub(b1 as u64);
    let b2 = b2a || b2b;
    let d3 = a[3].wrapping_sub(b[3]).wrapping_sub(b2 as u64);
    [d0, d1, d2, d3]
}

/// Commutative, associative 256-bit modular-addition accumulator with exact element count.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReconcileAccumulator {
    sum: [u64; 4],
    count: u64,
}

impl ReconcileAccumulator {
    pub const ZERO: Self = Self {
        sum: [0; 4],
        count: 0,
    };

    pub const fn from_parts(sum: [u64; 4], count: u64) -> Self {
        Self { sum, count }
    }

    pub const fn add_id(&mut self, id: RecordId) {
        self.sum = add_u256_mod(self.sum, record_id_to_u256(id));
        self.count = self.count.wrapping_add(1);
    }

    pub const fn sub_id(&mut self, id: RecordId) {
        self.sum = sub_u256_mod(self.sum, record_id_to_u256(id));
        self.count = self.count.wrapping_sub(1);
    }

    pub const fn add_acc(self, other: Self) -> Self {
        Self {
            sum: add_u256_mod(self.sum, other.sum),
            count: self.count.wrapping_add(other.count),
        }
    }

    pub const fn sub_acc(self, prefix: Self) -> Self {
        Self {
            sum: sub_u256_mod(self.sum, prefix.sum),
            count: self.count.wrapping_sub(prefix.count),
        }
    }

    pub const fn count(&self) -> u64 {
        self.count
    }

    pub const fn sum_limbs(&self) -> [u64; 4] {
        self.sum
    }

    /// Finalizes the accumulator into a domain-separated 128-bit BLAKE3 `RangeFingerprint`.
    pub fn finalize(&self) -> RangeFingerprint {
        let mut h = blake3::Hasher::new();
        h.update(b"spacekernel/rbsr-fp/v1");
        for limb in self.sum {
            h.update(&limb.to_le_bytes());
        }
        h.update(&self.count.to_le_bytes());
        let hash = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        RangeFingerprint(out)
    }
}

/// Half-open interval bound over the 256-bit `RecordId` space (`Finite(id) < Infinity`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReconcileBound {
    Finite(RecordId),
    Infinity,
}

impl ReconcileBound {
    pub const ZERO: Self = Self::Finite(RecordId::from_bytes([0u8; 32]));

    pub fn contains_id(lower: Self, upper: Self, id: RecordId) -> bool {
        let id_bound = Self::Finite(id);
        lower <= id_bound && id_bound < upper
    }
}

impl WireValue for ReconcileBound {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Finite(id) => {
                encoder.array(2);
                encoder.unsigned(0);
                id.encode(encoder);
            }
            Self::Infinity => {
                encoder.array(1);
                encoder.unsigned(1);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(2)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 2) => Ok(Self::Finite(RecordId::decode(decoder)?)),
            (1, 1) => Ok(Self::Infinity),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReconcileRangePayload {
    Skip,
    Fingerprint(RangeFingerprint),
    IdList(Vec<RecordId>),
}

impl WireValue for ReconcileRangePayload {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Skip => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Fingerprint(fp) => {
                encoder.array(2);
                encoder.unsigned(1);
                fp.encode(encoder);
            }
            Self::IdList(ids) => {
                encoder.array(2);
                encoder.unsigned(2);
                encoder.array(ids.len() as u64);
                for id in ids {
                    id.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(2)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 1) => Ok(Self::Skip),
            (1, 2) => Ok(Self::Fingerprint(RangeFingerprint::decode(decoder)?)),
            (2, 2) => {
                let count = decoder.bounded_array_len_max(MAX_RECONCILE_IDS_PER_RANGE)?;
                let mut ids = Vec::new();
                for _ in 0..count {
                    ids.push(RecordId::decode(decoder)?);
                }
                Ok(Self::IdList(ids))
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileRangeV1 {
    pub upper: ReconcileBound,
    pub payload: ReconcileRangePayload,
}

impl WireValue for ReconcileRangeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.upper.encode(encoder);
        self.payload.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let upper = ReconcileBound::decode(decoder)?;
        let payload = ReconcileRangePayload::decode(decoder)?;
        Ok(Self { upper, payload })
    }
}

/// Validated RBSR reconciliation frame covering `[0^256, ∞)` with strictly monotonic bounds,
/// bounded range/ID counts, and strictly sorted in-range `IdList` payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileMessageV1 {
    ranges: Vec<ReconcileRangeV1>,
}

impl ReconcileMessageV1 {
    pub fn new(ranges: Vec<ReconcileRangeV1>) -> Result<Self, DecodeError> {
        if ranges.is_empty() || ranges.len() > MAX_RECONCILE_RANGES_PER_FRAME {
            return Err(DecodeError::InvalidValue);
        }
        let mut prev_upper = ReconcileBound::ZERO;
        let mut total_ids = 0usize;
        for (idx, range) in ranges.iter().enumerate() {
            if idx == 0 {
                // First range covers `[ZERO, range.upper)`; reject empty `[ZERO, ZERO)`!
                if range.upper <= ReconcileBound::ZERO {
                    return Err(DecodeError::InvalidValue);
                }
            } else if range.upper <= prev_upper {
                return Err(DecodeError::InvalidValue);
            }
            if let ReconcileRangePayload::IdList(ids) = &range.payload {
                if ids.len() > MAX_RECONCILE_IDS_PER_RANGE {
                    return Err(DecodeError::LimitExceeded);
                }
                total_ids = total_ids.saturating_add(ids.len());
                if total_ids > MAX_RECONCILE_TOTAL_IDS_PER_FRAME {
                    return Err(DecodeError::LimitExceeded);
                }
                let mut prev_id: Option<RecordId> = None;
                for &id in ids {
                    if !ReconcileBound::contains_id(prev_upper, range.upper, id) {
                        return Err(DecodeError::InvalidValue);
                    }
                    if let Some(prev) = prev_id
                        && id <= prev
                    {
                        return Err(DecodeError::NonCanonical);
                    }
                    prev_id = Some(id);
                }
            }
            prev_upper = range.upper;
        }
        if prev_upper != ReconcileBound::Infinity {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { ranges })
    }

    pub fn ranges(&self) -> &[ReconcileRangeV1] {
        &self.ranges
    }

    pub fn is_all_skip(&self) -> bool {
        self.ranges
            .iter()
            .all(|r| matches!(r.payload, ReconcileRangePayload::Skip))
    }
}

impl WireValue for ReconcileMessageV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.array(self.ranges.len() as u64);
        for range in &self.ranges {
            range.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let count = decoder.bounded_array_len_max(MAX_RECONCILE_RANGES_PER_FRAME)?;
        let mut ranges = Vec::new();
        for _ in 0..count {
            ranges.push(ReconcileRangeV1::decode(decoder)?);
        }
        Self::new(ranges)
    }
}

/// Precomputed prefix-sum index over a sorted, deduplicated `RecordId` list,
/// enabling O(1) range fingerprint evaluation for any `[lo, hi)` slice.
#[derive(Clone, Debug)]
pub struct ReconcileIndex {
    ids: Vec<RecordId>,
    prefix: Vec<ReconcileAccumulator>,
}

impl ReconcileIndex {
    pub(crate) fn from_presorted_ids(ids: Vec<RecordId>) -> Self {
        let mut prefix = Vec::with_capacity(ids.len().saturating_add(1));
        let mut acc = ReconcileAccumulator::ZERO;
        prefix.push(acc);
        for &id in &ids {
            acc.add_id(id);
            prefix.push(acc);
        }
        Self { ids, prefix }
    }

    /// Builds a `ReconcileIndex` from an arbitrary `Vec<RecordId>` (sorting & deduplicating).
    pub fn from_ids(mut ids: Vec<RecordId>) -> Self {
        ids.sort_unstable();
        ids.dedup();
        Self::from_presorted_ids(ids)
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn ids(&self) -> &[RecordId] {
        &self.ids
    }

    /// Locates the index slice `[lo, hi)` of local IDs strictly inside `[lower, upper)`.
    pub fn range_bounds(&self, lower: ReconcileBound, upper: ReconcileBound) -> (usize, usize) {
        let lo = match lower {
            ReconcileBound::Finite(id) => self.ids.partition_point(|x| *x < id),
            ReconcileBound::Infinity => self.ids.len(),
        };
        let hi = match upper {
            ReconcileBound::Finite(id) => self.ids.partition_point(|x| *x < id),
            ReconcileBound::Infinity => self.ids.len(),
        };
        (lo, hi.max(lo))
    }

    /// Computes the exact range accumulator for `self.ids[lo..hi]` in O(1) time via prefix subtraction.
    pub(crate) fn prefix_diff(&self, lo: usize, hi: usize) -> ReconcileAccumulator {
        let lo = lo.min(self.ids.len());
        let hi = hi.min(self.ids.len()).max(lo);
        self.prefix[hi].sub_acc(self.prefix[lo])
    }

    /// Computes the exact `RangeFingerprint` for `self.ids[lo..hi]` in O(1) time.
    pub fn fingerprint(&self, lo: usize, hi: usize) -> RangeFingerprint {
        self.prefix_diff(lo, hi).finalize()
    }

    /// Builds the initial RBSR frame for `[0, ∞)`:
    /// - Small/empty sets (`<= RECONCILE_ID_LIST_THRESHOLD`): 1-RTT `IdList`.
    /// - Larger sets: single 30-byte `Fingerprint` (1-RTT convergence when already synced!).
    pub fn initial_message(&self) -> ReconcileMessageV1 {
        let payload = if self.ids.len() <= RECONCILE_ID_LIST_THRESHOLD {
            ReconcileRangePayload::IdList(self.ids.clone())
        } else {
            ReconcileRangePayload::Fingerprint(self.fingerprint(0, self.ids.len()))
        };
        ReconcileMessageV1 {
            ranges: vec![ReconcileRangeV1 {
                upper: ReconcileBound::Infinity,
                payload,
            }],
        }
    }
}

/// Read-only range-fingerprint and sorted-ID store backing synchronous RBSR steps.
/// Implemented both by in-memory [`ReconcileIndex`] and by persisted incremental range indexes.
pub trait ReconcileStore {
    /// Returns `(count, fingerprint)` for all `RecordId`s strictly inside `[lower, upper)`.
    fn range_summary(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
    ) -> (u64, RangeFingerprint);

    /// Returns up to `parts.saturating_sub(1)` strictly ascending finite split boundaries strictly
    /// inside `(lower, upper)` to partition `[lower, upper)` into up to `parts` sub-ranges.
    fn split_points(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        parts: usize,
    ) -> Vec<ReconcileBound>;

    /// Returns up to `limit` strictly ascending `RecordId`s inside `[lower, upper)`.
    fn range_ids(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        limit: usize,
    ) -> Vec<RecordId>;
}

impl ReconcileStore for ReconcileIndex {
    fn range_summary(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
    ) -> (u64, RangeFingerprint) {
        let (lo, hi) = self.range_bounds(lower, upper);
        (hi.saturating_sub(lo) as u64, self.fingerprint(lo, hi))
    }

    fn split_points(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        parts: usize,
    ) -> Vec<ReconcileBound> {
        if parts < 2 {
            return Vec::new();
        }
        let (lo, hi) = self.range_bounds(lower, upper);
        let len = hi.saturating_sub(lo);
        let effective_parts = parts.min(len);
        if effective_parts < 2 {
            return Vec::new();
        }
        let base_step = len / effective_parts;
        let extra = len % effective_parts;
        let mut cur_lo = lo;
        let mut splits = Vec::with_capacity(effective_parts - 1);
        for p in 0..(effective_parts - 1) {
            let part_len = base_step + usize::from(p < extra);
            let cur_hi = cur_lo + part_len;
            let bound = ReconcileBound::Finite(self.ids[cur_hi]);
            if bound > lower && bound < upper {
                splits.push(bound);
            }
            cur_lo = cur_hi;
        }
        splits
    }

    fn range_ids(
        &self,
        lower: ReconcileBound,
        upper: ReconcileBound,
        limit: usize,
    ) -> Vec<RecordId> {
        let (lo, hi) = self.range_bounds(lower, upper);
        let end = hi.min(lo.saturating_add(limit));
        self.ids[lo..end].to_vec()
    }
}

/// Builds the initial RBSR frame for `[0, ∞)` from any [`ReconcileStore`]:
/// - Small/empty sets (`<= RECONCILE_ID_LIST_THRESHOLD`): 1-RTT `IdList`.
/// - Larger sets: single 30-byte `Fingerprint` (1-RTT convergence when already synced).
pub fn initial_message_for_store<S: ReconcileStore>(store: &S) -> ReconcileMessageV1 {
    let (count, fp) = store.range_summary(ReconcileBound::ZERO, ReconcileBound::Infinity);
    let payload = if count <= RECONCILE_ID_LIST_THRESHOLD as u64 {
        ReconcileRangePayload::IdList(store.range_ids(
            ReconcileBound::ZERO,
            ReconcileBound::Infinity,
            RECONCILE_ID_LIST_THRESHOLD,
        ))
    } else {
        ReconcileRangePayload::Fingerprint(fp)
    };
    ReconcileMessageV1 {
        ranges: vec![ReconcileRangeV1 {
            upper: ReconcileBound::Infinity,
            payload,
        }],
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileStepOutput {
    /// `None` when every range has converged (`Skip`); `Some(msg)` to send in the next round.
    pub response: Option<ReconcileMessageV1>,
    /// Record IDs present in peer's `IdList` that are absent locally.
    pub need_from_peer: Vec<RecordId>,
    /// Record IDs present locally in an `IdList` range that the peer did not list.
    pub have_for_peer: Vec<RecordId>,
}

fn push_range_coalesced(out: &mut Vec<ReconcileRangeV1>, range: ReconcileRangeV1) {
    if matches!(range.payload, ReconcileRangePayload::Skip)
        && let Some(last) = out.last_mut()
        && matches!(last.payload, ReconcileRangePayload::Skip)
    {
        last.upper = range.upper;
        return;
    }
    out.push(range);
}

pub(crate) fn diff_sorted_slices<T: Ord + Copy>(
    local: &[T],
    remote: &[T],
    need_from_peer: &mut Vec<T>,
    have_for_peer: &mut Vec<T>,
) {
    let mut i = 0usize;
    let mut j = 0usize;
    while i < local.len() && j < remote.len() {
        match local[i].cmp(&remote[j]) {
            std::cmp::Ordering::Less => {
                have_for_peer.push(local[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                need_from_peer.push(remote[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    while i < local.len() {
        have_for_peer.push(local[i]);
        i += 1;
    }
    while j < remote.len() {
        need_from_peer.push(remote[j]);
        j += 1;
    }
}

pub(crate) fn compute_reconcile_available_slots(
    out_ranges_len: usize,
    remaining_incoming: usize,
) -> usize {
    // Reserve at most 1 slot for a coalesced `[lower, ∞)` tail range whenever later incoming
    // ranges remain, so earliest mismatched ranges can always split greedily without livelock.
    let tail_reserve = usize::from(remaining_incoming > 0);
    MAX_RECONCILE_RANGES_PER_FRAME
        .saturating_sub(out_ranges_len)
        .saturating_sub(tail_reserve)
}

pub(crate) fn plan_reconcile_split_parts(
    available_slots: usize,
    local_len: usize,
) -> Option<usize> {
    if available_slots >= 2 && local_len >= 2 {
        Some(available_slots.min(RECONCILE_SPLIT_FACTOR).min(local_len))
    } else {
        None
    }
}

pub(crate) fn plan_reconcile_offer_prefix(
    have_len: usize,
    available_slots: usize,
    local_len: usize,
) -> Option<usize> {
    let offer_budget = MAX_RECONCILE_OFFER_IDS_PER_STEP.saturating_sub(have_len);
    if offer_budget > 0 && available_slots >= 2 && local_len >= 2 && local_len > offer_budget {
        Some(offer_budget.min(local_len.saturating_sub(1)))
    } else {
        None
    }
}

/// Pure deterministic RBSR reconciliation step against an incoming validated `ReconcileMessageV1`,
/// backed by any [`ReconcileStore`].
/// Guarantees bounded output ranges (`<= MAX_RECONCILE_RANGES_PER_FRAME`), bounded wire `IdList`s,
/// bounded `have_for_peer` per step, and strict monotonic convergence on every round.
pub fn reconcile_step_with_store<S: ReconcileStore>(
    store: &S,
    incoming: &ReconcileMessageV1,
) -> Result<ReconcileStepOutput, DecodeError> {
    let mut out_ranges: Vec<ReconcileRangeV1> = Vec::new();
    let mut need_from_peer: Vec<RecordId> = Vec::new();
    let mut have_for_peer: Vec<RecordId> = Vec::new();
    let mut emitted_wire_ids = 0usize;

    let incoming_ranges = incoming.ranges();
    let mut lower = ReconcileBound::ZERO;

    for (r_idx, range) in incoming_ranges.iter().enumerate() {
        let upper = range.upper;
        let remaining_incoming = incoming_ranges.len().saturating_sub(r_idx + 1);
        // True Negentropy tail coalescing: once only 1 output slot remains and multiple incoming
        // ranges remain, coalesce the entire suffix `[lower, ∞)` into a single tail `Skip` (if
        // every remaining incoming range is `Skip`) or `Fingerprint` covering `[lower, ∞)`.
        if out_ranges.len() >= MAX_RECONCILE_RANGES_PER_FRAME - 1 && remaining_incoming > 0 {
            let tail_all_skip = incoming_ranges[r_idx..]
                .iter()
                .all(|r| matches!(r.payload, ReconcileRangePayload::Skip));
            let tail_payload = if tail_all_skip {
                ReconcileRangePayload::Skip
            } else {
                let (_, tail_fp) = store.range_summary(lower, ReconcileBound::Infinity);
                ReconcileRangePayload::Fingerprint(tail_fp)
            };
            push_range_coalesced(
                &mut out_ranges,
                ReconcileRangeV1 {
                    upper: ReconcileBound::Infinity,
                    payload: tail_payload,
                },
            );
            break;
        }
        // Greedily allocate remaining frame slots to the earliest mismatched prefix ranges while
        // reserving 1 slot for tail coalescing whenever later incoming ranges exist.
        let available_slots =
            compute_reconcile_available_slots(out_ranges.len(), remaining_incoming);

        match &range.payload {
            ReconcileRangePayload::Skip => {
                push_range_coalesced(
                    &mut out_ranges,
                    ReconcileRangeV1 {
                        upper,
                        payload: ReconcileRangePayload::Skip,
                    },
                );
            }
            ReconcileRangePayload::Fingerprint(remote_fp) => {
                let (local_count_u64, local_fp) = store.range_summary(lower, upper);
                let local_len = usize::try_from(local_count_u64).unwrap_or(usize::MAX);
                if local_fp == *remote_fp {
                    push_range_coalesced(
                        &mut out_ranges,
                        ReconcileRangeV1 {
                            upper,
                            payload: ReconcileRangePayload::Skip,
                        },
                    );
                } else if local_len <= RECONCILE_ID_LIST_THRESHOLD
                    && emitted_wire_ids.saturating_add(local_len)
                        <= MAX_RECONCILE_TOTAL_IDS_PER_FRAME
                {
                    let ids = store.range_ids(lower, upper, local_len);
                    emitted_wire_ids = emitted_wire_ids.saturating_add(ids.len());
                    push_range_coalesced(
                        &mut out_ranges,
                        ReconcileRangeV1 {
                            upper,
                            payload: ReconcileRangePayload::IdList(ids),
                        },
                    );
                } else if let Some(parts) = plan_reconcile_split_parts(available_slots, local_len) {
                    let raw_splits = store.split_points(lower, upper, parts);
                    let mut valid_splits: Vec<ReconcileBound> =
                        Vec::with_capacity(parts.saturating_sub(1));
                    let mut prev_bound = lower;
                    for b in raw_splits {
                        if valid_splits.len() + 1 >= parts {
                            break;
                        }
                        if b > prev_bound && b < upper {
                            valid_splits.push(b);
                            prev_bound = b;
                        }
                    }
                    if valid_splits.is_empty() {
                        push_range_coalesced(
                            &mut out_ranges,
                            ReconcileRangeV1 {
                                upper,
                                payload: ReconcileRangePayload::Fingerprint(local_fp),
                            },
                        );
                    } else {
                        let mut sub_lower = lower;
                        for sub_upper in valid_splits.into_iter().chain(std::iter::once(upper)) {
                            let (sub_count_u64, sub_fp) = store.range_summary(sub_lower, sub_upper);
                            let sub_len = usize::try_from(sub_count_u64).unwrap_or(usize::MAX);
                            let sub_payload = if sub_len <= RECONCILE_ID_LIST_THRESHOLD
                                && emitted_wire_ids.saturating_add(sub_len)
                                    <= MAX_RECONCILE_TOTAL_IDS_PER_FRAME
                            {
                                let ids = store.range_ids(sub_lower, sub_upper, sub_len);
                                emitted_wire_ids = emitted_wire_ids.saturating_add(ids.len());
                                ReconcileRangePayload::IdList(ids)
                            } else {
                                ReconcileRangePayload::Fingerprint(sub_fp)
                            };
                            push_range_coalesced(
                                &mut out_ranges,
                                ReconcileRangeV1 {
                                    upper: sub_upper,
                                    payload: sub_payload,
                                },
                            );
                            sub_lower = sub_upper;
                        }
                    }
                } else {
                    // Frame slot budget tight: emit single Fingerprint so next round continues splitting.
                    push_range_coalesced(
                        &mut out_ranges,
                        ReconcileRangeV1 {
                            upper,
                            payload: ReconcileRangePayload::Fingerprint(local_fp),
                        },
                    );
                }
            }
            ReconcileRangePayload::IdList(remote_ids) => {
                let (local_count_u64, local_fp) = store.range_summary(lower, upper);
                let local_len = usize::try_from(local_count_u64).unwrap_or(usize::MAX);
                let offer_budget =
                    MAX_RECONCILE_OFFER_IDS_PER_STEP.saturating_sub(have_for_peer.len());
                if local_len <= offer_budget {
                    let local_ids = store.range_ids(lower, upper, local_len);
                    diff_sorted_slices(
                        &local_ids,
                        remote_ids,
                        &mut need_from_peer,
                        &mut have_for_peer,
                    );
                    push_range_coalesced(
                        &mut out_ranges,
                        ReconcileRangeV1 {
                            upper,
                            payload: ReconcileRangePayload::Skip,
                        },
                    );
                } else if let Some(take_n) =
                    plan_reconcile_offer_prefix(have_for_peer.len(), available_slots, local_len)
                {
                    // Local range exceeds remaining single-step offer budget (e.g., cold initial sync):
                    // consume a bounded non-empty prefix `[lower, split_id)` now (`1 <= take_n < len`,
                    // guaranteeing `split_id > local_slice[0] >= lower`) and emit a `Fingerprint` tail
                    // `[split_id, upper)` so the peer pulls the next slice cleanly on the next round.
                    let fetched = store.range_ids(lower, upper, take_n.saturating_add(1));
                    if fetched.len() > take_n {
                        let split_id = fetched[take_n];
                        let remote_split = remote_ids.partition_point(|id| *id < split_id);
                        diff_sorted_slices(
                            &fetched[..take_n],
                            &remote_ids[..remote_split],
                            &mut need_from_peer,
                            &mut have_for_peer,
                        );
                        push_range_coalesced(
                            &mut out_ranges,
                            ReconcileRangeV1 {
                                upper: ReconcileBound::Finite(split_id),
                                payload: ReconcileRangePayload::Skip,
                            },
                        );
                        let (_, tail_fp) =
                            store.range_summary(ReconcileBound::Finite(split_id), upper);
                        push_range_coalesced(
                            &mut out_ranges,
                            ReconcileRangeV1 {
                                upper,
                                payload: ReconcileRangePayload::Fingerprint(tail_fp),
                            },
                        );
                    } else {
                        diff_sorted_slices(
                            &fetched,
                            remote_ids,
                            &mut need_from_peer,
                            &mut have_for_peer,
                        );
                        push_range_coalesced(
                            &mut out_ranges,
                            ReconcileRangeV1 {
                                upper,
                                payload: ReconcileRangePayload::Skip,
                            },
                        );
                    }
                } else {
                    // Remaining offer budget or output range slots are exhausted: defer this range
                    // via its exact `Fingerprint` so `have_for_peer` NEVER breaches single-step caps!
                    push_range_coalesced(
                        &mut out_ranges,
                        ReconcileRangeV1 {
                            upper,
                            payload: ReconcileRangePayload::Fingerprint(local_fp),
                        },
                    );
                }
            }
        }

        lower = upper;
    }

    let msg = ReconcileMessageV1::new(out_ranges)?;
    let response = if msg.is_all_skip() { None } else { Some(msg) };
    Ok(ReconcileStepOutput {
        response,
        need_from_peer,
        have_for_peer,
    })
}

/// Pure deterministic RBSR reconciliation step against an incoming validated `ReconcileMessageV1`.
/// Guarantees bounded output ranges (`<= MAX_RECONCILE_RANGES_PER_FRAME`), bounded wire `IdList`s,
/// bounded `have_for_peer` per step, and strict monotonic convergence on every round.
pub fn reconcile_step(
    index: &ReconcileIndex,
    incoming: &ReconcileMessageV1,
) -> Result<ReconcileStepOutput, DecodeError> {
    reconcile_step_with_store(index, incoming)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id_from_u64(v: u64) -> RecordId {
        let mut h = blake3::Hasher::new();
        h.update(&v.to_le_bytes());
        RecordId::from_bytes(*h.finalize().as_bytes())
    }

    #[test]
    fn rbsr_converges_for_identical_small_delta_and_cold_5k_sets() {
        // 1. 5,000 identical records converge in 1 single round with ZERO IDs transferred!
        let base: Vec<RecordId> = (0u64..5_000).map(id_from_u64).collect();
        let idx_a = ReconcileIndex::from_ids(base.clone());
        let idx_b = ReconcileIndex::from_ids(base.clone());
        let m0 = idx_a.initial_message();
        let step1 = reconcile_step(&idx_b, &m0).expect("step1");
        assert!(step1.response.is_none());
        assert!(step1.need_from_peer.is_empty());
        assert!(step1.have_for_peer.is_empty());

        // 2. 5,000 shared + 7 unique on A + 9 unique on B -> exact symmetric difference!
        let mut a_ids = base.clone();
        let mut b_ids = base.clone();
        let a_only: Vec<RecordId> = (100_000u64..100_007).map(id_from_u64).collect();
        let b_only: Vec<RecordId> = (200_000u64..200_009).map(id_from_u64).collect();
        a_ids.extend_from_slice(&a_only);
        b_ids.extend_from_slice(&b_only);
        let idx_a = ReconcileIndex::from_ids(a_ids);
        let idx_b = ReconcileIndex::from_ids(b_ids);

        let mut a_needs = Vec::new();
        let mut b_needs = Vec::new();
        let mut msg = Some(idx_a.initial_message());
        let mut turn_b = true;
        let mut rounds = 0usize;
        while let Some(m) = msg {
            rounds += 1;
            assert!(rounds <= 20, "must converge in O(log N) rounds");
            // Roundtrip wire encoding every round!
            let wire = m.to_canonical_bytes();
            let decoded = ReconcileMessageV1::from_canonical_bytes(&wire).expect("decode");
            assert_eq!(decoded, m);
            if turn_b {
                let out = reconcile_step(&idx_b, &decoded).expect("b step");
                b_needs.extend(out.need_from_peer);
                a_needs.extend(out.have_for_peer);
                msg = out.response;
            } else {
                let out = reconcile_step(&idx_a, &decoded).expect("a step");
                a_needs.extend(out.need_from_peer);
                b_needs.extend(out.have_for_peer);
                msg = out.response;
            }
            turn_b = !turn_b;
        }
        a_needs.sort_unstable();
        b_needs.sort_unstable();
        let mut expected_a = b_only;
        let mut expected_b = a_only;
        expected_a.sort_unstable();
        expected_b.sort_unstable();
        assert_eq!(a_needs, expected_a);
        assert_eq!(b_needs, expected_b);

        // 3. Cold initial sync: A has 0, B has 5,000 -> discovers ALL 5,000 in bounded steps!
        let empty_a = ReconcileIndex::from_ids(Vec::new());
        let full_b = ReconcileIndex::from_ids(base.clone());
        let mut discovered = Vec::new();
        let mut msg = Some(empty_a.initial_message());
        let mut turn_b = true;
        let mut cold_rounds = 0usize;
        while let Some(m) = msg {
            cold_rounds += 1;
            assert!(cold_rounds <= 20, "cold 5k sync must converge cleanly");
            if turn_b {
                let out = reconcile_step(&full_b, &m).expect("b cold");
                discovered.extend(out.have_for_peer);
                assert!(out.need_from_peer.is_empty());
                msg = out.response;
            } else {
                let out = reconcile_step(&empty_a, &m).expect("a cold");
                discovered.extend(out.need_from_peer);
                assert!(out.have_for_peer.is_empty());
                msg = out.response;
            }
            turn_b = !turn_b;
        }
        discovered.sort_unstable();
        let mut sorted_base = base;
        sorted_base.sort_unstable();
        assert_eq!(discovered, sorted_base);
    }

    #[test]
    fn rbsr_512_mismatched_large_ranges_converge_without_livelock() {
        // Construct two completely disjoint large datasets distributed across 512+ distinct buckets,
        // each bucket containing > RECONCILE_ID_LIST_THRESHOLD (40) items on BOTH sides.
        // Feed a saturated 512-range mismatched Fingerprint frame directly into `reconcile_step`
        // (the exact worst-case input that previously triggered an infinite ping-pong livelock).
        const BUCKETS: usize = MAX_RECONCILE_RANGES_PER_FRAME;
        const ITEMS_PER_BUCKET: usize = RECONCILE_ID_LIST_THRESHOLD + 8;

        let make_bucket_id = |bucket: usize, side: u8, item: usize| -> RecordId {
            let mut raw = [0u8; 32];
            let b_u16 = u16::try_from(bucket).expect("bucket fits u16");
            raw[0..2].copy_from_slice(&b_u16.to_be_bytes());
            raw[2] = side;
            let i_u32 = u32::try_from(item).expect("item fits u32");
            raw[3..7].copy_from_slice(&i_u32.to_be_bytes());
            RecordId::from_bytes(raw)
        };

        let mut a_ids = Vec::with_capacity(BUCKETS * ITEMS_PER_BUCKET);
        let mut b_ids = Vec::with_capacity(BUCKETS * ITEMS_PER_BUCKET);
        for bucket in 0..BUCKETS {
            for item in 0..ITEMS_PER_BUCKET {
                a_ids.push(make_bucket_id(bucket, 0x01, item));
                b_ids.push(make_bucket_id(bucket, 0x02, item));
            }
        }
        let idx_a = ReconcileIndex::from_ids(a_ids.clone());
        let idx_b = ReconcileIndex::from_ids(b_ids.clone());

        // Build an exact 512-range frame where EVERY single range mismatches and has 40 items on both sides.
        let mut saturated_ranges = Vec::with_capacity(BUCKETS);
        let mut lower = ReconcileBound::ZERO;
        for bucket in 0..BUCKETS {
            let upper = if bucket + 1 == BUCKETS {
                ReconcileBound::Infinity
            } else {
                let mut bound = [0u8; 32];
                let next_b = u16::try_from(bucket + 1).expect("next bucket fits u16");
                bound[0..2].copy_from_slice(&next_b.to_be_bytes());
                ReconcileBound::Finite(RecordId::from_bytes(bound))
            };
            let (lo, hi) = idx_a.range_bounds(lower, upper);
            assert_eq!(hi - lo, ITEMS_PER_BUCKET);
            saturated_ranges.push(ReconcileRangeV1 {
                upper,
                payload: ReconcileRangePayload::Fingerprint(idx_a.fingerprint(lo, hi)),
            });
            lower = upper;
        }
        let initial_saturated =
            ReconcileMessageV1::new(saturated_ranges).expect("512-range saturated frame valid");
        assert_eq!(
            initial_saturated.ranges().len(),
            MAX_RECONCILE_RANGES_PER_FRAME
        );

        // First step MUST make strict progress by splitting the earliest mismatched range and
        // coalescing the overflowing suffix into a single tail Fingerprint rather than echoing 512 ranges.
        let first_step = reconcile_step(&idx_b, &initial_saturated).expect("first step");
        let first_resp = first_step
            .response
            .as_ref()
            .expect("must continue reconciling");
        assert!(first_resp.ranges().len() <= MAX_RECONCILE_RANGES_PER_FRAME);
        assert!(
            first_resp.ranges()[0].upper < initial_saturated.ranges()[0].upper,
            "earliest mismatched range must split strictly"
        );
        assert_eq!(
            first_resp.ranges().last().expect("non-empty").upper,
            ReconcileBound::Infinity
        );
        assert_ne!(
            first_resp, &initial_saturated,
            "must never echo an identical saturated frame"
        );

        // Run the full reconciliation loop to convergence starting from the saturated 512-range frame!
        let mut a_needs = Vec::new();
        let mut b_needs = Vec::new();
        let mut msg = Some(initial_saturated);
        let mut turn_b = true;
        let mut rounds = 0usize;
        let mut prev_wire: Option<Vec<u8>> = None;
        while let Some(m) = msg {
            rounds += 1;
            assert!(
                rounds <= 128,
                "512 saturated mismatched buckets must converge in finite rounds (hit {rounds})"
            );
            assert!(m.ranges().len() <= MAX_RECONCILE_RANGES_PER_FRAME);
            let wire = m.to_canonical_bytes();
            if let Some(ref prev) = prev_wire {
                assert_ne!(
                    prev, &wire,
                    "identical consecutive frame indicates livelock"
                );
            }
            prev_wire = Some(wire.clone());
            let decoded = ReconcileMessageV1::from_canonical_bytes(&wire).expect("canonical wire");
            assert_eq!(decoded, m);
            if turn_b {
                let out = reconcile_step(&idx_b, &decoded).expect("b step");
                assert!(out.have_for_peer.len() <= MAX_RECONCILE_OFFER_IDS_PER_STEP);
                b_needs.extend(out.need_from_peer);
                a_needs.extend(out.have_for_peer);
                msg = out.response;
            } else {
                let out = reconcile_step(&idx_a, &decoded).expect("a step");
                assert!(out.have_for_peer.len() <= MAX_RECONCILE_OFFER_IDS_PER_STEP);
                a_needs.extend(out.need_from_peer);
                b_needs.extend(out.have_for_peer);
                msg = out.response;
            }
            turn_b = !turn_b;
        }

        a_needs.sort_unstable();
        a_needs.dedup();
        b_needs.sort_unstable();
        b_needs.dedup();
        let mut expected_a = b_ids;
        let mut expected_b = a_ids;
        expected_a.sort_unstable();
        expected_b.sort_unstable();
        assert_eq!(a_needs, expected_a);
        assert_eq!(b_needs, expected_b);
    }

    #[test]
    fn rbsr_tail_coalescing_preserves_all_skip_suffix_as_skip() {
        // Fill exactly MAX_RECONCILE_RANGES_PER_FRAME - 1 output ranges (127 buckets split 4-way = 508,
        // plus 1 bucket split 3-way = 511) followed by two trailing Skip ranges; tail coalescing
        // must emit Skip rather than reopening already-converged suffix ranges.
        let mut b_ids = Vec::new();
        let mut incoming_ranges = Vec::new();
        for bucket in 0u16..128 {
            let upper = ReconcileBound::Finite(RecordId::from_bytes({
                let mut raw = [0u8; 32];
                raw[0..2].copy_from_slice(&(bucket + 1).to_be_bytes());
                raw
            }));
            for item in 0u32..40 {
                let mut raw = [0u8; 32];
                raw[0..2].copy_from_slice(&bucket.to_be_bytes());
                raw[2..6].copy_from_slice(&item.to_be_bytes());
                b_ids.push(RecordId::from_bytes(raw));
            }
            incoming_ranges.push(ReconcileRangeV1 {
                upper,
                payload: ReconcileRangePayload::Fingerprint(ReconcileAccumulator::ZERO.finalize()),
            });
        }
        incoming_ranges.push(ReconcileRangeV1 {
            upper: ReconcileBound::Finite(RecordId::from_bytes([0xFE; 32])),
            payload: ReconcileRangePayload::Skip,
        });
        incoming_ranges.push(ReconcileRangeV1 {
            upper: ReconcileBound::Infinity,
            payload: ReconcileRangePayload::Skip,
        });

        let idx_b = ReconcileIndex::from_ids(b_ids);
        let frame = ReconcileMessageV1::new(incoming_ranges).expect("valid frame");
        let step = reconcile_step(&idx_b, &frame).expect("step");
        let resp = step.response.expect("must have response");
        assert_eq!(resp.ranges().len(), MAX_RECONCILE_RANGES_PER_FRAME);
        assert_eq!(
            resp.ranges().last().expect("last").payload,
            ReconcileRangePayload::Skip
        );
    }
}
