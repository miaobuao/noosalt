use std::collections::BTreeSet;

use crate::cipher::CipherObjectV1;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::fact::SignedFactEnvelopeV1;
use crate::{AccessDomainId, FactId, ResourceId, ResourceKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DomainSyncKey {
    pub resource: ResourceId,
    pub fact: FactId,
}

impl WireValue for DomainSyncKey {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.resource.encode(encoder);
        self.fact.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            resource: ResourceId::decode(decoder)?,
            fact: FactId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainSyncItem {
    pub key: DomainSyncKey,
    pub kind: ResourceKind,
}

impl WireValue for DomainSyncItem {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.key.resource.encode(encoder);
        self.key.fact.encode(encoder);
        self.kind.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            key: DomainSyncKey {
                resource: ResourceId::decode(decoder)?,
                fact: FactId::decode(decoder)?,
            },
            kind: ResourceKind::decode(decoder)?,
        })
    }
}

/// Associative, commutative 256-bit range fingerprint (sum mod `2^256` of
/// domain-separated per-item digests) permitting O(1) prefix subtraction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DomainSyncFingerprint(pub [u8; 32]);

impl DomainSyncFingerprint {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn for_item(domain: AccessDomainId, item: &DomainSyncItem) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-domain-sync-item-v1");
        hasher.update(domain.as_bytes());
        hasher.update(item.key.resource.as_bytes());
        hasher.update(item.key.fact.object_id().as_bytes());
        hasher.update(&[match item.kind {
            ResourceKind::File => 0,
            ResourceKind::Directory => 1,
            ResourceKind::AppendLog => 2,
        }]);
        Self(*hasher.finalize().as_bytes())
    }

    pub fn combine(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        let a_chunks = self.0.as_chunks::<8>().0;
        let b_chunks = other.0.as_chunks::<8>().0;
        let mut carry = 0_u128;
        for (idx, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let a = u64::from_le_bytes(a_chunks[idx]) as u128;
            let b = u64::from_le_bytes(b_chunks[idx]) as u128;
            let sum = a + b + carry;
            *chunk = sum.to_le_bytes().as_chunks::<8>().0[0];
            carry = sum >> 64;
        }
        Self(out)
    }

    pub fn difference(self, prefix: Self) -> Self {
        let mut out = [0u8; 32];
        let a_chunks = self.0.as_chunks::<8>().0;
        let b_chunks = prefix.0.as_chunks::<8>().0;
        let mut borrow = 0_u128;
        for (idx, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let a = u64::from_le_bytes(a_chunks[idx]) as u128;
            let b = u64::from_le_bytes(b_chunks[idx]) as u128;
            let sub = (1_u128 << 64) + a - b - borrow;
            *chunk = sub.to_le_bytes().as_chunks::<8>().0[0];
            borrow = 1 - (sub >> 64);
        }
        Self(out)
    }
}

impl WireValue for DomainSyncFingerprint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

fn validate_bounds(
    start: Option<DomainSyncKey>,
    end: Option<DomainSyncKey>,
) -> Result<(), DecodeError> {
    if let (Some(s), Some(e)) = (start, end)
        && s >= e
    {
        return Err(DecodeError::InvalidValue);
    }
    Ok(())
}

fn encode_optional_key(encoder: &mut Encoder, key: Option<DomainSyncKey>) {
    match key {
        Some(key) => key.encode(encoder),
        None => encoder.null(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainSyncRangeClaim {
    pub start: Option<DomainSyncKey>,
    pub end: Option<DomainSyncKey>,
    pub count: u64,
    pub fingerprint: DomainSyncFingerprint,
}

impl WireValue for DomainSyncRangeClaim {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encode_optional_key(encoder, self.start);
        encode_optional_key(encoder, self.end);
        encoder.unsigned(self.count);
        self.fingerprint.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let start = decoder.optional()?;
        let end = decoder.optional()?;
        validate_bounds(start, end)?;
        let count = decoder.unsigned()?;
        let fingerprint = DomainSyncFingerprint::decode(decoder)?;
        if count == 0 && fingerprint != DomainSyncFingerprint::ZERO {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            start,
            end,
            count,
            fingerprint,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainSyncRangeResolution {
    Match {
        start: Option<DomainSyncKey>,
        end: Option<DomainSyncKey>,
    },
    Items {
        start: Option<DomainSyncKey>,
        end: Option<DomainSyncKey>,
        items: Vec<DomainSyncItem>,
    },
    Split {
        start: Option<DomainSyncKey>,
        end: Option<DomainSyncKey>,
        claims: Vec<DomainSyncRangeClaim>,
    },
}

impl DomainSyncRangeResolution {
    /// Hard protocol bound on sub-range fanout in a single `Split` response so a
    /// Byzantine peer cannot amplify one range request into unbounded claims.
    pub const MAX_SPLIT_CLAIMS: usize = 64;

    pub fn bounds(&self) -> (Option<DomainSyncKey>, Option<DomainSyncKey>) {
        match self {
            Self::Match { start, end }
            | Self::Items { start, end, .. }
            | Self::Split { start, end, .. } => (*start, *end),
        }
    }
}

impl WireValue for DomainSyncRangeResolution {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Match { start, end } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encode_optional_key(encoder, *start);
                encode_optional_key(encoder, *end);
            }
            Self::Items { start, end, items } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encode_optional_key(encoder, *start);
                encode_optional_key(encoder, *end);
                encoder.array(items.len() as u64);
                for item in items {
                    item.encode(encoder);
                }
            }
            Self::Split { start, end, claims } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encode_optional_key(encoder, *start);
                encode_optional_key(encoder, *end);
                encoder.array(claims.len() as u64);
                for claim in claims {
                    claim.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        let start = decoder.optional()?;
        let end = decoder.optional()?;
        validate_bounds(start, end)?;
        match (tag, fields) {
            (0, 4) => Ok(Self::Match { start, end }),
            (1, 5) => {
                let (len, mut items) = decoder.bounded_vec::<DomainSyncItem>()?;
                for _ in 0..len {
                    let item = DomainSyncItem::decode(decoder)?;
                    if !start.is_none_or(|s| item.key >= s) || !end.is_none_or(|e| item.key < e) {
                        return Err(DecodeError::InvalidValue);
                    }
                    if items
                        .last()
                        .is_some_and(|prev: &DomainSyncItem| prev.key >= item.key)
                    {
                        return Err(DecodeError::NonCanonical);
                    }
                    items.push(item);
                }
                Ok(Self::Items { start, end, items })
            }
            (2, 5) => {
                let (len, mut claims) =
                    decoder.bounded_vec_max::<DomainSyncRangeClaim>(Self::MAX_SPLIT_CLAIMS)?;
                if len < 2 {
                    return Err(DecodeError::InvalidValue);
                }
                for _ in 0..len {
                    let claim = DomainSyncRangeClaim::decode(decoder)?;
                    if let Some(prev) = claims.last() {
                        let prev: &DomainSyncRangeClaim = prev;
                        if prev.end.is_none() || prev.end != claim.start {
                            return Err(DecodeError::InvalidValue);
                        }
                    } else if claim.start != start {
                        return Err(DecodeError::InvalidValue);
                    }
                    claims.push(claim);
                }
                if claims.last().is_some_and(|last| last.end != end) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Split { start, end, claims })
            }
            (0..=2, _) => Err(DecodeError::UnexpectedType),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainSyncBodyCursor {
    pub target: ResourceId,
    pub version: FactId,
    pub start_ordinal: u64,
}

impl WireValue for DomainSyncBodyCursor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        encoder.unsigned(self.start_ordinal);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            target: ResourceId::decode(decoder)?,
            version: FactId::decode(decoder)?,
            start_ordinal: decoder.unsigned()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSyncBodyChunk {
    pub target: ResourceId,
    pub version: FactId,
    pub ordinal: u64,
    pub object: Box<CipherObjectV1>,
}

impl WireValue for DomainSyncBodyChunk {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        encoder.unsigned(self.ordinal);
        self.object.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            target: ResourceId::decode(decoder)?,
            version: FactId::decode(decoder)?,
            ordinal: decoder.unsigned()?,
            object: Box::new(CipherObjectV1::decode(decoder)?),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainSyncRequest {
    Reconcile {
        ranges: Vec<DomainSyncRangeClaim>,
    },
    FetchFacts {
        keys: Vec<DomainSyncKey>,
    },
    FetchBodies {
        cursors: Vec<DomainSyncBodyCursor>,
        max_bytes: u32,
        max_objects: u32,
    },
}

impl DomainSyncRequest {
    pub const MAX_ENCODED_LEN: usize = 256 * 1024;
    pub const MAX_RANGES_PER_REQUEST: usize = 32;
    pub const MAX_FACT_KEYS_PER_REQUEST: usize = 128;
    pub const MAX_CURSORS_PER_REQUEST: usize = 128;
}

impl WireValue for DomainSyncRequest {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Reconcile { ranges } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.array(ranges.len() as u64);
                for range in ranges {
                    range.encode(encoder);
                }
            }
            Self::FetchFacts { keys } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.array(keys.len() as u64);
                for key in keys {
                    key.encode(encoder);
                }
            }
            Self::FetchBodies {
                cursors,
                max_bytes,
                max_objects,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encoder.array(cursors.len() as u64);
                for cursor in cursors {
                    cursor.encode(encoder);
                }
                encoder.unsigned(u64::from(*max_bytes));
                encoder.unsigned(u64::from(*max_objects));
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, fields) {
            (0, 3) => {
                let (len, mut ranges) = decoder
                    .bounded_vec_max::<DomainSyncRangeClaim>(Self::MAX_RANGES_PER_REQUEST)?;
                if len == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                for _ in 0..len {
                    ranges.push(DomainSyncRangeClaim::decode(decoder)?);
                }
                Ok(Self::Reconcile { ranges })
            }
            (1, 3) => {
                let (len, mut keys) =
                    decoder.bounded_vec_max::<DomainSyncKey>(Self::MAX_FACT_KEYS_PER_REQUEST)?;
                if len == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                for _ in 0..len {
                    keys.push(DomainSyncKey::decode(decoder)?);
                }
                Ok(Self::FetchFacts { keys })
            }
            (2, 5) => {
                let (len, mut cursors) = decoder
                    .bounded_vec_max::<DomainSyncBodyCursor>(Self::MAX_CURSORS_PER_REQUEST)?;
                if len == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                for _ in 0..len {
                    cursors.push(DomainSyncBodyCursor::decode(decoder)?);
                }
                let max_bytes =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
                let max_objects =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
                if max_bytes == 0 || max_objects == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::FetchBodies {
                    cursors,
                    max_bytes,
                    max_objects,
                })
            }
            (0..=2, _) => Err(DecodeError::UnexpectedType),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainSyncResponse {
    Reconcile {
        resolutions: Vec<DomainSyncRangeResolution>,
    },
    Facts {
        facts: Vec<SignedFactEnvelopeV1>,
        has_more: bool,
    },
    Bodies {
        chunks: Vec<DomainSyncBodyChunk>,
        completed: Vec<DomainSyncKey>,
        unavailable: Vec<DomainSyncKey>,
        truncated: bool,
    },
}

impl DomainSyncResponse {
    pub const MAX_RECONCILE_LEN: usize = 512 * 1024;
}

impl WireValue for DomainSyncResponse {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Reconcile { resolutions } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.array(resolutions.len() as u64);
                for resolution in resolutions {
                    resolution.encode(encoder);
                }
            }
            Self::Facts { facts, has_more } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.array(facts.len() as u64);
                for fact in facts {
                    fact.encode(encoder);
                }
                encoder.boolean(*has_more);
            }
            Self::Bodies {
                chunks,
                completed,
                unavailable,
                truncated,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encoder.array(chunks.len() as u64);
                for chunk in chunks {
                    chunk.encode(encoder);
                }
                encoder.array(completed.len() as u64);
                for key in completed {
                    key.encode(encoder);
                }
                encoder.array(unavailable.len() as u64);
                for key in unavailable {
                    key.encode(encoder);
                }
                encoder.boolean(*truncated);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, fields) {
            (0, 3) => {
                let (len, mut resolutions) = decoder.bounded_vec::<DomainSyncRangeResolution>()?;
                for _ in 0..len {
                    resolutions.push(DomainSyncRangeResolution::decode(decoder)?);
                }
                Ok(Self::Reconcile { resolutions })
            }
            (1, 4) => {
                let (len, mut facts) = decoder.bounded_vec::<SignedFactEnvelopeV1>()?;
                for _ in 0..len {
                    facts.push(SignedFactEnvelopeV1::decode(decoder)?);
                }
                let has_more = decoder.boolean()?;
                Ok(Self::Facts { facts, has_more })
            }
            (2, 6) => {
                let (chunk_len, mut chunks) = decoder.bounded_vec::<DomainSyncBodyChunk>()?;
                for _ in 0..chunk_len {
                    chunks.push(DomainSyncBodyChunk::decode(decoder)?);
                }
                let (comp_len, mut completed) = decoder.bounded_vec::<DomainSyncKey>()?;
                for _ in 0..comp_len {
                    completed.push(DomainSyncKey::decode(decoder)?);
                }
                let (unavail_len, mut unavailable) = decoder.bounded_vec::<DomainSyncKey>()?;
                for _ in 0..unavail_len {
                    unavailable.push(DomainSyncKey::decode(decoder)?);
                }
                let truncated = decoder.boolean()?;
                Ok(Self::Bodies {
                    chunks,
                    completed,
                    unavailable,
                    truncated,
                })
            }
            (0..=2, _) => Err(DecodeError::UnexpectedType),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Sorted prefix-sum index over one domain's disclosed `(resource, fact)` pairs
/// supporting O(log N + K) Willow-inspired Range-Based Set Reconciliation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSyncIndex {
    domain: AccessDomainId,
    items: Vec<DomainSyncItem>,
    prefix: Vec<DomainSyncFingerprint>,
}

impl DomainSyncIndex {
    pub const SMALL_RANGE_THRESHOLD: usize = 64;
    pub const SPLIT_FANOUT: usize = 16;
    pub const MAX_COLD_ITEMS: usize = 1024;
    /// Maximum recursive split depth tolerated from a remote peer during RBSR.
    /// With 16-way honest splits, depth 32 spans up to 16^32 = 2^128 keys while
    /// bounding DFS client memory to O(MAX_RECONCILE_DEPTH * MAX_SPLIT_CLAIMS).
    pub const MAX_RECONCILE_DEPTH: u8 = 32;

    pub fn new(domain: AccessDomainId, mut items: Vec<DomainSyncItem>) -> Self {
        items.sort_unstable_by_key(|item| item.key);
        items.dedup_by(|a, b| a.key == b.key);
        let mut prefix = Vec::with_capacity(items.len() + 1);
        let mut running = DomainSyncFingerprint::ZERO;
        prefix.push(running);
        for item in &items {
            running = running.combine(DomainSyncFingerprint::for_item(domain, item));
            prefix.push(running);
        }
        Self {
            domain,
            items,
            prefix,
        }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn items(&self) -> &[DomainSyncItem] {
        &self.items
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    fn bounds(&self, start: Option<DomainSyncKey>, end: Option<DomainSyncKey>) -> (usize, usize) {
        let lo = match start {
            None => 0,
            Some(s) => self.items.partition_point(|item| item.key < s),
        };
        let hi = match end {
            None => self.items.len(),
            Some(e) => self.items.partition_point(|item| item.key < e),
        };
        (lo, hi.max(lo))
    }

    pub fn contains(&self, key: DomainSyncKey) -> bool {
        self.items
            .binary_search_by_key(&key, |item| item.key)
            .is_ok()
    }

    pub fn range_claim(
        &self,
        start: Option<DomainSyncKey>,
        end: Option<DomainSyncKey>,
    ) -> DomainSyncRangeClaim {
        let (lo, hi) = self.bounds(start, end);
        let fingerprint = self.prefix[hi].difference(self.prefix[lo]);
        DomainSyncRangeClaim {
            start,
            end,
            count: (hi - lo) as u64,
            fingerprint,
        }
    }

    fn split_claims(
        &self,
        start: Option<DomainSyncKey>,
        end: Option<DomainSyncKey>,
        lo: usize,
        hi: usize,
    ) -> Vec<DomainSyncRangeClaim> {
        let count = hi - lo;
        let parts = Self::SPLIT_FANOUT.min(count).max(2);
        let mut boundaries = Vec::with_capacity(parts + 1);
        boundaries.push(lo);
        let mut prev = lo;
        for step in 1..parts {
            let mut idx = lo + (count * step) / parts;
            if idx <= prev {
                idx = prev + 1;
            }
            let remaining_parts = parts - step;
            if idx > hi - remaining_parts {
                idx = hi - remaining_parts;
            }
            boundaries.push(idx);
            prev = idx;
        }
        boundaries.push(hi);

        let mut claims = Vec::with_capacity(parts);
        for i in 0..parts {
            let sub_lo = boundaries[i];
            let sub_hi = boundaries[i + 1];
            let sub_start = if i == 0 {
                start
            } else {
                Some(self.items[sub_lo].key)
            };
            let sub_end = if i + 1 == parts {
                end
            } else {
                Some(self.items[sub_hi].key)
            };
            claims.push(DomainSyncRangeClaim {
                start: sub_start,
                end: sub_end,
                count: (sub_hi - sub_lo) as u64,
                fingerprint: self.prefix[sub_hi].difference(self.prefix[sub_lo]),
            });
        }
        claims
    }

    pub fn initial_claims(&self) -> Vec<DomainSyncRangeClaim> {
        if self.items.len() <= Self::SMALL_RANGE_THRESHOLD {
            vec![self.range_claim(None, None)]
        } else {
            self.split_claims(None, None, 0, self.items.len())
        }
    }

    pub fn resolve_claim(&self, claim: &DomainSyncRangeClaim) -> DomainSyncRangeResolution {
        let mut remaining_cold_items = Self::MAX_COLD_ITEMS;
        self.resolve_claim_with_cold_budget(claim, &mut remaining_cold_items)
    }

    pub fn resolve_claims(
        &self,
        claims: &[DomainSyncRangeClaim],
    ) -> Vec<DomainSyncRangeResolution> {
        let mut remaining_cold_items = Self::MAX_COLD_ITEMS;
        claims
            .iter()
            .map(|claim| self.resolve_claim_with_cold_budget(claim, &mut remaining_cold_items))
            .collect()
    }

    fn resolve_claim_with_cold_budget(
        &self,
        claim: &DomainSyncRangeClaim,
        remaining_cold_items: &mut usize,
    ) -> DomainSyncRangeResolution {
        let (lo, hi) = self.bounds(claim.start, claim.end);
        let count = hi - lo;
        let fingerprint = self.prefix[hi].difference(self.prefix[lo]);
        if claim.count == count as u64 && claim.fingerprint == fingerprint {
            return DomainSyncRangeResolution::Match {
                start: claim.start,
                end: claim.end,
            };
        }
        if count <= Self::SMALL_RANGE_THRESHOLD {
            return DomainSyncRangeResolution::Items {
                start: claim.start,
                end: claim.end,
                items: self.items[lo..hi].to_vec(),
            };
        }
        if claim.count == 0
            && claim.fingerprint == DomainSyncFingerprint::ZERO
            && count <= *remaining_cold_items
        {
            *remaining_cold_items -= count;
            return DomainSyncRangeResolution::Items {
                start: claim.start,
                end: claim.end,
                items: self.items[lo..hi].to_vec(),
            };
        }
        DomainSyncRangeResolution::Split {
            start: claim.start,
            end: claim.end,
            claims: self.split_claims(claim.start, claim.end, lo, hi),
        }
    }

    /// Strictly validate and apply a single peer range resolution against the
    /// exact requested claim bounds. Rejects mismatched bounds, out-of-range or
    /// non-canonical item lists, oversized or non-partitioning splits, and
    /// non-shrinking splits from Byzantine peers.
    pub fn apply_resolution_for(
        &self,
        requested: &DomainSyncRangeClaim,
        resolution: &DomainSyncRangeResolution,
        next_claims: &mut Vec<DomainSyncRangeClaim>,
        missing: &mut Vec<DomainSyncItem>,
        seen_missing: &mut BTreeSet<DomainSyncKey>,
    ) -> Result<(), DecodeError> {
        let (res_start, res_end) = resolution.bounds();
        if res_start != requested.start || res_end != requested.end {
            return Err(DecodeError::InvalidValue);
        }
        match resolution {
            DomainSyncRangeResolution::Match { .. } => Ok(()),
            DomainSyncRangeResolution::Items {
                start, end, items, ..
            } => {
                let mut prev_key: Option<DomainSyncKey> = None;
                for item in items {
                    if !start.is_none_or(|s| item.key >= s) || !end.is_none_or(|e| item.key < e) {
                        return Err(DecodeError::InvalidValue);
                    }
                    if prev_key.is_some_and(|prev| prev >= item.key) {
                        return Err(DecodeError::NonCanonical);
                    }
                    prev_key = Some(item.key);
                    if !self.contains(item.key) && seen_missing.insert(item.key) {
                        missing.push(*item);
                    }
                }
                Ok(())
            }
            DomainSyncRangeResolution::Split {
                start, end, claims, ..
            } => {
                if claims.len() < 2 || claims.len() > DomainSyncRangeResolution::MAX_SPLIT_CLAIMS {
                    return Err(DecodeError::InvalidValue);
                }
                let mut prev_end: Option<DomainSyncKey> = None;
                for (idx, sub) in claims.iter().enumerate() {
                    validate_bounds(sub.start, sub.end)?;
                    if sub.count == 0 && sub.fingerprint != DomainSyncFingerprint::ZERO {
                        return Err(DecodeError::InvalidValue);
                    }
                    if idx == 0 {
                        if sub.start != *start {
                            return Err(DecodeError::InvalidValue);
                        }
                    } else if prev_end.is_none() || prev_end != sub.start {
                        return Err(DecodeError::InvalidValue);
                    }
                    // Every child sub-range in a split of >= 2 contiguous non-empty
                    // intervals must be strictly narrower than its parent.
                    if sub.start == *start && sub.end == *end {
                        return Err(DecodeError::InvalidValue);
                    }
                    prev_end = sub.end;
                }
                if claims.last().is_some_and(|last| last.end != *end) {
                    return Err(DecodeError::InvalidValue);
                }
                for sub in claims {
                    let local = self.range_claim(sub.start, sub.end);
                    if local != *sub {
                        next_claims.push(local);
                    }
                }
                Ok(())
            }
        }
    }

    /// Compare received peer resolutions 1:1 against the requested claims,
    /// recording missing local items and strictly narrower follow-up claims.
    pub fn apply_resolutions(
        &self,
        requested: &[DomainSyncRangeClaim],
        resolutions: &[DomainSyncRangeResolution],
        next_claims: &mut Vec<DomainSyncRangeClaim>,
        missing: &mut Vec<DomainSyncItem>,
        seen_missing: &mut BTreeSet<DomainSyncKey>,
    ) -> Result<(), DecodeError> {
        if requested.len() != resolutions.len() {
            return Err(DecodeError::InvalidValue);
        }
        for (req, res) in requested.iter().zip(resolutions.iter()) {
            self.apply_resolution_for(req, res, next_claims, missing, seen_missing)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_key(res_byte: u8, fact_lo: u16) -> DomainSyncKey {
        let mut res = [0u8; 32];
        res[0] = res_byte;
        let mut fact = [0u8; 32];
        fact[0..2].copy_from_slice(&fact_lo.to_be_bytes());
        DomainSyncKey {
            resource: ResourceId::from_bytes(res),
            fact: FactId::from_object_id(crate::ObjectId::from_bytes(fact)),
        }
    }

    fn mk_items(pairs: &[(u8, u16, ResourceKind)]) -> Vec<DomainSyncItem> {
        pairs
            .iter()
            .map(|&(r, f, kind)| DomainSyncItem {
                key: mk_key(r, f),
                kind,
            })
            .collect()
    }

    fn run_rbsr(local: &DomainSyncIndex, remote: &DomainSyncIndex) -> (Vec<DomainSyncItem>, usize) {
        let mut claims = local.initial_claims();
        let mut missing = Vec::new();
        let mut seen = BTreeSet::new();
        let mut rounds = 0;
        while !claims.is_empty() {
            rounds += 1;
            assert!(rounds <= 16, "RBSR failed to converge cleanly");
            let mut resolutions = Vec::new();
            for chunk in claims.chunks(DomainSyncRequest::MAX_RANGES_PER_REQUEST) {
                let req = DomainSyncRequest::Reconcile {
                    ranges: chunk.to_vec(),
                };
                let wire = req.to_canonical_bytes();
                assert!(wire.len() <= DomainSyncRequest::MAX_ENCODED_LEN);
                let decoded = DomainSyncRequest::from_canonical_bytes(&wire).unwrap();
                let DomainSyncRequest::Reconcile { ranges } = decoded else {
                    unreachable!();
                };
                let partial = remote.resolve_claims(&ranges);
                let resp = DomainSyncResponse::Reconcile {
                    resolutions: partial,
                };
                let resp_wire = resp.to_canonical_bytes();
                assert!(resp_wire.len() <= DomainSyncResponse::MAX_RECONCILE_LEN);
                let DomainSyncResponse::Reconcile {
                    resolutions: decoded_res,
                } = DomainSyncResponse::from_canonical_bytes(&resp_wire).unwrap()
                else {
                    unreachable!();
                };
                resolutions.extend(decoded_res);
            }
            let mut next = Vec::new();
            local
                .apply_resolutions(&claims, &resolutions, &mut next, &mut missing, &mut seen)
                .unwrap();
            claims = next;
        }
        missing.sort_unstable_by_key(|it| it.key);
        (missing, rounds)
    }

    #[test]
    fn rbsr_converges_for_identical_empty_single_delta_and_scattered_diffs() {
        let domain = AccessDomainId::from_bytes([7; 32]);

        let all: Vec<_> = (0_u16..350)
            .map(|i| {
                (
                    u8::try_from(i / 50).unwrap(),
                    i,
                    if i % 7 == 0 {
                        ResourceKind::Directory
                    } else {
                        ResourceKind::File
                    },
                )
            })
            .collect();
        let full_items = mk_items(&all);
        let full = DomainSyncIndex::new(domain, full_items.clone());
        let empty = DomainSyncIndex::new(domain, Vec::new());

        // 1. Identical non-empty sets -> 1 round, 0 missing.
        let (diff, rounds) = run_rbsr(&full, &full);
        assert!(diff.is_empty());
        assert_eq!(rounds, 1);

        // 2. Empty <-> empty -> 1 round, 0 missing.
        let (diff, rounds) = run_rbsr(&empty, &empty);
        assert!(diff.is_empty());
        assert_eq!(rounds, 1);

        // 3. Cold sync empty <- 350 -> 1 round, all 350 discovered.
        let (diff, rounds) = run_rbsr(&empty, &full);
        assert_eq!(rounds, 1);
        assert_eq!(diff, full_items);

        // 4. Reverse full <- empty -> 0 missing from peer.
        let (diff, rounds) = run_rbsr(&full, &empty);
        assert_eq!(rounds, 1);
        assert!(diff.is_empty());

        // 5. Single delta on 350 items -> discovers exact 1 item in 1 round.
        let minus_one: Vec<_> = full_items
            .iter()
            .copied()
            .enumerate()
            .filter(|&(i, _)| i != 173)
            .map(|(_, it)| it)
            .collect();
        let minus_one_idx = DomainSyncIndex::new(domain, minus_one);
        let (diff, rounds) = run_rbsr(&minus_one_idx, &full);
        assert_eq!(rounds, 1);
        assert_eq!(diff, vec![full_items[173]]);

        // 6. Scattered diffs in a larger N=2500 set (exceeds 16*64, exercises Split!).
        let large_remote_items: Vec<_> = (0_u16..2500)
            .map(|i| DomainSyncItem {
                key: mk_key((i >> 8) as u8, i),
                kind: ResourceKind::File,
            })
            .collect();
        let removed: BTreeSet<usize> = [3, 129, 777, 1400, 1401, 2498].into_iter().collect();
        let large_local_items: Vec<_> = large_remote_items
            .iter()
            .copied()
            .enumerate()
            .filter(|(i, _)| !removed.contains(i))
            .map(|(_, it)| it)
            .collect();
        let large_local = DomainSyncIndex::new(domain, large_local_items);
        let large_remote = DomainSyncIndex::new(domain, large_remote_items.clone());
        let expected_missing: Vec<_> = removed.iter().map(|&i| large_remote_items[i]).collect();
        let (diff, rounds) = run_rbsr(&large_local, &large_remote);
        assert_eq!(diff, expected_missing);
        assert!(rounds <= 3, "expected <= 3 rounds, took {rounds}");

        // 7. Clustered small local prefix against large N=2500 remote bursts cold sub-ranges.
        let clustered_local = DomainSyncIndex::new(domain, large_remote_items[..80].to_vec());
        let (diff, rounds) = run_rbsr(&clustered_local, &large_remote);
        assert_eq!(diff, large_remote_items[80..].to_vec());
        assert!(rounds <= 4, "expected <= 4 rounds, took {rounds}");
    }

    #[test]
    fn rbsr_rejects_byzantine_split_amplification_bound_mismatch_and_out_of_range_items() {
        let domain = AccessDomainId::from_bytes([9; 32]);
        let local = DomainSyncIndex::new(domain, mk_items(&[(1, 10, ResourceKind::File)]));
        let req = local.range_claim(None, None);

        // 1. Over-fanout Split (> MAX_SPLIT_CLAIMS) is rejected at both wire decode and apply.
        let oversized_len = DomainSyncRangeResolution::MAX_SPLIT_CLAIMS + 1;
        let mut oversized_claims = Vec::with_capacity(oversized_len);
        for i in 0..oversized_len {
            let start = if i == 0 {
                None
            } else {
                Some(mk_key(1, u16::try_from(i).unwrap()))
            };
            let end = if i + 1 == oversized_len {
                None
            } else {
                Some(mk_key(1, u16::try_from(i + 1).unwrap()))
            };
            oversized_claims.push(DomainSyncRangeClaim {
                start,
                end,
                count: 1,
                fingerprint: DomainSyncFingerprint([0xaa; 32]),
            });
        }
        let oversized = DomainSyncRangeResolution::Split {
            start: None,
            end: None,
            claims: oversized_claims,
        };
        let wire = oversized.to_canonical_bytes();
        assert_eq!(
            DomainSyncRangeResolution::from_canonical_bytes(&wire),
            Err(DecodeError::InvalidValue)
        );
        let mut next = Vec::new();
        let mut missing = Vec::new();
        let mut seen = BTreeSet::new();
        assert_eq!(
            local.apply_resolution_for(&req, &oversized, &mut next, &mut missing, &mut seen),
            Err(DecodeError::InvalidValue)
        );
        assert!(next.is_empty());

        // 2. Response count != requested count is rejected.
        let two_matches = vec![
            DomainSyncRangeResolution::Match {
                start: None,
                end: None,
            },
            DomainSyncRangeResolution::Match {
                start: None,
                end: None,
            },
        ];
        assert_eq!(
            local.apply_resolutions(&[req], &two_matches, &mut next, &mut missing, &mut seen),
            Err(DecodeError::InvalidValue)
        );

        // 3. Resolution with mismatched bounds (ignoring requested sub-range) is rejected.
        let sub_req = local.range_claim(Some(mk_key(1, 5)), Some(mk_key(1, 20)));
        let mismatched = DomainSyncRangeResolution::Match {
            start: None,
            end: None,
        };
        assert_eq!(
            local.apply_resolution_for(&sub_req, &mismatched, &mut next, &mut missing, &mut seen),
            Err(DecodeError::InvalidValue)
        );

        // 4. Non-shrinking / overlapping Split claims are rejected.
        let non_partition = DomainSyncRangeResolution::Split {
            start: None,
            end: None,
            claims: vec![
                DomainSyncRangeClaim {
                    start: None,
                    end: Some(mk_key(1, 20)),
                    count: 1,
                    fingerprint: DomainSyncFingerprint([0x11; 32]),
                },
                DomainSyncRangeClaim {
                    start: Some(mk_key(1, 10)), // overlaps previous!
                    end: None,
                    count: 1,
                    fingerprint: DomainSyncFingerprint([0x22; 32]),
                },
            ],
        };
        assert_eq!(
            local.apply_resolution_for(&req, &non_partition, &mut next, &mut missing, &mut seen),
            Err(DecodeError::InvalidValue)
        );

        // 5. Out-of-range Items injection is rejected.
        let out_of_range_items = DomainSyncRangeResolution::Items {
            start: Some(mk_key(1, 5)),
            end: Some(mk_key(1, 20)),
            items: mk_items(&[(1, 25, ResourceKind::File)]),
        };
        assert_eq!(
            local.apply_resolution_for(
                &sub_req,
                &out_of_range_items,
                &mut next,
                &mut missing,
                &mut seen,
            ),
            Err(DecodeError::InvalidValue)
        );
        assert!(missing.is_empty());
    }
}
