//! L4 Pure Deterministic Type Projectors (`core.file@1`, `core.dir@1`, `core.log@1`).
//! Strictly isolated: MUST NOT import `crate::fs` or `crate::runtime_services`.
//!
//! Core Projector Invariants:
//! - Redundant `observed` field removed from `DirOpV1` and `LogPayloadV1`; L4 uses the
//!   EXACT same `same_scope_parents(record)` rule as L1 `Kernel::accept_record`.
//! - `NodeFlags::NO_COMPRESS` maps 1:1 to immutable L1 `ObjectFlags::NO_COMPRESSION`.
//! - All three projectors are 100% arrival-order independent:
//!   * `core.file@1`: `(causal_height DESC, RecordId DESC)`.
//!   * `core.dir@1`: OR-Set / Rename-Wins; concurrent renames pick `(causal_height DESC, RecordId DESC)`
//!     and expose `active_records` + `has_conflict`.
//!   * `core.log@1`: Monotonic Redact-Wins (any valid `Redact` permanently forces `LogEventContent::Redacted`);
//!     non-redacted concurrent edits pick `(causal_height DESC, RecordId DESC)` and expose
//!     `active_records` + `has_conflict`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Deref;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BlobRef, CanonicalSet, DecodeError, Decoder, DeviceId,
    DomainControlId, Encoder, ObjectFlags, ObjectGenesisV1, ObjectId, OpenedRecord, RecordBodyV1,
    RecordId, RecordPayloadV1, RefScope, RetentionRef, SchemaVersion, SubkeyClaimV1, SubkeyId,
    UserId, WireValue, WritePolicy,
};

pub const TYPE_CORE_FILE: &str = "core.file@1";
pub const TYPE_CORE_DIR: &str = "core.dir@1";
pub const TYPE_CORE_LOG: &str = "core.log@1";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum NodeKind {
    File = 0,
    Dir = 1,
    AppendLog = 2,
}

impl WireValue for NodeKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::File),
            1 => Ok(Self::Dir),
            2 => Ok(Self::AppendLog),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Validated L4 object node flags mirroring L1 `ObjectFlags` (`NO_ARCHIVE` / `NO_COMPRESSION`).
/// Rejects undefined bit patterns at construction and canonical wire decoding.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeFlags(u8);

impl NodeFlags {
    pub const NONE: Self = Self(0);
    /// Maps 1:1 to Plan 9 QTTMP <-> L1 `ObjectFlags::NO_ARCHIVE`.
    pub const TMP: Self = Self(ObjectFlags::NO_ARCHIVE.bits());
    /// Maps 1:1 to L1 `ObjectFlags::NO_COMPRESSION` (immutable no-compress lock for sensitive files).
    pub const NO_COMPRESS: Self = Self(ObjectFlags::NO_COMPRESSION.bits());
    pub const VALID_MASK: u8 = Self::TMP.0 | Self::NO_COMPRESS.0;

    pub const fn from_bits(bits: u8) -> Result<Self, DecodeError> {
        if (bits & !Self::VALID_MASK) != 0 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(bits))
    }

    pub const fn from_object_flags(flags: ObjectFlags) -> Self {
        Self(flags.bits() & Self::VALID_MASK)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn to_object_flags(self) -> ObjectFlags {
        match ObjectFlags::from_bits(self.0) {
            Ok(flags) => flags,
            Err(_) => ObjectFlags::NONE,
        }
    }

    pub const fn is_tmp(self) -> bool {
        (self.0 & Self::TMP.0) == Self::TMP.0
    }

    pub const fn is_no_compress(self) -> bool {
        (self.0 & Self::NO_COMPRESS.0) == Self::NO_COMPRESS.0
    }
}

impl WireValue for NodeFlags {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.unsigned()?;
        let bits = u8::try_from(raw).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_bits(bits)
    }
}

/// Validated single directory entry name (`1..=255` UTF-8 bytes, not `.` / `..`, no path separators or control chars).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DirEntryName(String);

impl DirEntryName {
    pub const MAX_BYTES: usize = 255;

    pub fn parse(raw: impl Into<String>) -> Result<Self, DecodeError> {
        let name = raw.into();
        if !is_valid_entry_name(&name) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Deref for DirEntryName {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for DirEntryName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DirEntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for DirEntryName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for DirEntryName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for DirEntryName {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// Validated non-empty Space display name (`1..=255` UTF-8 bytes, non-blank, no ASCII control characters).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SpaceName(String);

impl SpaceName {
    pub const MAX_BYTES: usize = 255;

    pub fn parse(raw: impl Into<String>) -> Result<Self, DecodeError> {
        let name = raw.into();
        if name.trim().is_empty()
            || name.len() > Self::MAX_BYTES
            || name.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Deref for SpaceName {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SpaceName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SpaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for SpaceName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SpaceName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for SpaceName {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// Computes arrival-order-independent DAG causal heights over an arbitrary slice of `OpenedRecord`s
/// in O((N + E) log N) time via index-based Kahn topological propagation (falling back to bounded
/// fixpoint only on cyclic or duplicate-ID adversarial slices).
fn compute_dag_heights(records: &[OpenedRecord]) -> BTreeMap<RecordId, u64> {
    let n = records.len();
    if n == 0 {
        return BTreeMap::new();
    }
    let mut id_to_idx: BTreeMap<RecordId, usize> = BTreeMap::new();
    let mut has_duplicates = false;
    for (idx, rec) in records.iter().enumerate() {
        if id_to_idx.insert(rec.record_id, idx).is_some() {
            has_duplicates = true;
            break;
        }
    }
    if !has_duplicates {
        let mut in_degree = vec![0usize; n];
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (idx, rec) in records.iter().enumerate() {
            for &p in rec.signed.context.parents.iter() {
                if let Some(&p_idx) = id_to_idx.get(&p)
                    && p_idx != idx
                {
                    in_degree[idx] = in_degree[idx].saturating_add(1);
                    children[p_idx].push(idx);
                }
            }
        }
        let mut heights = vec![0u64; n];
        let mut queue: Vec<usize> = Vec::with_capacity(n);
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg == 0 {
                queue.push(idx);
            }
        }
        let mut head = 0usize;
        while head < queue.len() {
            let u = queue[head];
            head += 1;
            let next_h = heights[u].saturating_add(1);
            for &v in &children[u] {
                if next_h > heights[v] {
                    heights[v] = next_h;
                }
                in_degree[v] = in_degree[v].saturating_sub(1);
                if in_degree[v] == 0 {
                    queue.push(v);
                }
            }
        }
        if head == n {
            return records
                .iter()
                .enumerate()
                .map(|(i, r)| (r.record_id, heights[i]))
                .collect();
        }
    }

    // Fallback for cyclic or duplicate-ID adversarial inputs.
    let mut heights: BTreeMap<RecordId, u64> = records.iter().map(|r| (r.record_id, 0)).collect();
    for _ in 0..=n {
        let mut changed = false;
        for rec in records {
            let next_h = rec
                .signed
                .context
                .parents
                .iter()
                .filter_map(|p| heights.get(p).copied())
                .max()
                .map_or(0, |m| m.saturating_add(1));
            if let Some(cur) = heights.get_mut(&rec.record_id)
                && next_h > *cur
            {
                *cur = next_h;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    heights
}

// ==================== 1. core.file@1 Projector ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileContentView {
    Empty,
    Inline(Vec<u8>),
    External(BlobRef),
}

static EMPTY_FILE_CONTENT: FileContentView = FileContentView::Empty;

/// Projected `core.file@1` state: makes `current_record: None` with non-empty `content`/`tips`
/// (and `current_record: Some(_)` with empty `tips`) unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileProjection {
    Empty,
    Present {
        current_record: RecordId,
        content: FileContentView,
        tips: Vec<RecordId>,
    },
}

impl FileProjection {
    pub const fn current_record(&self) -> Option<RecordId> {
        match self {
            Self::Empty => None,
            Self::Present { current_record, .. } => Some(*current_record),
        }
    }

    pub fn content(&self) -> &FileContentView {
        match self {
            Self::Empty => &EMPTY_FILE_CONTENT,
            Self::Present { content, .. } => content,
        }
    }

    pub fn into_content(self) -> FileContentView {
        match self {
            Self::Empty => FileContentView::Empty,
            Self::Present { content, .. } => content,
        }
    }

    pub fn tips(&self) -> &[RecordId] {
        match self {
            Self::Empty => &[],
            Self::Present { tips, .. } => tips.as_slice(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersionView {
    pub record_id: RecordId,
    pub author_user: UserId,
    pub author_device: DeviceId,
    pub parent_count: u64,
    pub parents: Vec<RecordId>,
    pub content: FileContentView,
}

impl FileVersionView {
    pub fn total_length(&self) -> u64 {
        file_content_len(&self.content)
    }
}

pub fn extract_object_genesis(records: &[OpenedRecord]) -> Option<ObjectGenesisV1> {
    extract_object_genesis_with_phase(records).map(|(spec, _)| spec)
}

pub fn extract_object_genesis_with_phase(
    records: &[OpenedRecord],
) -> Option<(ObjectGenesisV1, DomainControlId)> {
    records.iter().find_map(|rec| match rec.plaintext.body() {
        RecordBodyV1::Genesis { spec, .. } => Some((spec.clone(), rec.signed.context.policy_phase)),
        RecordBodyV1::Append { .. } => None,
    })
}

pub fn extract_base_write_policy(policy: WritePolicy) -> BaseWritePolicy {
    match policy {
        WritePolicy::Direct(base) | WritePolicy::SubkeyAuthorOnly { base } => base,
    }
}

pub fn extract_record_file_content(rec: &OpenedRecord) -> FileContentView {
    match rec.plaintext.body() {
        RecordBodyV1::Genesis {
            initial_payload: Some(RecordPayloadV1::Inline(bytes)),
            ..
        }
        | RecordBodyV1::Append {
            payload: RecordPayloadV1::Inline(bytes),
        } => FileContentView::Inline(bytes.as_slice().to_vec()),
        RecordBodyV1::Genesis {
            initial_payload: Some(RecordPayloadV1::External(blob)),
            ..
        }
        | RecordBodyV1::Append {
            payload: RecordPayloadV1::External(blob),
        } => FileContentView::External(blob.clone()),
        RecordBodyV1::Genesis {
            initial_payload: None,
            ..
        } => FileContentView::Empty,
    }
}

pub fn file_content_len(content: &FileContentView) -> u64 {
    match content {
        FileContentView::Empty => 0,
        FileContentView::Inline(bytes) => bytes.len() as u64,
        FileContentView::External(blob) => blob.total_logical_length(),
    }
}

/// Zero-copy content length of an `OpenedRecord` without cloning inline payload bytes.
pub fn record_content_len(rec: &OpenedRecord) -> u64 {
    match rec.plaintext.body() {
        RecordBodyV1::Genesis {
            initial_payload: Some(RecordPayloadV1::Inline(bytes)),
            ..
        }
        | RecordBodyV1::Append {
            payload: RecordPayloadV1::Inline(bytes),
        } => bytes.len() as u64,
        RecordBodyV1::Genesis {
            initial_payload: Some(RecordPayloadV1::External(blob)),
            ..
        }
        | RecordBodyV1::Append {
            payload: RecordPayloadV1::External(blob),
        } => blob.total_logical_length(),
        RecordBodyV1::Genesis {
            initial_payload: None,
            ..
        } => 0,
    }
}

pub fn project_file_history(records: &[OpenedRecord]) -> Vec<FileVersionView> {
    let heights = compute_dag_heights(records);
    let mut items: Vec<(u64, RecordId, FileVersionView)> = records
        .iter()
        .map(|rec| {
            let content = extract_record_file_content(rec);
            let h = heights.get(&rec.record_id).copied().unwrap_or(0);
            (
                h,
                rec.record_id,
                FileVersionView {
                    record_id: rec.record_id,
                    author_user: rec.signed.context.author.user,
                    author_device: rec.signed.context.author.device,
                    parent_count: rec.signed.context.parents.as_slice().len() as u64,
                    parents: rec.signed.context.parents.as_slice().to_vec(),
                    content,
                },
            )
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    items.into_iter().map(|(_, _, v)| v).collect()
}

/// Deterministic, order-independent `core.file@1` reducer: picks unique winner among unconsumed
/// tips by `(causal_height DESC, RecordId bytes DESC)`, while preserving all concurrent tips.
pub fn project_file(records: &[OpenedRecord]) -> FileProjection {
    let heights = compute_dag_heights(records);
    let mut consumed: BTreeSet<RecordId> = BTreeSet::new();
    let mut has_non_genesis = false;
    for rec in records {
        if matches!(rec.plaintext.body(), RecordBodyV1::Append { .. }) {
            has_non_genesis = true;
        }
        for &p in rec.signed.context.parents.iter() {
            consumed.insert(p);
        }
    }
    if has_non_genesis {
        for rec in records {
            if matches!(rec.plaintext.body(), RecordBodyV1::Genesis { .. }) {
                consumed.insert(rec.record_id);
            }
        }
    }

    let mut tip_recs: Vec<(u64, RecordId, &OpenedRecord)> = records
        .iter()
        .filter(|r| !consumed.contains(&r.record_id))
        .map(|r| {
            (
                heights.get(&r.record_id).copied().unwrap_or(0),
                r.record_id,
                r,
            )
        })
        .collect();
    tip_recs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let tips: Vec<RecordId> = tip_recs.iter().map(|(_, rid, _)| *rid).collect();
    let Some((_, winner_id, winner)) = tip_recs.first().copied() else {
        return FileProjection::Empty;
    };

    let content = extract_record_file_content(winner);

    FileProjection::Present {
        current_record: winner_id,
        content,
        tips,
    }
}

// ==================== 2. core.dir@1 Projector (OR-Set / Rename-Wins) ====================

/// Redundant `observed` field removed — superseded predecessors are uniquely defined by
/// `same_scope_parents(record)` identically in both L1 and L4!
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirOpV1 {
    CreateEntry {
        entry_subkey: SubkeyClaimV1,
        name: DirEntryName,
        target_domain: AccessDomainId,
        target_object: ObjectId,
        kind: NodeKind,
        flags: NodeFlags,
    },
    RenameEntry {
        entry_subkey: SubkeyClaimV1,
        name: DirEntryName,
    },
    RemoveEntry {
        entry_subkey: SubkeyClaimV1,
    },
}

impl WireValue for DirOpV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::CreateEntry {
                entry_subkey,
                name,
                target_domain,
                target_object,
                kind,
                flags,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                entry_subkey.encode(encoder);
                encoder.text(name.as_str());
                target_domain.encode(encoder);
                target_object.encode(encoder);
                kind.encode(encoder);
                flags.encode(encoder);
            }
            Self::RenameEntry { entry_subkey, name } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                entry_subkey.encode(encoder);
                encoder.text(name.as_str());
            }
            Self::RemoveEntry { entry_subkey } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                entry_subkey.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(8)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 8) => Ok(Self::CreateEntry {
                entry_subkey: SubkeyClaimV1::decode(decoder)?,
                name: DirEntryName::parse(decoder.text(DirEntryName::MAX_BYTES)?)?,
                target_domain: AccessDomainId::decode(decoder)?,
                target_object: ObjectId::decode(decoder)?,
                kind: NodeKind::decode(decoder)?,
                flags: NodeFlags::decode(decoder)?,
            }),
            (1, 4) => Ok(Self::RenameEntry {
                entry_subkey: SubkeyClaimV1::decode(decoder)?,
                name: DirEntryName::parse(decoder.text(DirEntryName::MAX_BYTES)?)?,
            }),
            (2, 3) => Ok(Self::RemoveEntry {
                entry_subkey: SubkeyClaimV1::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

fn is_valid_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= DirEntryName::MAX_BYTES
        && name != "."
        && name != ".."
        && !name
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirEntryView {
    pub entry_subkey: SubkeyClaimV1,
    pub subkey_id: SubkeyId,
    pub name: DirEntryName,
    pub target_domain: AccessDomainId,
    pub target_object: ObjectId,
    pub kind: NodeKind,
    pub flags: NodeFlags,
    pub origin_causal_height: u64,
    pub origin_record_id: RecordId,
    pub origin_policy_phase: DomainControlId,
    pub active_records: CanonicalSet<RecordId>,
    /// True when multiple concurrent un-superseded renames exist for this entry.
    pub has_conflict: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirProjection {
    pub entries: Vec<DirEntryView>,
}

/// Deterministic, order-independent `core.dir@1` OR-Set / Rename-Wins reducer:
/// - Replaces EXACTLY `same_scope_parents(record)` (100% isomorphic with L1 Same-Scope Supersession).
/// - Concurrent `Rename` + `Remove` do not have each other in `parents` -> `Rename` survives!
/// - Multiple concurrent `Rename`s select winner deterministically by `(causal_height DESC, RecordId DESC)`
///   and set `has_conflict = true`.
pub fn project_dir(
    domain: AccessDomainId,
    dir_object: ObjectId,
    records: &[OpenedRecord],
) -> DirProjection {
    struct EntryMeta {
        claim: SubkeyClaimV1,
        target_domain: AccessDomainId,
        target_object: ObjectId,
        kind: NodeKind,
        flags: NodeFlags,
        origin_causal_height: u64,
        origin_rid: RecordId,
        origin_policy_phase: DomainControlId,
    }

    struct DirVersion {
        height: u64,
        name: DirEntryName,
        retained_refs: Vec<RetentionRef>,
    }

    let heights = compute_dag_heights(records);
    let scope_by_rid: BTreeMap<RecordId, RefScope> =
        records.iter().map(|r| (r.record_id, r.scope)).collect();

    let mut meta_by_subkey: BTreeMap<SubkeyId, EntryMeta> = BTreeMap::new();
    // Active (name-bearing) records per entry subkey
    let mut versions_by_subkey: BTreeMap<SubkeyId, BTreeMap<RecordId, DirVersion>> =
        BTreeMap::new();
    let mut superseded_by_subkey: BTreeMap<SubkeyId, BTreeSet<RecordId>> = BTreeMap::new();

    for rec in records {
        // Unconditionally mirror L1 Same-Scope Parent Supersession BEFORE decoding `DirOpV1`!
        // Even if a Byzantine record carries invalid CBOR, illegal entry name bytes, mismatched
        // `entry_subkey`, or missing `retained_refs`, L1 has ALREADY superseded its same-scope
        // parents and released their old `RetentionRef` edges. Consuming them here guarantees
        // `L4 visible ⊆ L1 retained` (no visible directory entry can ever point to GC'd data).
        if let RefScope::Subkey(sid) = rec.scope {
            let expected_scope = RefScope::Subkey(sid);
            let sup = superseded_by_subkey.entry(sid).or_default();
            for &p in rec.signed.context.parents.iter() {
                if scope_by_rid.get(&p) == Some(&expected_scope) {
                    sup.insert(p);
                }
            }
        }

        let payload = match rec.plaintext.body() {
            RecordBodyV1::Genesis {
                initial_payload: Some(RecordPayloadV1::Inline(bytes)),
                ..
            }
            | RecordBodyV1::Append {
                payload: RecordPayloadV1::Inline(bytes),
            } => bytes.as_slice(),
            _ => continue,
        };
        let Ok(op) = DirOpV1::from_canonical_bytes(payload) else {
            continue;
        };
        let h = heights.get(&rec.record_id).copied().unwrap_or(0);
        let retained_refs = rec.plaintext.retained_refs().as_slice().to_vec();

        match op {
            DirOpV1::CreateEntry {
                entry_subkey,
                name,
                target_domain,
                target_object,
                kind,
                flags,
            } => {
                if rec.plaintext.subkey() != Some(entry_subkey) {
                    continue;
                }
                if target_domain == domain {
                    let target_ref = RetentionRef::Object {
                        domain: target_domain,
                        object: target_object,
                    };
                    if !retained_refs.contains(&target_ref) {
                        continue;
                    }
                }
                let sid = entry_subkey.subkey_id(domain, dir_object);
                // Deterministic metadata selection if duplicate CreateEntry ever appeared:
                // lowest `(origin_causal_height, RecordId)` (arrival-order independent).
                let candidate = EntryMeta {
                    claim: entry_subkey,
                    target_domain,
                    target_object,
                    kind,
                    flags,
                    origin_causal_height: h,
                    origin_rid: rec.record_id,
                    origin_policy_phase: rec.signed.context.policy_phase,
                };
                meta_by_subkey
                    .entry(sid)
                    .and_modify(|cur| {
                        if (candidate.origin_causal_height, candidate.origin_rid)
                            < (cur.origin_causal_height, cur.origin_rid)
                        {
                            *cur = EntryMeta {
                                claim: candidate.claim,
                                target_domain: candidate.target_domain,
                                target_object: candidate.target_object,
                                kind: candidate.kind,
                                flags: candidate.flags,
                                origin_causal_height: candidate.origin_causal_height,
                                origin_rid: candidate.origin_rid,
                                origin_policy_phase: candidate.origin_policy_phase,
                            };
                        }
                    })
                    .or_insert(candidate);
                versions_by_subkey.entry(sid).or_default().insert(
                    rec.record_id,
                    DirVersion {
                        height: h,
                        name,
                        retained_refs,
                    },
                );
            }
            DirOpV1::RenameEntry { entry_subkey, name } => {
                if rec.plaintext.subkey() != Some(entry_subkey) {
                    continue;
                }
                let sid = entry_subkey.subkey_id(domain, dir_object);
                versions_by_subkey.entry(sid).or_default().insert(
                    rec.record_id,
                    DirVersion {
                        height: h,
                        name,
                        retained_refs,
                    },
                );
            }
            DirOpV1::RemoveEntry { entry_subkey } => {
                if rec.plaintext.subkey() != Some(entry_subkey) {
                    continue;
                }
                // Same-scope parents were already unconditionally superseded above.
            }
        }
    }

    let mut entries = Vec::new();
    for (sid, meta) in meta_by_subkey {
        let sup = superseded_by_subkey.get(&sid);
        let expected_ref = RetentionRef::Object {
            domain: meta.target_domain,
            object: meta.target_object,
        };
        let mut live: Vec<(u64, RecordId, DirEntryName)> = versions_by_subkey
            .get(&sid)
            .map(|vers| {
                vers.iter()
                    .filter(|(rid, v)| {
                        sup.is_none_or(|s| !s.contains(rid))
                            && (meta.target_domain != domain
                                || v.retained_refs.contains(&expected_ref))
                    })
                    .map(|(rid, v)| (v.height, *rid, v.name.clone()))
                    .collect()
            })
            .unwrap_or_default();

        if live.is_empty() {
            continue;
        }
        // Deterministic OR-Set winner: `(causal_height DESC, RecordId DESC)`!
        live.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let has_conflict = live.len() > 1;
        let chosen_name = live[0].2.clone();
        let active_records = CanonicalSet::new(live.into_iter().map(|(_, rid, _)| rid).collect());
        entries.push(DirEntryView {
            entry_subkey: meta.claim,
            subkey_id: sid,
            name: chosen_name,
            target_domain: meta.target_domain,
            target_object: meta.target_object,
            kind: meta.kind,
            flags: meta.flags,
            origin_causal_height: meta.origin_causal_height,
            origin_record_id: meta.origin_rid,
            origin_policy_phase: meta.origin_policy_phase,
            active_records,
            has_conflict,
        });
    }
    entries.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.subkey_id.cmp(&b.subkey_id))
    });

    DirProjection { entries }
}

// ==================== 3. core.log@1 Projector (Monotonic Redact-Wins) ====================

/// Compact `core.log@1` record payload.
/// Subkey identity comes uniquely from kernel-verified `RecordPlaintextV1.subkey()`, and
/// superseded predecessors come uniquely from `same_scope_parents(record)` identically across
/// kernel admission and log projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogPayloadV1 {
    Put(Vec<u8>),
    Redact,
}

impl WireValue for LogPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Put(body) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.bytes(body);
            }
            Self::Redact => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Put(decoder.bounded_bytes(60 * 1024)?)),
            (1, 2) => Ok(Self::Redact),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Mutually exclusive content state for a projected `core.log@1` event.
/// Makes redacted events carrying plaintext bodies, retained refs, or conflict flags unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogEventContent {
    Active {
        body: Vec<u8>,
        retained_refs: Vec<RetentionRef>,
        /// True when multiple un-superseded concurrent edits exist.
        has_conflict: bool,
    },
    Redacted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogEventView {
    pub event_subkey: SubkeyClaimV1,
    pub subkey_id: SubkeyId,
    pub author: UserId,
    pub origin_causal_height: u64,
    pub origin_record: RecordId,
    pub latest_causal_height: u64,
    pub latest_record: RecordId,
    /// All un-superseded records for this event subkey.
    pub active_records: CanonicalSet<RecordId>,
    pub content: LogEventContent,
}

impl LogEventView {
    pub fn body(&self) -> Option<&[u8]> {
        match &self.content {
            LogEventContent::Active { body, .. } => Some(body.as_slice()),
            LogEventContent::Redacted => None,
        }
    }

    pub const fn is_redacted(&self) -> bool {
        matches!(self.content, LogEventContent::Redacted)
    }

    pub const fn has_conflict(&self) -> bool {
        match self.content {
            LogEventContent::Active { has_conflict, .. } => has_conflict,
            LogEventContent::Redacted => false,
        }
    }

    pub fn retained_refs(&self) -> &[RetentionRef] {
        match &self.content {
            LogEventContent::Active { retained_refs, .. } => retained_refs.as_slice(),
            LogEventContent::Redacted => &[],
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogProjection {
    pub events: Vec<LogEventView>,
}

/// Streaming single-subkey `core.log@1` Monotonic Redact-Wins reducer (single source of truth
/// shared by incremental paginated `read_log` and full-slice `project_log`).
///
/// Records belonging to `RefScope::Subkey(subkey_id)` MUST be fed in descending
/// `(causal_height, record_id)` order via [`Self::feed_desc`] so every child is processed before
/// its strictly lower-height same-scope parents, keeping body RAM strictly O(1).
pub struct LogSubkeyReducer {
    domain: AccessDomainId,
    log_object: ObjectId,
    subkey_id: SubkeyId,
    claim: Option<SubkeyClaimV1>,
    origin: Option<(u64, RecordId)>,
    max_valid_height: u64,
    has_valid: bool,
    superseded_candidates: BTreeSet<RecordId>,
    active_records: Vec<RecordId>,
    best_redact: Option<(u64, RecordId)>,
    winner_put: Option<(u64, RecordId, Vec<u8>, Vec<RetentionRef>)>,
    live_put_count: usize,
}

impl LogSubkeyReducer {
    pub fn new(domain: AccessDomainId, log_object: ObjectId, subkey_id: SubkeyId) -> Self {
        Self {
            domain,
            log_object,
            subkey_id,
            claim: None,
            origin: None,
            max_valid_height: 0,
            has_valid: false,
            superseded_candidates: BTreeSet::new(),
            active_records: Vec::new(),
            best_redact: None,
            winner_put: None,
            live_put_count: 0,
        }
    }

    /// Feeds one admitted record of `RefScope::Subkey(self.subkey_id)` in descending
    /// `(causal_height, record_id)` order.
    pub fn feed_desc(&mut self, rec: &OpenedRecord) {
        if rec.scope != RefScope::Subkey(self.subkey_id) {
            return;
        }
        let h = rec.causal_height;
        let origin_cand = (h, rec.record_id);
        if self.origin.is_none_or(|cur| origin_cand < cur) {
            self.origin = Some(origin_cand);
        }

        // Unconditionally mirror Same-Scope Parent Supersession BEFORE decoding `LogPayloadV1`
        // or checking `Put` ownership so corrupt/unauthorized records in `RefScope::Subkey(sid)`
        // still consume their same-scope parents and guarantee `visible ⊆ retained`.
        let is_superseded = self.superseded_candidates.remove(&rec.record_id);
        for &p in rec.signed.context.parents.iter() {
            self.superseded_candidates.insert(p);
        }

        let Some(claim) = rec.plaintext.subkey() else {
            return;
        };
        if claim.subkey_id(self.domain, self.log_object) != self.subkey_id {
            return;
        }
        let RecordBodyV1::Append {
            payload: RecordPayloadV1::Inline(bytes),
        } = rec.plaintext.body()
        else {
            return;
        };
        let Ok(payload) = LogPayloadV1::from_canonical_bytes(bytes.as_slice()) else {
            return;
        };

        // Only the subkey's true owner may write or edit event content via `LogPayloadV1::Put`;
        // non-owner admins (Managers/Owners) may ONLY redact via `LogPayloadV1::Redact`.
        if matches!(payload, LogPayloadV1::Put(_))
            && claim.owner_user != rec.signed.context.author.user
        {
            return;
        }

        let _ = self.claim.get_or_insert(claim);
        if !self.has_valid || h > self.max_valid_height {
            self.max_valid_height = h;
        }
        self.has_valid = true;
        if !is_superseded {
            self.active_records.push(rec.record_id);
        }

        match payload {
            LogPayloadV1::Put(body) => {
                if !is_superseded {
                    self.live_put_count = self.live_put_count.saturating_add(1);
                    if self
                        .winner_put
                        .as_ref()
                        .is_none_or(|(wh, wrid, _, _)| (h, rec.record_id) > (*wh, *wrid))
                    {
                        self.winner_put = Some((
                            h,
                            rec.record_id,
                            body,
                            rec.plaintext.retained_refs().as_slice().to_vec(),
                        ));
                    }
                }
            }
            LogPayloadV1::Redact => {
                if self.best_redact.is_none_or(|cur| (h, rec.record_id) > cur) {
                    self.best_redact = Some((h, rec.record_id));
                }
            }
        }
    }

    pub fn finish(self) -> Option<LogEventView> {
        let claim = self.claim?;
        let (origin_causal_height, origin_record) = self.origin?;
        let active_records = CanonicalSet::new(self.active_records);

        if let Some((_, redact_rid)) = self.best_redact {
            // Monotonic Redact-Wins: ANY valid Redact permanently wins over concurrent/late Puts!
            Some(LogEventView {
                event_subkey: claim,
                subkey_id: self.subkey_id,
                author: claim.owner_user,
                origin_causal_height,
                origin_record,
                latest_causal_height: self.max_valid_height,
                latest_record: redact_rid,
                active_records,
                content: LogEventContent::Redacted,
            })
        } else {
            let (_, winner_rid, winner_body, winner_refs) = self.winner_put?;
            Some(LogEventView {
                event_subkey: claim,
                subkey_id: self.subkey_id,
                author: claim.owner_user,
                origin_causal_height,
                origin_record,
                latest_causal_height: self.max_valid_height,
                latest_record: winner_rid,
                active_records,
                content: LogEventContent::Active {
                    body: winner_body,
                    retained_refs: winner_refs,
                    has_conflict: self.live_put_count > 1,
                },
            })
        }
    }
}

/// Deterministic, order-independent `core.log@1` Monotonic Redact-Wins reducer:
/// - Any valid `Redact` permanently forces `LogEventContent::Redacted`;
///   a late or concurrent `Put` NEVER resurrects `body` or overwrites `retained_refs`!
/// - Non-redacted concurrent `Put`s select winner deterministically by `(causal_height DESC, RecordId DESC)`
///   and expose `active_records` + `has_conflict = true`.
/// - Events are canonically ordered by `(origin_causal_height, origin_record)`.
pub fn project_log(
    domain: AccessDomainId,
    log_object: ObjectId,
    records: &[OpenedRecord],
) -> LogProjection {
    let mut by_subkey: BTreeMap<SubkeyId, Vec<&OpenedRecord>> = BTreeMap::new();
    for rec in records {
        if let RefScope::Subkey(sid) = rec.scope {
            by_subkey.entry(sid).or_default().push(rec);
        }
    }

    let mut events = Vec::with_capacity(by_subkey.len());
    for (sid, mut recs) in by_subkey {
        recs.sort_by(|a, b| {
            b.causal_height
                .cmp(&a.causal_height)
                .then_with(|| b.record_id.cmp(&a.record_id))
        });
        let mut reducer = LogSubkeyReducer::new(domain, log_object, sid);
        for rec in recs {
            reducer.feed_desc(rec);
        }
        if let Some(ev) = reducer.finish() {
            events.push(ev);
        }
    }

    events.sort_by_key(|ev| (ev.origin_causal_height, ev.origin_record));
    LogProjection { events }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peer_fabric::{
        BoundedCanonicalSet, DeviceIdentity, DomainControlId, InlinePayload, MAX_MERGEABLE_PARENTS,
        MAX_RETAINED_REFS_PER_RECORD, ObjectNonce, PhaseSecret, RecordContextV1, RecordPlaintextV1,
        SignedRecordV1, UserIdentity,
    };

    struct TestFixture {
        domain: AccessDomainId,
        object: ObjectId,
        dev: DeviceIdentity,
        phase: DomainControlId,
        secret: PhaseSecret,
    }

    impl TestFixture {
        fn open_append(
            &self,
            parents: Vec<RecordId>,
            subkey: SubkeyClaimV1,
            inline_bytes: Vec<u8>,
            retained_refs: Vec<RetentionRef>,
            nonce_byte: u8,
        ) -> OpenedRecord {
            let pt = RecordPlaintextV1::append(
                Some(subkey),
                RecordPayloadV1::Inline(InlinePayload::new(inline_bytes).expect("inline")),
                BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::try_new(
                    retained_refs,
                )
                .expect("refs"),
            )
            .expect("pt");
            let ctx = RecordContextV1 {
                domain: self.domain,
                object: self.object,
                author: self.dev.device_ref(),
                policy_phase: self.phase,
                parents:
                    BoundedCanonicalSet::<RecordId, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                        parents,
                    )
                    .expect("parents"),
            };
            let signed = SignedRecordV1::seal_and_sign(
                ctx,
                &pt,
                &self.secret,
                ObjectNonce::from_bytes([nonce_byte; 24]),
                &self.dev,
            )
            .expect("seal");
            let record_id = signed.record_id();
            let scope = RefScope::Subkey(subkey.subkey_id(self.domain, self.object));
            OpenedRecord {
                record_id,
                signed,
                plaintext: pt,
                scope,
                causal_height: u64::from(nonce_byte),
            }
        }
    }

    #[test]
    fn project_dir_unconditionally_consumes_same_scope_parents_even_on_invalid_op() {
        let user = UserIdentity::from_seed([0x71; 32]);
        let dev = DeviceIdentity::from_seed(user.user_id(), [0x72; 32]);
        let domain = AccessDomainId::from_bytes([0x73; 32]);
        let dir_obj = ObjectId::from_bytes([0x74; 32]);
        let target_obj = ObjectId::from_bytes([0x75; 32]);
        let fix = TestFixture {
            domain,
            object: dir_obj,
            dev,
            phase: DomainControlId::from_bytes([0x76; 32]),
            secret: PhaseSecret::from_bytes([0x77; 32]),
        };
        let claim = SubkeyClaimV1 {
            owner_user: user.user_id(),
            nonce: [0x78; 32],
        };
        let other_claim = SubkeyClaimV1 {
            owner_user: user.user_id(),
            nonce: [0x79; 32],
        };
        let target_ref = RetentionRef::Object {
            domain,
            object: target_obj,
        };

        let create_rec = fix.open_append(
            vec![],
            claim,
            DirOpV1::CreateEntry {
                entry_subkey: claim,
                name: DirEntryName::parse("report.txt").expect("name"),
                target_domain: domain,
                target_object: target_obj,
                kind: NodeKind::File,
                flags: NodeFlags::NONE,
            }
            .to_canonical_bytes(),
            vec![target_ref.clone()],
            1,
        );
        assert_eq!(
            project_dir(domain, dir_obj, std::slice::from_ref(&create_rec))
                .entries
                .len(),
            1
        );

        // Case 1: Byzantine successor in SAME subkey scope carrying malformed DirOpV1 CBOR
        // (e.g. illegal entry name "../evil") and empty retained_refs!
        // L1 has already superseded `create_rec` and released `target_ref`; L4 MUST NOT keep it visible!
        let mut bad_name_enc = Encoder::default();
        bad_name_enc.array(4);
        SchemaVersion.encode(&mut bad_name_enc);
        bad_name_enc.unsigned(1); // RenameEntry
        claim.encode(&mut bad_name_enc);
        bad_name_enc.text("../evil");
        let bad_name_rec = fix.open_append(
            vec![create_rec.record_id],
            claim,
            bad_name_enc.into_bytes(),
            vec![],
            2,
        );
        assert!(
            project_dir(domain, dir_obj, &[create_rec.clone(), bad_name_rec])
                .entries
                .is_empty(),
            "invalid DirEntryName successor must still supersede same-scope parent so L4 visible ⊆ L1 retained"
        );

        // Case 2: Byzantine successor with mismatched inner `entry_subkey` and empty retained_refs.
        let mismatched_rec = fix.open_append(
            vec![create_rec.record_id],
            claim,
            DirOpV1::RenameEntry {
                entry_subkey: other_claim,
                name: DirEntryName::parse("hijack.txt").expect("name"),
            }
            .to_canonical_bytes(),
            vec![],
            3,
        );
        assert!(
            project_dir(domain, dir_obj, &[create_rec.clone(), mismatched_rec])
                .entries
                .is_empty(),
            "mismatched entry_subkey successor must still supersede same-scope parent"
        );

        // Case 3: Byzantine `RenameEntry` with valid name & subkey, but OMITTING `RetentionRef::Object`.
        let unretained_rename = fix.open_append(
            vec![create_rec.record_id],
            claim,
            DirOpV1::RenameEntry {
                entry_subkey: claim,
                name: DirEntryName::parse("dangling.txt").expect("name"),
            }
            .to_canonical_bytes(),
            vec![],
            4,
        );
        assert!(
            project_dir(domain, dir_obj, &[create_rec.clone(), unretained_rename])
                .entries
                .is_empty(),
            "RenameEntry omitting target RetentionRef::Object must NOT remain visible"
        );

        // Case 4: Legitimate RenameEntry preserving target_ref DOES remain visible with updated name!
        let valid_rename = fix.open_append(
            vec![create_rec.record_id],
            claim,
            DirOpV1::RenameEntry {
                entry_subkey: claim,
                name: DirEntryName::parse("renamed.txt").expect("name"),
            }
            .to_canonical_bytes(),
            vec![target_ref],
            5,
        );
        let projected = project_dir(domain, dir_obj, &[create_rec, valid_rename]);
        assert_eq!(projected.entries.len(), 1);
        assert_eq!(projected.entries[0].name, "renamed.txt");
    }

    #[test]
    fn project_log_unconditionally_consumes_same_scope_parents_even_on_corrupt_cbor() {
        let user = UserIdentity::from_seed([0x81; 32]);
        let dev = DeviceIdentity::from_seed(user.user_id(), [0x82; 32]);
        let domain = AccessDomainId::from_bytes([0x83; 32]);
        let log_obj = ObjectId::from_bytes([0x84; 32]);
        let attach_obj = ObjectId::from_bytes([0x85; 32]);
        let fix = TestFixture {
            domain,
            object: log_obj,
            dev,
            phase: DomainControlId::from_bytes([0x86; 32]),
            secret: PhaseSecret::from_bytes([0x87; 32]),
        };
        let claim = SubkeyClaimV1 {
            owner_user: user.user_id(),
            nonce: [0x88; 32],
        };
        let attach_ref = RetentionRef::Object {
            domain,
            object: attach_obj,
        };

        let append_rec = fix.open_append(
            vec![],
            claim,
            LogPayloadV1::Put(b"hello with attachment".to_vec()).to_canonical_bytes(),
            vec![attach_ref],
            1,
        );
        assert_eq!(
            project_log(domain, log_obj, std::slice::from_ref(&append_rec))
                .events
                .len(),
            1
        );

        // Corrupt successor in same subkey scope releases `attach_ref` in L1 -> must consume `append_rec` in L4!
        let corrupt_successor = fix.open_append(
            vec![append_rec.record_id],
            claim,
            vec![0xFF, 0xFE, 0xFD],
            vec![],
            2,
        );
        assert!(
            project_log(domain, log_obj, &[append_rec, corrupt_successor])
                .events
                .is_empty(),
            "corrupt LogPayloadV1 successor must still supersede same-scope parent"
        );
    }

    #[test]
    fn project_file_history_exposes_exact_dag_parents_across_branches_and_merge() {
        let user = UserIdentity::from_seed([0x91; 32]);
        let dev = DeviceIdentity::from_seed(user.user_id(), [0x92; 32]);
        let domain = AccessDomainId::from_bytes([0x93; 32]);
        let file_obj = ObjectId::from_bytes([0x94; 32]);
        let fix = TestFixture {
            domain,
            object: file_obj,
            dev,
            phase: DomainControlId::from_bytes([0x95; 32]),
            secret: PhaseSecret::from_bytes([0x96; 32]),
        };
        let claim = SubkeyClaimV1 {
            owner_user: user.user_id(),
            nonce: [0x97; 32],
        };

        let base = fix.open_append(vec![], claim, b"line 1\nline 2\n".to_vec(), vec![], 1);
        let branch_a = fix.open_append(
            vec![base.record_id],
            claim,
            b"line 1 edited\nline 2\n".to_vec(),
            vec![],
            2,
        );
        let branch_b = fix.open_append(
            vec![base.record_id],
            claim,
            b"line 1\nline 2 edited\n".to_vec(),
            vec![],
            3,
        );
        let merged = fix.open_append(
            vec![branch_a.record_id, branch_b.record_id],
            claim,
            b"line 1 edited\nline 2 edited\n".to_vec(),
            vec![],
            4,
        );

        let history = project_file_history(&[
            merged.clone(),
            branch_b.clone(),
            base.clone(),
            branch_a.clone(),
        ]);
        assert_eq!(history.len(), 4);
        assert_eq!(history[0].record_id, base.record_id);
        assert!(history[0].parents.is_empty());
        assert_eq!(history[0].parent_count, 0);

        let branch_views: Vec<&FileVersionView> = history
            .iter()
            .filter(|v| v.record_id == branch_a.record_id || v.record_id == branch_b.record_id)
            .collect();
        assert_eq!(branch_views.len(), 2);
        for view in branch_views {
            assert_eq!(view.parent_count, 1);
            assert_eq!(view.parents, vec![base.record_id]);
        }

        let merge_view = history.last().expect("merge view");
        assert_eq!(merge_view.record_id, merged.record_id);
        assert_eq!(merge_view.parent_count, 2);
        assert_eq!(merge_view.parents.len(), 2);
        assert!(merge_view.parents.contains(&branch_a.record_id));
        assert!(merge_view.parents.contains(&branch_b.record_id));
    }
}
