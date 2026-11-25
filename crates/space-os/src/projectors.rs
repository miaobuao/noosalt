//! L4 Pure Deterministic Type Projectors (`core.file@1`, `core.dir@1`, `core.log@1`, LayeredKernel ).
//! Strictly isolated: MUST NOT import `crate::vfs` or `crate::runtime_services`.

use std::collections::{BTreeMap, BTreeSet};

use peer_fabric::{
    AccessDomainId, BlobRef, CanonicalSet, DecodeError, Decoder, Encoder, ObjectFlags, ObjectId,
    OpenedRecord, RecordBodyV1, RecordId, RecordPayloadV1, SchemaVersion, StorageEpoch,
    SubkeyClaimV1, SubkeyId, UserId, WireValue,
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

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeFlags(pub u8);

impl NodeFlags {
    pub const NONE: Self = Self(0);
    /// Maps 1:1 to Plan 9 QTTMP <-> L1 `ObjectFlags::NO_ARCHIVE`.
    pub const TMP: Self = Self(ObjectFlags::NO_ARCHIVE.0);

    pub const fn to_object_flags(self) -> ObjectFlags {
        ObjectFlags(self.0)
    }

    pub const fn is_tmp(self) -> bool {
        (self.0 & Self::TMP.0) == Self::TMP.0
    }
}

impl WireValue for NodeFlags {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.unsigned()?;
        u8::try_from(raw)
            .map(Self)
            .map_err(|_| DecodeError::InvalidValue)
    }
}

// ==================== 1. core.file@1 Projector ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileContentView {
    Empty,
    Inline(Vec<u8>),
    External(BlobRef),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileProjection {
    pub current_record: Option<RecordId>,
    pub content: FileContentView,
    pub tips: Vec<RecordId>,
}

/// Deterministic `core.file@1` reducer: picks unique winner among unconsumed tips by
/// `(causal_height DESC, RecordId bytes DESC)`, while preserving all concurrent tips.
pub fn project_file(records: &[OpenedRecord]) -> FileProjection {
    let mut consumed: BTreeSet<RecordId> = BTreeSet::new();
    let mut heights: BTreeMap<RecordId, u64> = BTreeMap::new();

    for rec in records {
        for &p in rec.signed.context.parents.iter() {
            consumed.insert(p);
        }
        let h = rec
            .signed
            .context
            .parents
            .iter()
            .filter_map(|p| heights.get(p).copied())
            .max()
            .map_or(0, |m| m.saturating_add(1));
        heights.insert(rec.record_id, h);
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
        return FileProjection {
            current_record: None,
            content: FileContentView::Empty,
            tips,
        };
    };

    let content = match &winner.plaintext.body {
        RecordBodyV1::Genesis {
            initial_payload: Some(RecordPayloadV1::Inline(bytes)),
            ..
        }
        | RecordBodyV1::Append {
            payload: RecordPayloadV1::Inline(bytes),
        } => FileContentView::Inline(bytes.clone()),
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
    };

    FileProjection {
        current_record: Some(winner_id),
        content,
        tips,
    }
}

// ==================== 2. core.dir@1 Projector ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirOpV1 {
    CreateEntry {
        entry_subkey: SubkeyClaimV1,
        name: String,
        target_domain: AccessDomainId,
        target_object: ObjectId,
        kind: NodeKind,
        flags: NodeFlags,
    },
    RenameEntry {
        entry_subkey: SubkeyClaimV1,
        observed: CanonicalSet<RecordId>,
        name: String,
    },
    RemoveEntry {
        entry_subkey: SubkeyClaimV1,
        observed: CanonicalSet<RecordId>,
    },
    InitializeSpace {
        space_name: String,
    },
    RenameSpace {
        observed: CanonicalSet<RecordId>,
        space_name: String,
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
                encoder.text(name);
                target_domain.encode(encoder);
                target_object.encode(encoder);
                kind.encode(encoder);
                flags.encode(encoder);
            }
            Self::RenameEntry {
                entry_subkey,
                observed,
                name,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                entry_subkey.encode(encoder);
                observed.encode(encoder);
                encoder.text(name);
            }
            Self::RemoveEntry {
                entry_subkey,
                observed,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                entry_subkey.encode(encoder);
                observed.encode(encoder);
            }
            Self::InitializeSpace { space_name } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                encoder.text(space_name);
            }
            Self::RenameSpace {
                observed,
                space_name,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                observed.encode(encoder);
                encoder.text(space_name);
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
                name: decoder.text(255)?,
                target_domain: AccessDomainId::decode(decoder)?,
                target_object: ObjectId::decode(decoder)?,
                kind: NodeKind::decode(decoder)?,
                flags: NodeFlags::decode(decoder)?,
            }),
            (1, 5) => Ok(Self::RenameEntry {
                entry_subkey: SubkeyClaimV1::decode(decoder)?,
                observed: CanonicalSet::decode(decoder)?,
                name: decoder.text(255)?,
            }),
            (2, 4) => Ok(Self::RemoveEntry {
                entry_subkey: SubkeyClaimV1::decode(decoder)?,
                observed: CanonicalSet::decode(decoder)?,
            }),
            (3, 3) => Ok(Self::InitializeSpace {
                space_name: decoder.text(255)?,
            }),
            (4, 4) => Ok(Self::RenameSpace {
                observed: CanonicalSet::decode(decoder)?,
                space_name: decoder.text(255)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

fn is_valid_entry_name(name: &str) -> bool {
    !name.is_empty()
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
    pub name: String,
    pub target_domain: AccessDomainId,
    pub target_object: ObjectId,
    pub kind: NodeKind,
    pub flags: NodeFlags,
    pub active_records: CanonicalSet<RecordId>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirProjection {
    pub space_name: Option<String>,
    pub entries: Vec<DirEntryView>,
}

/// Deterministic `core.dir@1` reducer:
/// - Replaces ONLY `observed` causal predecessors (enforcing `observed ⊆ record.parents`).
/// - Concurrent `Rename` + `Remove` do not observe each other -> `Rename` survives and keeps target alive!
/// - Invalid Byzantine entry names are deterministically ignored on all honest nodes.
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
    }

    let mut space_name: Option<String> = None;
    let mut meta_by_subkey: BTreeMap<SubkeyId, EntryMeta> = BTreeMap::new();
    // Active (non-removed) version records per entry subkey: `(record_id -> name)`
    let mut versions_by_subkey: BTreeMap<SubkeyId, BTreeMap<RecordId, String>> = BTreeMap::new();
    let mut observed_by_subkey: BTreeMap<SubkeyId, BTreeSet<RecordId>> = BTreeMap::new();

    for rec in records {
        let payload = match &rec.plaintext.body {
            RecordBodyV1::Genesis {
                initial_payload: Some(RecordPayloadV1::Inline(bytes)),
                ..
            }
            | RecordBodyV1::Append {
                payload: RecordPayloadV1::Inline(bytes),
            } => bytes,
            _ => continue,
        };
        let Ok(op) = DirOpV1::from_canonical_bytes(payload) else {
            continue;
        };

        match op {
            DirOpV1::InitializeSpace { space_name: name } => {
                if !name.is_empty() && space_name.is_none() {
                    space_name = Some(name);
                }
            }
            DirOpV1::RenameSpace {
                space_name: name, ..
            } => {
                if !name.is_empty() {
                    space_name = Some(name);
                }
            }
            DirOpV1::CreateEntry {
                entry_subkey,
                name,
                target_domain,
                target_object,
                kind,
                flags,
            } => {
                if !is_valid_entry_name(&name) || rec.plaintext.subkey != Some(entry_subkey) {
                    continue;
                }
                let sid = entry_subkey.subkey_id(domain, dir_object);
                meta_by_subkey.entry(sid).or_insert(EntryMeta {
                    claim: entry_subkey,
                    target_domain,
                    target_object,
                    kind,
                    flags,
                });
                versions_by_subkey
                    .entry(sid)
                    .or_default()
                    .insert(rec.record_id, name);
            }
            DirOpV1::RenameEntry {
                entry_subkey,
                observed,
                name,
            } => {
                if !is_valid_entry_name(&name) || rec.plaintext.subkey != Some(entry_subkey) {
                    continue;
                }
                // Enforce observed ⊆ record.parents
                if !observed
                    .iter()
                    .all(|p| rec.signed.context.parents.contains(p))
                {
                    continue;
                }
                let sid = entry_subkey.subkey_id(domain, dir_object);
                let obs_set = observed_by_subkey.entry(sid).or_default();
                for &p in observed.iter() {
                    obs_set.insert(p);
                }
                versions_by_subkey
                    .entry(sid)
                    .or_default()
                    .insert(rec.record_id, name);
            }
            DirOpV1::RemoveEntry {
                entry_subkey,
                observed,
            } => {
                if rec.plaintext.subkey != Some(entry_subkey) {
                    continue;
                }
                if !observed
                    .iter()
                    .all(|p| rec.signed.context.parents.contains(p))
                {
                    continue;
                }
                let sid = entry_subkey.subkey_id(domain, dir_object);
                let obs_set = observed_by_subkey.entry(sid).or_default();
                for &p in observed.iter() {
                    obs_set.insert(p);
                }
            }
        }
    }

    let mut entries = Vec::new();
    for (sid, meta) in meta_by_subkey {
        let obs = observed_by_subkey.get(&sid);
        let live: Vec<(RecordId, String)> = versions_by_subkey
            .get(&sid)
            .map(|vers| {
                vers.iter()
                    .filter(|(rid, _)| obs.is_none_or(|o| !o.contains(rid)))
                    .map(|(rid, name)| (*rid, name.clone()))
                    .collect()
            })
            .unwrap_or_default();

        if live.is_empty() {
            continue;
        }
        // Deterministic display name when multiple unconsumed concurrent renames exist: highest RecordId
        let chosen_name = live
            .iter()
            .max_by_key(|(rid, _)| *rid)
            .map(|(_, n)| n.clone())
            .unwrap_or_default();
        let active_records = CanonicalSet::new(live.into_iter().map(|(rid, _)| rid).collect());
        entries.push(DirEntryView {
            entry_subkey: meta.claim,
            subkey_id: sid,
            name: chosen_name,
            target_domain: meta.target_domain,
            target_object: meta.target_object,
            kind: meta.kind,
            flags: meta.flags,
            active_records,
        });
    }
    entries.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.subkey_id.cmp(&b.subkey_id))
    });

    DirProjection {
        space_name,
        entries,
    }
}

// ==================== 3. core.log@1 Projector ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogMutationOp {
    Edit(Vec<u8>),
    Redact,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogPayloadV1 {
    AppendEvent {
        event_subkey: SubkeyClaimV1,
        body: Vec<u8>,
    },
    MutateEvent {
        target_subkey: SubkeyClaimV1,
        observed: CanonicalSet<RecordId>,
        op: LogMutationOp,
    },
}

impl WireValue for LogPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AppendEvent { event_subkey, body } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                event_subkey.encode(encoder);
                encoder.bytes(body);
            }
            Self::MutateEvent {
                target_subkey,
                observed,
                op,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                target_subkey.encode(encoder);
                observed.encode(encoder);
                match op {
                    LogMutationOp::Edit(body) => {
                        encoder.array(2);
                        encoder.unsigned(0);
                        encoder.bytes(body);
                    }
                    LogMutationOp::Redact => {
                        encoder.array(1);
                        encoder.unsigned(1);
                    }
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 4) => Ok(Self::AppendEvent {
                event_subkey: SubkeyClaimV1::decode(decoder)?,
                body: decoder.bounded_bytes(60 * 1024)?,
            }),
            (1, 5) => {
                let target_subkey = SubkeyClaimV1::decode(decoder)?;
                let observed = CanonicalSet::decode(decoder)?;
                let op_len = decoder.bounded_array_len_max(2)?;
                let op = match (decoder.unsigned()?, op_len) {
                    (0, 2) => LogMutationOp::Edit(decoder.bounded_bytes(60 * 1024)?),
                    (1, 1) => LogMutationOp::Redact,
                    _ => return Err(DecodeError::InvalidValue),
                };
                Ok(Self::MutateEvent {
                    target_subkey,
                    observed,
                    op,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogEventView {
    pub event_subkey: SubkeyClaimV1,
    pub subkey_id: SubkeyId,
    pub author: UserId,
    pub storage_epoch: StorageEpoch,
    pub latest_record: RecordId,
    pub body: Option<Vec<u8>>,
    pub redacted: bool,
    pub retained_refs: Vec<peer_fabric::RetentionRef>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogProjection {
    pub events: Vec<LogEventView>,
}

/// Deterministic `core.log@1` reducer.
pub fn project_log(
    domain: AccessDomainId,
    log_object: ObjectId,
    records: &[OpenedRecord],
) -> LogProjection {
    let mut events_map: BTreeMap<SubkeyId, (u64, LogEventView)> = BTreeMap::new();
    let mut order_idx: u64 = 0;

    for rec in records {
        let RecordBodyV1::Append {
            payload: RecordPayloadV1::Inline(bytes),
        } = &rec.plaintext.body
        else {
            continue;
        };
        let Ok(payload) = LogPayloadV1::from_canonical_bytes(bytes) else {
            continue;
        };
        match payload {
            LogPayloadV1::AppendEvent { event_subkey, body } => {
                if rec.plaintext.subkey != Some(event_subkey)
                    || event_subkey.owner_user != rec.signed.context.author.user
                {
                    continue;
                }
                let sid = event_subkey.subkey_id(domain, log_object);
                order_idx = order_idx.saturating_add(1);
                events_map.entry(sid).or_insert((
                    order_idx,
                    LogEventView {
                        event_subkey,
                        subkey_id: sid,
                        author: event_subkey.owner_user,
                        storage_epoch: rec.plaintext.storage_epoch,
                        latest_record: rec.record_id,
                        body: Some(body),
                        redacted: false,
                        retained_refs: rec.plaintext.retained_refs.as_slice().to_vec(),
                    },
                ));
            }
            LogPayloadV1::MutateEvent {
                target_subkey,
                observed,
                op,
            } => {
                if rec.plaintext.subkey != Some(target_subkey) {
                    continue;
                }
                if !observed
                    .iter()
                    .all(|p| rec.signed.context.parents.contains(p))
                {
                    continue;
                }
                let sid = target_subkey.subkey_id(domain, log_object);
                if let Some((_, view)) = events_map.get_mut(&sid) {
                    view.latest_record = rec.record_id;
                    view.retained_refs = rec.plaintext.retained_refs.as_slice().to_vec();
                    match op {
                        LogMutationOp::Edit(new_body) => {
                            if !view.redacted {
                                view.body = Some(new_body);
                            }
                        }
                        LogMutationOp::Redact => {
                            view.redacted = true;
                            view.body = None;
                        }
                    }
                }
            }
        }
    }

    let mut ordered: Vec<(StorageEpoch, u64, LogEventView)> = events_map
        .into_values()
        .map(|(ord, v)| (v.storage_epoch, ord, v))
        .collect();
    ordered.sort_by_key(|(ep, ord, v)| (*ep, *ord, v.latest_record));

    LogProjection {
        events: ordered.into_iter().map(|(_, _, v)| v).collect(),
    }
}
