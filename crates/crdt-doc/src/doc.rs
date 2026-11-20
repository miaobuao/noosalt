use std::collections::{BTreeMap, BTreeSet};

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CrdtError;
use crate::id::{Frontiers, OpId, ReplicaId, VersionVector};
use crate::list::RgaList;
use crate::map::LwwMap;
use crate::text::RgaText;
use crate::value::CrdtValue;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CrdtOp {
    TextInsert {
        after: Option<OpId>,
        ch: char,
    },
    TextDelete {
        target: OpId,
    },
    MapSet {
        key: String,
        value: Option<CrdtValue>,
    },
    ListInsert {
        after: Option<OpId>,
        value: CrdtValue,
    },
    ListDelete {
        target: OpId,
    },
}

impl CrdtOp {
    fn causal_deps(&self) -> impl Iterator<Item = OpId> {
        let mut deps = [None, None];
        match self {
            Self::TextInsert { after, .. } | Self::ListInsert { after, .. } => {
                deps[0] = *after;
            }
            Self::TextDelete { target } | Self::ListDelete { target } => {
                deps[0] = Some(*target);
            }
            Self::MapSet { .. } => {}
        }
        deps.into_iter().flatten()
    }
}

impl WireValue for CrdtOp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::TextInsert { after, ch } => {
                encoder.array(3);
                encoder.unsigned(0);
                if let Some(id) = after {
                    id.encode(encoder);
                } else {
                    encoder.null();
                }
                encoder.unsigned(u64::from(u32::from(*ch)));
            }
            Self::TextDelete { target } => {
                encoder.array(2);
                encoder.unsigned(1);
                target.encode(encoder);
            }
            Self::MapSet { key, value } => {
                encoder.array(3);
                encoder.unsigned(2);
                encoder.text(key);
                if let Some(v) = value {
                    v.encode(encoder);
                } else {
                    encoder.null();
                }
            }
            Self::ListInsert { after, value } => {
                encoder.array(3);
                encoder.unsigned(3);
                if let Some(id) = after {
                    id.encode(encoder);
                } else {
                    encoder.null();
                }
                value.encode(encoder);
            }
            Self::ListDelete { target } => {
                encoder.array(2);
                encoder.unsigned(4);
                target.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        let tag = decoder.unsigned()?;
        match (fields, tag) {
            (3, 0) => {
                let after = decoder.optional()?;
                let raw = decoder.unsigned()?;
                let code = u32::try_from(raw).map_err(|_| DecodeError::InvalidValue)?;
                let ch = char::from_u32(code).ok_or(DecodeError::InvalidValue)?;
                Ok(Self::TextInsert { after, ch })
            }
            (2, 1) => Ok(Self::TextDelete {
                target: OpId::decode(decoder)?,
            }),
            (3, 2) => Ok(Self::MapSet {
                key: decoder.text()?.to_owned(),
                value: decoder.optional()?,
            }),
            (3, 3) => Ok(Self::ListInsert {
                after: decoder.optional()?,
                value: CrdtValue::decode(decoder)?,
            }),
            (2, 4) => Ok(Self::ListDelete {
                target: OpId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpEnvelope {
    pub id: OpId,
    pub parents: BTreeSet<OpId>,
    pub op: CrdtOp,
}

impl OpEnvelope {
    fn validate(&self) -> Result<(), CrdtError> {
        if !self.id.is_valid() {
            return Err(CrdtError::InvalidOp);
        }
        for parent in &self.parents {
            if !parent.is_valid() || *parent == self.id || parent.lamport >= self.id.lamport {
                return Err(CrdtError::InvalidCausalOrder);
            }
        }
        for dep in self.op.causal_deps() {
            if !dep.is_valid() || dep == self.id || dep.lamport >= self.id.lamport {
                return Err(CrdtError::InvalidCausalOrder);
            }
        }
        Ok(())
    }
}

impl WireValue for OpEnvelope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        self.id.encode(encoder);
        encoder.array(self.parents.len() as u64);
        for parent in &self.parents {
            parent.encode(encoder);
        }
        self.op.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        let id = OpId::decode(decoder)?;
        let plen =
            usize::try_from(decoder.array_len()?).map_err(|_| DecodeError::IntegerOverflow)?;
        if plen > decoder.remaining_len() {
            return Err(DecodeError::Truncated);
        }
        let mut parents = BTreeSet::new();
        let mut prev: Option<OpId> = None;
        for _ in 0..plen {
            let parent = OpId::decode(decoder)?;
            if prev.is_some_and(|p| p >= parent) {
                return Err(DecodeError::NonCanonical);
            }
            prev = Some(parent);
            parents.insert(parent);
        }
        let op = CrdtOp::decode(decoder)?;
        Ok(Self { id, parents, op })
    }
}

/// High-level local document edit intent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DocEdit {
    TextInsert { pos: usize, text: String },
    TextDelete { pos: usize, len: usize },
    MapSet { key: String, value: CrdtValue },
    MapDelete { key: String },
    ListInsert { index: usize, value: CrdtValue },
    ListDelete { index: usize, count: usize },
}

/// Causal document combining RGA Text, LWW Map, and RGA List under a single
/// deterministic op log with shallow snapshot isolation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CrdtDoc {
    text: RgaText,
    map: LwwMap,
    list: RgaList,
    vv: VersionVector,
    frontiers: Frontiers,
    ops: BTreeMap<OpId, OpEnvelope>,
    pending: BTreeMap<OpId, OpEnvelope>,
    max_lamport: u64,
}

impl CrdtDoc {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn text(&self) -> String {
        self.text.to_string()
    }

    pub fn map(&self) -> &LwwMap {
        &self.map
    }

    pub fn list(&self) -> Vec<CrdtValue> {
        self.list.items()
    }

    pub fn version_vector(&self) -> &VersionVector {
        &self.vv
    }

    pub fn frontiers(&self) -> &Frontiers {
        &self.frontiers
    }

    pub fn op_count(&self) -> usize {
        self.ops.len()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    fn next_op_id(&mut self, replica: ReplicaId) -> OpId {
        let lamport = self.max_lamport.saturating_add(1);
        let seq = self.vv.get(&replica).saturating_add(1);
        OpId {
            lamport,
            replica,
            seq,
        }
    }

    fn commit_local_op(&mut self, replica: ReplicaId, op: CrdtOp) -> Result<OpEnvelope, CrdtError> {
        let id = self.next_op_id(replica);
        let env = OpEnvelope {
            id,
            parents: self.frontiers.0.clone(),
            op,
        };
        self.apply_single_validated(env.clone())?;
        Ok(env)
    }

    pub fn edit_text_insert(
        &mut self,
        replica: ReplicaId,
        char_pos: usize,
        text: &str,
    ) -> Result<Vec<u8>, CrdtError> {
        let mut after = self.text.origin_for_insert_at(char_pos)?;
        let mut batch = Vec::with_capacity(text.chars().count());
        for ch in text.chars() {
            let env = self.commit_local_op(replica, CrdtOp::TextInsert { after, ch })?;
            after = Some(env.id);
            batch.push(env);
        }
        Ok(encode_op_batch(&batch))
    }

    pub fn edit_text_delete(
        &mut self,
        replica: ReplicaId,
        char_pos: usize,
        count: usize,
    ) -> Result<Vec<u8>, CrdtError> {
        let targets = self.text.targets_for_delete(char_pos, count)?;
        let mut batch = Vec::with_capacity(targets.len());
        for target in targets {
            let env = self.commit_local_op(replica, CrdtOp::TextDelete { target })?;
            batch.push(env);
        }
        Ok(encode_op_batch(&batch))
    }

    pub fn set_map(
        &mut self,
        replica: ReplicaId,
        key: impl Into<String>,
        value: CrdtValue,
    ) -> Result<Vec<u8>, CrdtError> {
        let env = self.commit_local_op(
            replica,
            CrdtOp::MapSet {
                key: key.into(),
                value: Some(value),
            },
        )?;
        Ok(encode_op_batch(&[env]))
    }

    pub fn delete_map(
        &mut self,
        replica: ReplicaId,
        key: impl Into<String>,
    ) -> Result<Vec<u8>, CrdtError> {
        let env = self.commit_local_op(
            replica,
            CrdtOp::MapSet {
                key: key.into(),
                value: None,
            },
        )?;
        Ok(encode_op_batch(&[env]))
    }

    pub fn list_insert(
        &mut self,
        replica: ReplicaId,
        index: usize,
        value: CrdtValue,
    ) -> Result<Vec<u8>, CrdtError> {
        let after = self.list.origin_for_insert_at(index)?;
        let env = self.commit_local_op(replica, CrdtOp::ListInsert { after, value })?;
        Ok(encode_op_batch(&[env]))
    }

    pub fn list_delete(
        &mut self,
        replica: ReplicaId,
        index: usize,
        count: usize,
    ) -> Result<Vec<u8>, CrdtError> {
        let targets = self.list.targets_for_delete(index, count)?;
        let mut batch = Vec::with_capacity(targets.len());
        for target in targets {
            let env = self.commit_local_op(replica, CrdtOp::ListDelete { target })?;
            batch.push(env);
        }
        Ok(encode_op_batch(&batch))
    }

    pub fn apply_edit(&mut self, replica: ReplicaId, edit: DocEdit) -> Result<Vec<u8>, CrdtError> {
        match edit {
            DocEdit::TextInsert { pos, text } => self.edit_text_insert(replica, pos, &text),
            DocEdit::TextDelete { pos, len } => self.edit_text_delete(replica, pos, len),
            DocEdit::MapSet { key, value } => self.set_map(replica, key, value),
            DocEdit::MapDelete { key } => self.delete_map(replica, key),
            DocEdit::ListInsert { index, value } => self.list_insert(replica, index, value),
            DocEdit::ListDelete { index, count } => self.list_delete(replica, index, count),
        }
    }

    pub fn export_snapshot(&self) -> Vec<u8> {
        let ops: Vec<OpEnvelope> = self.ops.values().cloned().collect();
        encode_op_batch(&ops)
    }

    pub fn export_delta_since(&self, remote_vv: &VersionVector) -> Vec<u8> {
        let ops: Vec<OpEnvelope> = self
            .ops
            .values()
            .filter(|env| !remote_vv.contains(env.id))
            .cloned()
            .collect();
        encode_op_batch(&ops)
    }

    /// Decode and apply an update batch transactionally: malformed frames,
    /// wrong schema versions, non-canonical CBOR, or conflicting operations fail
    /// cleanly without mutating the existing document.
    pub fn apply_update(&mut self, bytes: &[u8]) -> Result<usize, CrdtError> {
        let batch = decode_op_batch(bytes)?;
        let mut seen = BTreeMap::new();
        for env in &batch {
            env.validate()?;
            if let Some(prev) = seen.get(&env.id)
                && *prev != env
            {
                return Err(CrdtError::ConflictingOp(env.id));
            }
            if let Some(existing) = self.ops.get(&env.id).or_else(|| self.pending.get(&env.id))
                && existing != env
            {
                return Err(CrdtError::ConflictingOp(env.id));
            }
            seen.insert(env.id, env);
        }

        let mut queued = 0_usize;
        for env in batch {
            if self.ops.contains_key(&env.id) || self.pending.contains_key(&env.id) {
                continue;
            }
            self.pending.insert(env.id, env);
            queued += 1;
        }
        self.drain_pending()?;
        Ok(queued)
    }

    pub fn merge(&mut self, other: &Self) -> Result<usize, CrdtError> {
        let snap = other.export_snapshot();
        self.apply_update(&snap)
    }

    /// Rebuild only currently visible content under a fresh replica ID with zero
    /// deleted text, zero tombstones, and zero prior history operations.
    pub fn export_shallow_snapshot(&self, fresh_replica: ReplicaId) -> Result<Vec<u8>, CrdtError> {
        let mut clean = Self::new();
        let text = self.text();
        if !text.is_empty() {
            clean.edit_text_insert(fresh_replica, 0, &text)?;
        }
        for (key, value) in self.map.iter() {
            clean.set_map(fresh_replica, key.to_owned(), value.clone())?;
        }
        for (idx, item) in self.list.items().into_iter().enumerate() {
            clean.list_insert(fresh_replica, idx, item)?;
        }
        Ok(clean.export_snapshot())
    }

    pub fn from_snapshot(bytes: &[u8]) -> Result<Self, CrdtError> {
        let mut doc = Self::new();
        doc.apply_update(bytes)?;
        if doc.pending_count() != 0 {
            return Err(CrdtError::InvalidCausalOrder);
        }
        Ok(doc)
    }

    pub fn to_json_summary(&self) -> JsonValue {
        let mut map_obj = JsonMap::new();
        for (k, v) in self.map.iter() {
            map_obj.insert(k.to_owned(), v.to_json());
        }
        let mut vv_obj = JsonMap::new();
        for (rep, seq) in &self.vv.0 {
            vv_obj.insert(hex::encode(rep.as_bytes()), json!(*seq));
        }
        let list_arr: Vec<JsonValue> = self.list.items().into_iter().map(|v| v.to_json()).collect();
        json!({
            "schema_version": 1,
            "text": self.text(),
            "map": map_obj,
            "list": list_arr,
            "version_vector": vv_obj,
            "frontier_count": self.frontiers.0.len(),
            "op_count": self.ops.len(),
            "pending_count": self.pending.len(),
        })
    }

    fn is_ready(&self, env: &OpEnvelope) -> bool {
        env.parents.iter().all(|p| self.ops.contains_key(p))
            && env.op.causal_deps().all(|dep| match &env.op {
                CrdtOp::TextInsert { .. } | CrdtOp::TextDelete { .. } => self.text.contains_id(dep),
                CrdtOp::ListInsert { .. } | CrdtOp::ListDelete { .. } => self.list.contains_id(dep),
                CrdtOp::MapSet { .. } => true,
            })
    }

    fn drain_pending(&mut self) -> Result<(), CrdtError> {
        loop {
            let ready_ids: Vec<OpId> = self
                .pending
                .iter()
                .filter_map(|(id, env)| self.is_ready(env).then_some(*id))
                .collect();
            if ready_ids.is_empty() {
                break;
            }
            for id in ready_ids {
                if let Some(env) = self.pending.remove(&id) {
                    self.apply_single_validated(env)?;
                }
            }
        }
        Ok(())
    }

    fn apply_single_validated(&mut self, env: OpEnvelope) -> Result<(), CrdtError> {
        if let Some(existing) = self.ops.get(&env.id) {
            return if existing == &env {
                Ok(())
            } else {
                Err(CrdtError::ConflictingOp(env.id))
            };
        }
        match &env.op {
            CrdtOp::TextInsert { after, ch } => {
                self.text.apply_insert(env.id, *after, *ch)?;
            }
            CrdtOp::TextDelete { target } => {
                self.text.apply_delete(*target)?;
            }
            CrdtOp::MapSet { key, value } => {
                self.map.apply_set(env.id, key.clone(), value.clone());
            }
            CrdtOp::ListInsert { after, value } => {
                self.list.apply_insert(env.id, *after, value.clone())?;
            }
            CrdtOp::ListDelete { target } => {
                self.list.apply_delete(*target)?;
            }
        }
        self.vv.observe(env.id);
        self.frontiers.advance(env.id, &env.parents);
        if env.id.lamport > self.max_lamport {
            self.max_lamport = env.id.lamport;
        }
        self.ops.insert(env.id, env);
        Ok(())
    }
}

fn encode_op_batch(ops: &[OpEnvelope]) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(2);
    SchemaVersion.encode(&mut encoder);
    encoder.array(ops.len() as u64);
    for env in ops {
        env.encode(&mut encoder);
    }
    encoder.into_bytes()
}

fn decode_op_batch(bytes: &[u8]) -> Result<Vec<OpEnvelope>, CrdtError> {
    let mut decoder = Decoder::new(bytes);
    decoder.array(2)?;
    SchemaVersion::decode(&mut decoder)?;
    let count = usize::try_from(decoder.array_len()?).map_err(|_| DecodeError::IntegerOverflow)?;
    if count > decoder.remaining_len() {
        return Err(DecodeError::Truncated.into());
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(OpEnvelope::decode(&mut decoder)?);
    }
    decoder.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rep(byte: u8) -> ReplicaId {
        ReplicaId::from_bytes([byte; 32])
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn permutation_convergence_across_all_delivery_orders() {
        let mut base = CrdtDoc::new();
        let r0 = rep(0x01);
        base.edit_text_insert(r0, 0, "ab").unwrap();
        base.list_insert(r0, 0, CrdtValue::Int(1)).unwrap();
        let snap0 = base.export_snapshot();

        // Three replicas apply concurrent edits against the same base.
        let mut d1 = CrdtDoc::from_snapshot(&snap0).unwrap();
        let mut d2 = CrdtDoc::from_snapshot(&snap0).unwrap();
        let mut d3 = CrdtDoc::from_snapshot(&snap0).unwrap();

        let delta1 = [
            d1.edit_text_insert(rep(0x11), 1, "X").unwrap(),
            d1.set_map(rep(0x11), "k", CrdtValue::Str("from-1".into()))
                .unwrap(),
            d1.list_insert(rep(0x11), 1, CrdtValue::Str("L1".into()))
                .unwrap(),
        ];
        let delta2 = [
            d2.edit_text_insert(rep(0x22), 1, "Y").unwrap(),
            d2.edit_text_delete(rep(0x22), 0, 1).unwrap(), // deletes 'a'
            d2.set_map(rep(0x22), "k", CrdtValue::Str("from-2".into()))
                .unwrap(),
        ];
        let delta3 = [
            d3.edit_text_insert(rep(0x33), 2, "Z").unwrap(),
            d3.list_insert(rep(0x33), 0, CrdtValue::Bool(true)).unwrap(),
        ];

        let batches = [delta1.as_slice(), delta2.as_slice(), delta3.as_slice()];
        let permutations = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let mut final_states = Vec::new();
        for perm in permutations {
            let mut peer = CrdtDoc::from_snapshot(&snap0).unwrap();
            for group in perm {
                for bytes in batches[group] {
                    peer.apply_update(bytes).unwrap();
                }
            }
            assert_eq!(peer.pending_count(), 0);
            final_states.push((peer.text(), peer.map().to_map(), peer.list()));
        }
        for window in final_states.windows(2) {
            assert_eq!(window[0], window[1]);
        }
        // Reverse-order chunks within a replica also converge once ancestor arrives.
        let mut out_of_order = CrdtDoc::from_snapshot(&snap0).unwrap();
        let mut alice = CrdtDoc::from_snapshot(&snap0).unwrap();
        let first = alice.edit_text_insert(rep(0x44), 2, "M").unwrap();
        let second = alice.edit_text_insert(rep(0x44), 3, "N").unwrap();
        out_of_order.apply_update(&second).unwrap();
        assert_eq!(out_of_order.pending_count(), 1);
        out_of_order.apply_update(&first).unwrap();
        assert_eq!(out_of_order.pending_count(), 0);
        assert_eq!(out_of_order.text(), alice.text());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn shallow_snapshot_strips_all_deleted_content_and_history() {
        let mut doc = CrdtDoc::new();
        let author = rep(0xaa);
        doc.edit_text_insert(author, 0, "public SECRET_TOKEN end")
            .unwrap();
        doc.edit_text_delete(author, 7, 13).unwrap();
        doc.set_map(author, "leak_key", CrdtValue::Str("TOP_SECRET".into()))
            .unwrap();
        doc.delete_map(author, "leak_key").unwrap();
        doc.list_insert(author, 0, CrdtValue::Str("HIDDEN_ITEM".into()))
            .unwrap();
        doc.list_delete(author, 0, 1).unwrap();
        doc.set_map(author, "visible", CrdtValue::Str("safe".into()))
            .unwrap();
        assert_eq!(doc.text(), "public end");

        let fresh = rep(0xbb);
        let shallow_bytes = doc.export_shallow_snapshot(fresh).unwrap();
        for leaked in [b"SECRET_TOKEN".as_slice(), b"TOP_SECRET", b"HIDDEN_ITEM"] {
            assert!(
                !shallow_bytes.windows(leaked.len()).any(|w| w == leaked),
                "shallow snapshot leaked deleted plaintext"
            );
        }
        assert!(
            !shallow_bytes.windows(32).any(|w| w == author.as_bytes()),
            "shallow snapshot leaked prior author replica id"
        );
        let restored = CrdtDoc::from_snapshot(&shallow_bytes).unwrap();
        assert_eq!(restored.text(), "public end");
        assert_eq!(restored.map().get("leak_key"), None);
        assert_eq!(
            restored.map().get("visible"),
            Some(&CrdtValue::Str("safe".into()))
        );
        assert!(restored.list().is_empty());
        assert_eq!(restored.op_count(), "public end".chars().count() + 1);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn corrupt_and_non_canonical_updates_isolate_faults_without_mutating_doc() {
        let mut doc = CrdtDoc::new();
        doc.edit_text_insert(rep(0x01), 0, "ok").unwrap();
        let before = doc.clone();

        let snap = doc.export_snapshot();
        // Truncations
        for end in 0..snap.len() {
            assert!(doc.apply_update(&snap[..end]).is_err());
            assert_eq!(doc, before);
        }
        // Trailing bytes
        let mut trailing = snap.clone();
        trailing.push(0);
        assert!(doc.apply_update(&trailing).is_err());
        assert_eq!(doc, before);
        // Wrong SchemaVersion (2)
        let mut wrong_schema = snap.clone();
        wrong_schema[1] = 2;
        assert!(doc.apply_update(&wrong_schema).is_err());
        assert_eq!(doc, before);
        // Declared oversized op array count
        assert!(
            doc.apply_update(&[0x82, 0x01, 0x9a, 0x7f, 0xff, 0xff, 0xff])
                .is_err()
        );
        assert_eq!(doc, before);
        // Invalid causal lamport ordering (parent lamport >= child lamport)
        let p = OpId {
            lamport: 5,
            replica: rep(0x02),
            seq: 1,
        };
        let bad_causal = OpEnvelope {
            id: OpId {
                lamport: 5,
                replica: rep(0x02),
                seq: 2,
            },
            parents: BTreeSet::from([p]),
            op: CrdtOp::MapSet {
                key: "x".into(),
                value: Some(CrdtValue::Int(1)),
            },
        };
        assert_eq!(
            doc.apply_update(&encode_op_batch(&[bad_causal])),
            Err(CrdtError::InvalidCausalOrder)
        );
        assert_eq!(doc, before);
        // Conflicting duplicate op id against existing applied op
        let first_id = doc.ops.keys().next().copied().unwrap();
        let conflict = OpEnvelope {
            id: first_id,
            parents: BTreeSet::new(),
            op: CrdtOp::MapSet {
                key: "evil".into(),
                value: Some(CrdtValue::Bool(true)),
            },
        };
        assert_eq!(
            doc.apply_update(&encode_op_batch(&[conflict])),
            Err(CrdtError::ConflictingOp(first_id))
        );
        assert_eq!(doc, before);
    }
}
