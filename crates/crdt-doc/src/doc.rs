use loro::ToJson;
use loro::{
    Container, ContainerID, ExpandType, ExportMode, Frontiers, ImportStatus, LoroCounter, LoroDoc,
    LoroEncodeError, LoroError, LoroList, LoroListValue, LoroMap, LoroMapValue, LoroMovableList,
    LoroText, LoroTree, LoroValue, PeerID, StyleConfig, TreeParentId, ValueOrContainer,
    VersionVector,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CrdtError;

pub const ROOT_TEXT: &str = "text";
pub const ROOT_MAP: &str = "map";
pub const ROOT_LIST: &str = "list";

/// High-level local document edit intent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DocEdit {
    TextInsert { pos: usize, text: String },
    TextDelete { pos: usize, len: usize },
    MapSet { key: String, value: JsonValue },
    MapDelete { key: String },
    ListInsert { index: usize, value: JsonValue },
    ListDelete { index: usize, count: usize },
}

/// Collaborative CRDT document backed by Loro with clean anonymous snapshot
/// isolation and full access to nested Loro containers via [`Self::inner`].
#[derive(Debug)]
pub struct CrdtDoc {
    doc: LoroDoc,
}

impl Default for CrdtDoc {
    fn default() -> Self {
        Self::new()
    }
}

impl CrdtDoc {
    pub fn new() -> Self {
        Self {
            doc: LoroDoc::new(),
        }
    }

    pub fn with_peer_id(peer_id: PeerID) -> Result<Self, CrdtError> {
        let doc = LoroDoc::new();
        doc.set_peer_id(peer_id)?;
        Ok(Self { doc })
    }

    pub fn from_loro(doc: LoroDoc) -> Self {
        Self { doc }
    }

    pub fn inner(&self) -> &LoroDoc {
        &self.doc
    }

    pub fn into_inner(self) -> LoroDoc {
        self.doc
    }

    /// Deep-fork this document into an independent `LoroDoc` with a fresh random `PeerID`.
    pub fn fork(&self) -> Self {
        Self {
            doc: self.doc.fork(),
        }
    }

    pub fn peer_id(&self) -> PeerID {
        self.doc.peer_id()
    }

    pub fn set_peer_id(&self, peer_id: PeerID) -> Result<(), CrdtError> {
        self.doc.set_peer_id(peer_id).map_err(Into::into)
    }

    pub fn from_snapshot(bytes: &[u8]) -> Result<Self, CrdtError> {
        if bytes.is_empty() {
            return Err(CrdtError::Loro(LoroError::DecodeError(
                "empty crdt snapshot".into(),
            )));
        }
        let doc = LoroDoc::new();
        let status = doc.import(bytes)?;
        if status.pending.is_some() {
            return Err(CrdtError::PendingDependencies);
        }
        Ok(Self { doc })
    }

    pub fn from_blobs(blobs: &[Vec<u8>]) -> Result<Self, CrdtError> {
        if blobs.is_empty() {
            return Ok(Self::new());
        }
        if blobs.iter().any(Vec::is_empty) {
            return Err(CrdtError::Loro(LoroError::DecodeError(
                "empty crdt snapshot blob".into(),
            )));
        }
        let doc = LoroDoc::new();
        let status = doc.import_batch(blobs)?;
        if status.pending.is_some() {
            return Err(CrdtError::PendingDependencies);
        }
        Ok(Self { doc })
    }

    pub fn text(&self) -> String {
        self.doc
            .try_get_text(ROOT_TEXT)
            .map(|t| t.to_string())
            .unwrap_or_default()
    }

    pub fn map_json(&self) -> JsonMap<String, JsonValue> {
        match self
            .doc
            .try_get_map(ROOT_MAP)
            .map(|m| m.get_deep_value().to_json_value())
        {
            Some(JsonValue::Object(map)) => map,
            _ => JsonMap::new(),
        }
    }

    pub fn list_json(&self) -> Vec<JsonValue> {
        match self
            .doc
            .try_get_list(ROOT_LIST)
            .map(|l| l.get_deep_value().to_json_value())
        {
            Some(JsonValue::Array(arr)) => arr,
            _ => Vec::new(),
        }
    }

    pub fn deep_value_json(&self) -> JsonValue {
        self.doc.get_deep_value().to_json_value()
    }

    pub fn version_vector(&self) -> VersionVector {
        self.doc.oplog_vv()
    }

    pub fn frontiers(&self) -> Frontiers {
        self.doc.oplog_frontiers()
    }

    pub fn frontier_strings(&self) -> Vec<String> {
        self.doc
            .oplog_frontiers()
            .iter()
            .map(|id| format!("{}:{}", id.peer, id.counter))
            .collect()
    }

    pub fn op_count(&self) -> usize {
        self.doc.len_ops()
    }

    pub fn is_shallow(&self) -> bool {
        self.doc.is_shallow()
    }

    pub fn has_pending_updates(&self) -> Result<bool, CrdtError> {
        Ok(self.doc.export_pending_updates()?.is_some())
    }

    fn commit_and_export_delta<F>(&mut self, mutate: F) -> Result<Vec<u8>, CrdtError>
    where
        F: FnOnce(&LoroDoc) -> Result<(), CrdtError>,
    {
        self.doc.commit();
        let before_vv = self.doc.oplog_vv();
        mutate(&self.doc)?;
        self.doc.commit();
        Ok(self.doc.export(ExportMode::updates(&before_vv))?)
    }

    pub fn edit_text_insert(&mut self, char_pos: usize, text: &str) -> Result<Vec<u8>, CrdtError> {
        self.commit_and_export_delta(|doc| {
            doc.get_text(ROOT_TEXT).insert(char_pos, text)?;
            Ok(())
        })
    }

    pub fn edit_text_delete(
        &mut self,
        char_pos: usize,
        count: usize,
    ) -> Result<Vec<u8>, CrdtError> {
        self.commit_and_export_delta(|doc| {
            doc.get_text(ROOT_TEXT).delete(char_pos, count)?;
            Ok(())
        })
    }

    pub fn set_map(
        &mut self,
        key: impl AsRef<str>,
        value: JsonValue,
    ) -> Result<Vec<u8>, CrdtError> {
        let key = key.as_ref();
        let loro_val = json_to_loro_value(&value);
        self.commit_and_export_delta(|doc| {
            doc.get_map(ROOT_MAP).insert(key, loro_val)?;
            Ok(())
        })
    }

    pub fn delete_map(&mut self, key: impl AsRef<str>) -> Result<Vec<u8>, CrdtError> {
        let key = key.as_ref();
        self.commit_and_export_delta(|doc| {
            doc.get_map(ROOT_MAP).delete(key)?;
            Ok(())
        })
    }

    pub fn list_insert(&mut self, index: usize, value: JsonValue) -> Result<Vec<u8>, CrdtError> {
        let loro_val = json_to_loro_value(&value);
        self.commit_and_export_delta(|doc| {
            doc.get_list(ROOT_LIST).insert(index, loro_val)?;
            Ok(())
        })
    }

    pub fn list_delete(&mut self, index: usize, count: usize) -> Result<Vec<u8>, CrdtError> {
        self.commit_and_export_delta(|doc| {
            doc.get_list(ROOT_LIST).delete(index, count)?;
            Ok(())
        })
    }

    pub fn apply_edit(&mut self, edit: DocEdit) -> Result<Vec<u8>, CrdtError> {
        match edit {
            DocEdit::TextInsert { pos, text } => self.edit_text_insert(pos, &text),
            DocEdit::TextDelete { pos, len } => self.edit_text_delete(pos, len),
            DocEdit::MapSet { key, value } => self.set_map(key, value),
            DocEdit::MapDelete { key } => self.delete_map(key),
            DocEdit::ListInsert { index, value } => self.list_insert(index, value),
            DocEdit::ListDelete { index, count } => self.list_delete(index, count),
        }
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>, CrdtError> {
        Ok(self.doc.export(ExportMode::Snapshot)?)
    }

    pub fn export_delta_since(&self, remote_vv: &VersionVector) -> Result<Vec<u8>, CrdtError> {
        Ok(self.doc.export(ExportMode::updates(remote_vv))?)
    }

    /// Loro native causal shallow snapshot pruning history before `frontiers`
    /// while remaining mergeable with subsequent lineage updates.
    pub fn export_shallow_snapshot(&self, frontiers: &Frontiers) -> Result<Vec<u8>, CrdtError> {
        Ok(self.doc.export(ExportMode::shallow_snapshot(frontiers))?)
    }

    /// Rebuild only currently visible state across all Loro containers into a
    /// fresh anonymous `LoroDoc`, leaving zero deleted content, tombstones,
    /// history ops, or prior author `PeerID`s in the exported snapshot.
    pub fn export_clean_snapshot(&self) -> Result<Vec<u8>, CrdtError> {
        let self_peer = self.doc.peer_id();
        let mut clean = LoroDoc::new();
        while clean.peer_id() == self_peer {
            clean = LoroDoc::new();
        }
        clean.config_default_text_style(Some(StyleConfig {
            expand: ExpandType::After,
        }));

        let LoroValue::Map(roots) = self.doc.get_value() else {
            return Ok(clean.export(ExportMode::Snapshot)?);
        };
        let mut root_entries: Vec<(String, ContainerID)> = Vec::with_capacity(roots.len());
        for (name, val) in roots.iter() {
            if let LoroValue::Container(cid) = val {
                root_entries.push((name.clone(), cid.clone()));
            }
        }
        root_entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, cid) in root_entries {
            let Some(src) = self.doc.get_container(cid) else {
                continue;
            };
            match src {
                Container::Text(src_text) => {
                    if !src_text.is_empty() {
                        copy_text(&src_text, &clean.get_text(name.as_str()))?;
                    }
                }
                Container::Map(src_map) => {
                    if !src_map.is_empty() {
                        copy_container(
                            Container::Map(src_map),
                            Container::Map(clean.get_map(name.as_str())),
                        )?;
                    }
                }
                Container::List(src_list) => {
                    if !src_list.is_empty() {
                        copy_container(
                            Container::List(src_list),
                            Container::List(clean.get_list(name.as_str())),
                        )?;
                    }
                }
                Container::MovableList(src_mlist) => {
                    if !src_mlist.is_empty() {
                        copy_container(
                            Container::MovableList(src_mlist),
                            Container::MovableList(clean.get_movable_list(name.as_str())),
                        )?;
                    }
                }
                Container::Tree(src_tree) => {
                    if !src_tree.roots().is_empty() {
                        copy_container(
                            Container::Tree(src_tree),
                            Container::Tree(clean.get_tree(name.as_str())),
                        )?;
                    }
                }
                Container::Counter(src_counter) => {
                    let v = src_counter.get_value();
                    if v != 0.0 {
                        clean.get_counter(name.as_str()).increment(v)?;
                    }
                }
                Container::Unknown(_) => {
                    return Err(CrdtError::Encode(LoroEncodeError::UnknownContainer));
                }
            }
        }

        clean.commit();
        Ok(clean.export(ExportMode::Snapshot)?)
    }

    pub fn apply_update(&mut self, bytes: &[u8]) -> Result<ImportStatus, CrdtError> {
        if bytes.is_empty() {
            return Err(CrdtError::Loro(LoroError::DecodeError(
                "empty crdt update".into(),
            )));
        }
        self.doc.import(bytes).map_err(Into::into)
    }

    pub fn merge(&mut self, other: &Self) -> Result<ImportStatus, CrdtError> {
        let snap = other.export_snapshot()?;
        self.apply_update(&snap)
    }

    pub fn to_json_summary(&self) -> JsonValue {
        let mut vv_obj = JsonMap::new();
        let mut vv_entries: Vec<(PeerID, i32)> =
            self.doc.oplog_vv().iter().map(|(&p, &c)| (p, c)).collect();
        vv_entries.sort_by_key(|(p, _)| *p);
        for (peer, counter) in vv_entries {
            vv_obj.insert(peer.to_string(), json!(counter));
        }
        json!({
            "schema_version": 1,
            "engine": "loro",
            "text": self.text(),
            "map": self.map_json(),
            "list": self.list_json(),
            "frontiers": self.frontier_strings(),
            "version_vector": vv_obj,
            "op_count": self.op_count(),
            "is_shallow": self.is_shallow(),
            "has_pending": self.has_pending_updates().unwrap_or(false),
        })
    }
}

/// Explicitly convert `serde_json::Value` to `LoroValue` without interpreting
/// Loro's internal `"🦜:"` container-marker strings as containers.
pub fn json_to_loro_value(value: &JsonValue) -> LoroValue {
    enum Frame<'a> {
        Array {
            iter: std::slice::Iter<'a, JsonValue>,
            out: Vec<LoroValue>,
        },
        Object {
            iter: serde_json::map::Iter<'a>,
            out: Vec<(String, LoroValue)>,
            pending_key: String,
        },
    }

    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut current = value;

    loop {
        let mut resolved = match current {
            JsonValue::Null => LoroValue::Null,
            JsonValue::Bool(b) => LoroValue::Bool(*b),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    LoroValue::I64(i)
                } else {
                    LoroValue::Double(n.as_f64().unwrap_or(0.0))
                }
            }
            JsonValue::String(s) => LoroValue::String(s.clone().into()),
            JsonValue::Array(arr) => {
                let mut iter = arr.iter();
                if let Some(first) = iter.next() {
                    stack.push(Frame::Array {
                        iter,
                        out: Vec::with_capacity(arr.len()),
                    });
                    current = first;
                    continue;
                }
                LoroValue::List(LoroListValue::from_iter(std::iter::empty::<LoroValue>()))
            }
            JsonValue::Object(map) => {
                let mut iter = map.iter();
                if let Some((first_key, first_val)) = iter.next() {
                    stack.push(Frame::Object {
                        iter,
                        out: Vec::with_capacity(map.len()),
                        pending_key: first_key.clone(),
                    });
                    current = first_val;
                    continue;
                }
                LoroValue::Map(LoroMapValue::from_iter(std::iter::empty::<(
                    String,
                    LoroValue,
                )>()))
            }
        };

        loop {
            let Some(frame) = stack.last_mut() else {
                return resolved;
            };
            match frame {
                Frame::Array { iter, out } => {
                    out.push(resolved);
                    if let Some(next_val) = iter.next() {
                        current = next_val;
                        break;
                    }
                    let Some(Frame::Array { out, .. }) = stack.pop() else {
                        unreachable!();
                    };
                    resolved = LoroValue::List(LoroListValue::from_iter(out));
                }
                Frame::Object {
                    iter,
                    out,
                    pending_key,
                } => {
                    let key = std::mem::take(pending_key);
                    out.push((key, resolved));
                    if let Some((next_key, next_val)) = iter.next() {
                        *pending_key = next_key.clone();
                        current = next_val;
                        break;
                    }
                    let Some(Frame::Object { out, .. }) = stack.pop() else {
                        unreachable!();
                    };
                    resolved = LoroValue::Map(LoroMapValue::from_iter(out));
                }
            }
        }
    }
}

fn new_detached_like(src: &Container) -> Result<Container, CrdtError> {
    match src {
        Container::Text(_) => Ok(Container::Text(LoroText::new())),
        Container::Map(_) => Ok(Container::Map(LoroMap::new())),
        Container::List(_) => Ok(Container::List(LoroList::new())),
        Container::MovableList(_) => Ok(Container::MovableList(LoroMovableList::new())),
        Container::Tree(_) => Ok(Container::Tree(LoroTree::new())),
        Container::Counter(_) => Ok(Container::Counter(LoroCounter::new())),
        Container::Unknown(_) => Err(CrdtError::Encode(LoroEncodeError::UnknownContainer)),
    }
}

fn copy_container(root_src: Container, root_dst: Container) -> Result<(), CrdtError> {
    let mut worklist = vec![(root_src, root_dst)];
    while let Some((src, dst)) = worklist.pop() {
        match (src, dst) {
            (Container::Text(s), Container::Text(d)) => copy_text(&s, &d)?,
            (Container::Map(s), Container::Map(d)) => copy_map(&s, &d, &mut worklist)?,
            (Container::List(s), Container::List(d)) => copy_list(&s, &d, &mut worklist)?,
            (Container::MovableList(s), Container::MovableList(d)) => {
                copy_movable_list(&s, &d, &mut worklist)?
            }
            (Container::Tree(s), Container::Tree(d)) => copy_tree(&s, &d, &mut worklist)?,
            (Container::Counter(s), Container::Counter(d)) => {
                let v = s.get_value();
                if v != 0.0 {
                    d.increment(v)?;
                }
            }
            _ => return Err(CrdtError::Encode(LoroEncodeError::UnknownContainer)),
        }
    }
    Ok(())
}

fn copy_text(src: &LoroText, dst: &LoroText) -> Result<(), CrdtError> {
    let delta = src.to_delta();
    if !delta.is_empty() {
        dst.apply_delta(&delta)?;
    }
    Ok(())
}

fn copy_map(
    src: &LoroMap,
    dst: &LoroMap,
    worklist: &mut Vec<(Container, Container)>,
) -> Result<(), CrdtError> {
    let mut keys: Vec<String> = src.keys().map(|k| k.to_string()).collect();
    keys.sort();
    let mut children = Vec::new();
    for key in keys {
        let Some(item) = src.get(&key) else {
            continue;
        };
        match item {
            ValueOrContainer::Value(v) => {
                dst.insert(&key, v)?;
            }
            ValueOrContainer::Container(child) => {
                let created = new_detached_like(&child)?;
                let attached = dst.insert_container(&key, created)?;
                children.push((child, attached));
            }
        }
    }
    for pair in children.into_iter().rev() {
        worklist.push(pair);
    }
    Ok(())
}

fn copy_list(
    src: &LoroList,
    dst: &LoroList,
    worklist: &mut Vec<(Container, Container)>,
) -> Result<(), CrdtError> {
    let mut children = Vec::new();
    for i in 0..src.len() {
        let Some(item) = src.get(i) else {
            continue;
        };
        match item {
            ValueOrContainer::Value(v) => {
                dst.push(v)?;
            }
            ValueOrContainer::Container(child) => {
                let created = new_detached_like(&child)?;
                let attached = dst.push_container(created)?;
                children.push((child, attached));
            }
        }
    }
    for pair in children.into_iter().rev() {
        worklist.push(pair);
    }
    Ok(())
}

fn copy_movable_list(
    src: &LoroMovableList,
    dst: &LoroMovableList,
    worklist: &mut Vec<(Container, Container)>,
) -> Result<(), CrdtError> {
    let mut children = Vec::new();
    for i in 0..src.len() {
        let Some(item) = src.get(i) else {
            continue;
        };
        match item {
            ValueOrContainer::Value(v) => {
                dst.push(v)?;
            }
            ValueOrContainer::Container(child) => {
                let created = new_detached_like(&child)?;
                let attached = dst.push_container(created)?;
                children.push((child, attached));
            }
        }
    }
    for pair in children.into_iter().rev() {
        worklist.push(pair);
    }
    Ok(())
}

fn copy_tree(
    src: &LoroTree,
    dst: &LoroTree,
    worklist: &mut Vec<(Container, Container)>,
) -> Result<(), CrdtError> {
    let use_fi = src.is_fractional_index_enabled();
    if use_fi {
        dst.enable_fractional_index(0);
    }
    let mut stack: Vec<(loro::TreeID, TreeParentId, usize)> = src
        .roots()
        .into_iter()
        .enumerate()
        .rev()
        .map(|(idx, id)| (id, TreeParentId::Root, idx))
        .collect();
    let mut meta_pairs = Vec::new();
    while let Some((src_id, dst_parent, idx)) = stack.pop() {
        let dst_id = if use_fi {
            dst.create_at(dst_parent, idx)?
        } else {
            dst.create(dst_parent)?
        };
        let src_meta = src.get_meta(src_id)?;
        if !src_meta.is_empty() {
            let dst_meta = dst.get_meta(dst_id)?;
            meta_pairs.push((Container::Map(src_meta), Container::Map(dst_meta)));
        }
        if let Some(children) = src.children(src_id) {
            let parent_for_children = TreeParentId::Node(dst_id);
            for (c_idx, child_id) in children.into_iter().enumerate().rev() {
                stack.push((child_id, parent_for_children, c_idx));
            }
        }
    }
    for pair in meta_pairs.into_iter().rev() {
        worklist.push(pair);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn permutation_convergence_and_out_of_order_delivery() {
        let mut base = CrdtDoc::with_peer_id(1).unwrap();
        base.edit_text_insert(0, "ab").unwrap();
        base.list_insert(0, json!(1)).unwrap();
        let snap0 = base.export_snapshot().unwrap();

        let mut d1 = CrdtDoc::from_snapshot(&snap0).unwrap();
        d1.set_peer_id(11).unwrap();
        let mut d2 = CrdtDoc::from_snapshot(&snap0).unwrap();
        d2.set_peer_id(22).unwrap();
        let mut d3 = CrdtDoc::from_snapshot(&snap0).unwrap();
        d3.set_peer_id(33).unwrap();

        let delta1 = [
            d1.edit_text_insert(1, "X").unwrap(),
            d1.set_map("k", json!({"nested": "from-1", "count": 1}))
                .unwrap(),
            d1.list_insert(1, json!("L1")).unwrap(),
        ];
        let delta2 = [
            d2.edit_text_insert(1, "Y").unwrap(),
            d2.edit_text_delete(0, 1).unwrap(),
            d2.set_map("k", json!({"nested": "from-2"})).unwrap(),
        ];
        let delta3 = [
            d3.edit_text_insert(2, "Z").unwrap(),
            d3.list_insert(0, json!(true)).unwrap(),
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
                    let st = peer.apply_update(bytes).unwrap();
                    assert!(st.pending.is_none());
                }
            }
            assert!(!peer.has_pending_updates().unwrap());
            final_states.push((peer.text(), peer.map_json(), peer.list_json()));
        }
        for window in final_states.windows(2) {
            assert_eq!(window[0], window[1]);
        }

        // Reverse-order chunks within a peer also converge once ancestor arrives.
        let mut out_of_order = CrdtDoc::from_snapshot(&snap0).unwrap();
        let mut alice = CrdtDoc::from_snapshot(&snap0).unwrap();
        alice.set_peer_id(44).unwrap();
        let first = alice.edit_text_insert(2, "M").unwrap();
        let second = alice.edit_text_insert(3, "N").unwrap();
        let status_pending = out_of_order.apply_update(&second).unwrap();
        assert!(status_pending.pending.is_some());
        assert!(out_of_order.has_pending_updates().unwrap());
        let status_done = out_of_order.apply_update(&first).unwrap();
        assert!(status_done.pending.is_none());
        assert!(!out_of_order.has_pending_updates().unwrap());
        assert_eq!(out_of_order.text(), alice.text());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn clean_snapshot_strips_deleted_content_history_and_peer_ids_even_after_concurrent_merges() {
        let mut doc_a = CrdtDoc::with_peer_id(0xDEAD_BEEF_CAFE_0001).unwrap();
        doc_a
            .edit_text_insert(0, "public SECRET_TOKEN end")
            .unwrap();
        doc_a.edit_text_delete(7, 13).unwrap();
        doc_a.set_map("leak_key", json!("TOP_SECRET")).unwrap();
        doc_a.delete_map("leak_key").unwrap();
        doc_a.list_insert(0, json!("HIDDEN_ITEM")).unwrap();
        doc_a.list_delete(0, 1).unwrap();

        // Concurrent peer with multi-head frontiers & rich-text/tree content.
        let mut doc_b = CrdtDoc::with_peer_id(0xDEAD_BEEF_CAFE_0002).unwrap();
        doc_b.set_map("visible", json!("safe")).unwrap();
        let secret_tree = doc_b.inner().get_tree("outline");
        let n_keep = secret_tree.create(None).unwrap();
        secret_tree
            .get_meta(n_keep)
            .unwrap()
            .insert("label", "keep-node")
            .unwrap();
        let n_drop = secret_tree.create(None).unwrap();
        secret_tree
            .get_meta(n_drop)
            .unwrap()
            .insert("secret_meta", "SECRET_TREE_NODE")
            .unwrap();
        secret_tree.delete(n_drop).unwrap();
        doc_b.inner().commit();

        doc_a.merge(&doc_b).unwrap();
        assert_eq!(doc_a.text(), "public end");

        let clean_bytes = doc_a.export_clean_snapshot().unwrap();
        for leaked in [
            b"SECRET_TOKEN".as_slice(),
            b"TOP_SECRET",
            b"leak_key",
            b"HIDDEN_ITEM",
            b"SECRET_TREE_NODE",
            b"secret_meta",
        ] {
            assert!(
                !clean_bytes.windows(leaked.len()).any(|w| w == leaked),
                "clean snapshot leaked deleted plaintext/key"
            );
        }

        let restored = CrdtDoc::from_snapshot(&clean_bytes).unwrap();
        assert_eq!(restored.text(), "public end");
        assert_eq!(restored.map_json().get("leak_key"), None);
        assert_eq!(restored.map_json().get("visible"), Some(&json!("safe")));
        assert!(restored.list_json().is_empty());

        let restored_vv = restored.version_vector();
        assert_eq!(restored_vv.get(&0xDEAD_BEEF_CAFE_0001), None);
        assert_eq!(restored_vv.get(&0xDEAD_BEEF_CAFE_0002), None);

        let restored_tree = restored.inner().get_tree("outline");
        let roots = restored_tree.roots();
        assert_eq!(roots.len(), 1);
        assert_eq!(
            restored_tree
                .get_meta(roots[0])
                .unwrap()
                .get("label")
                .unwrap()
                .into_value()
                .unwrap()
                .into_string()
                .unwrap()
                .as_str(),
            "keep-node"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn loro_native_shallow_snapshot_compacts_history_and_merges_future_edits() {
        let mut doc = CrdtDoc::with_peer_id(77).unwrap();
        doc.edit_text_insert(0, "OLD_SECRET hello").unwrap();
        doc.edit_text_delete(0, 11).unwrap();
        assert_eq!(doc.text(), "hello");

        let cutoff = doc.frontiers();
        let shallow = doc.export_shallow_snapshot(&cutoff).unwrap();
        assert!(
            !shallow
                .windows(b"OLD_SECRET".len())
                .any(|w| w == b"OLD_SECRET")
        );

        let mut peer = CrdtDoc::from_snapshot(&shallow).unwrap();
        peer.set_peer_id(88).unwrap();
        assert!(peer.is_shallow());
        assert_eq!(peer.text(), "hello");

        let next_delta = doc.edit_text_insert(5, " world").unwrap();
        peer.apply_update(&next_delta).unwrap();
        assert_eq!(peer.text(), "hello world");
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn corrupt_truncated_trailing_and_conflicting_updates_isolate_faults_without_mutating_doc() {
        let mut doc = CrdtDoc::with_peer_id(5).unwrap();
        doc.edit_text_insert(0, "ok").unwrap();
        let snap_before = doc.export_snapshot().unwrap();
        let text_before = doc.text();
        let vv_before = doc.version_vector();

        assert!(doc.apply_update(&[]).is_err());
        for end in 0..snap_before.len() {
            assert!(doc.apply_update(&snap_before[..end]).is_err());
            assert_eq!(doc.text(), text_before);
            assert_eq!(doc.version_vector(), vv_before);
        }

        let mut bad_magic = snap_before.clone();
        bad_magic[0] ^= 0xff;
        assert!(doc.apply_update(&bad_magic).is_err());
        assert_eq!(doc.version_vector(), vv_before);

        // Trailing garbage after Loro snapshot must also fail cleanly.
        let mut trailing = snap_before.clone();
        trailing.push(0x42);
        let trailing_res = doc.apply_update(&trailing);
        assert!(trailing_res.is_err());
        assert_eq!(doc.version_vector(), vv_before);

        // Conflicting op id reused by same peer ID must reject with UsedOpID without mutation.
        let mut evil = CrdtDoc::with_peer_id(5).unwrap();
        evil.edit_text_insert(0, "evil").unwrap();
        let evil_update = evil.export_snapshot().unwrap();
        let err = doc.apply_update(&evil_update).unwrap_err();
        assert!(
            matches!(err, CrdtError::Loro(LoroError::UsedOpID { .. })),
            "expected UsedOpID, got {err:?}"
        );
        assert_eq!(doc.text(), text_before);
        assert_eq!(doc.version_vector(), vv_before);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn rich_text_nested_containers_and_movable_list_via_inner_loro() {
        let doc = CrdtDoc::with_peer_id(101).unwrap();
        let inner = doc.inner();
        let mut styles = loro::StyleConfigMap::new();
        styles.insert(
            "bold".into(),
            StyleConfig {
                expand: ExpandType::After,
            },
        );
        inner.config_text_style(styles);

        let rt = inner.get_text("article");
        rt.insert(0, "Hello Loro").unwrap();
        rt.mark(0..5, "bold", true).unwrap();

        let board = inner.get_map("board");
        let card = board.insert_container("card-1", LoroMap::new()).unwrap();
        card.insert("title", "Drag me").unwrap();
        let checklist = card
            .insert_container("items", LoroMovableList::new())
            .unwrap();
        checklist.push("one").unwrap();
        checklist.push("two").unwrap();
        checklist.mov(1, 0).unwrap();

        let score = inner.get_counter("score");
        score.increment(42.0).unwrap();
        inner.commit();

        let snap = doc.export_snapshot().unwrap();
        let restored = CrdtDoc::from_snapshot(&snap).unwrap();
        assert_eq!(restored.deep_value_json(), doc.deep_value_json());

        let clean = doc.export_clean_snapshot().unwrap();
        let clean_doc = CrdtDoc::from_snapshot(&clean).unwrap();
        assert_eq!(clean_doc.deep_value_json(), doc.deep_value_json());
        let clean_delta = clean_doc.inner().get_text("article").to_delta();
        assert_eq!(clean_delta.len(), 2);
        match &clean_delta[0] {
            loro::TextDelta::Insert { insert, attributes } => {
                assert_eq!(insert, "Hello");
                assert_eq!(attributes.as_ref().unwrap().get("bold"), Some(&true.into()));
            }
            other => panic!("unexpected delta {other:?}"),
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn deeply_nested_json_and_containers_roundtrip_without_stack_overflow() {
        const DEPTH: usize = 500;

        // 1. 500-level nested JSON (alternating objects and arrays) via iterative json_to_loro_value.
        let mut nested_json = json!("leaf");
        for level in (0..DEPTH).rev() {
            if level % 2 == 0 {
                let mut obj = JsonMap::new();
                obj.insert(format!("k{level}"), nested_json);
                nested_json = JsonValue::Object(obj);
            } else {
                nested_json = JsonValue::Array(vec![nested_json]);
            }
        }
        let mut json_doc = CrdtDoc::with_peer_id(201).unwrap();
        json_doc.set_map("deep_json", nested_json.clone()).unwrap();
        assert_eq!(json_doc.map_json().get("deep_json"), Some(&nested_json));

        // 2. 500-level nested LoroMap containers copied iteratively by export_clean_snapshot.
        let container_doc = CrdtDoc::with_peer_id(202).unwrap();
        let mut cursor = container_doc.inner().get_map("deep_map");
        for level in 0..DEPTH {
            cursor = cursor
                .insert_container(&format!("m{level}"), LoroMap::new())
                .unwrap();
        }
        cursor.insert("leaf", "ok").unwrap();
        container_doc.inner().commit();

        let clean = container_doc.export_clean_snapshot().unwrap();
        let clean_doc = CrdtDoc::from_snapshot(&clean).unwrap();
        let mut check = clean_doc.inner().get_map("deep_map");
        for level in 0..DEPTH {
            match check.get(&format!("m{level}")) {
                Some(ValueOrContainer::Container(Container::Map(next))) => check = next,
                other => panic!("missing nested map at depth {level}: {other:?}"),
            }
        }
        match check.get("leaf") {
            Some(ValueOrContainer::Value(LoroValue::String(s))) => assert_eq!(&*s, "ok"),
            other => panic!("unexpected leaf value: {other:?}"),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod proptest_crdt_adversarial {
        use proptest::prelude::*;

        use super::*;

        #[derive(Clone, Debug)]
        enum RandOp {
            InsertText(usize, String),
            DeleteText(usize, usize),
            SetMap(String, i64),
            DeleteMap(String),
        }

        fn rand_op_strategy() -> impl Strategy<Value = RandOp> {
            prop_oneof![
                (0_usize..16, "[a-z0-9_]{1,8}").prop_map(|(p, s)| RandOp::InsertText(p, s)),
                (0_usize..16, 1_usize..4).prop_map(|(p, l)| RandOp::DeleteText(p, l)),
                ("[a-e]", -1000_i64..1000).prop_map(|(k, v)| RandOp::SetMap(k, v)),
                "[a-e]".prop_map(RandOp::DeleteMap),
            ]
        }

        fn apply_rand_op(doc: &mut CrdtDoc, op: &RandOp) {
            match op {
                RandOp::InsertText(pos, text) => {
                    let len = doc.text().chars().count();
                    let clamped = if len == 0 { 0 } else { *pos % (len + 1) };
                    let _ = doc.apply_edit(DocEdit::TextInsert {
                        pos: clamped,
                        text: text.clone(),
                    });
                }
                RandOp::DeleteText(pos, del_len) => {
                    let len = doc.text().chars().count();
                    if len > 0 {
                        let start = *pos % len;
                        let actual = (*del_len).min(len - start);
                        if actual > 0 {
                            let _ = doc.apply_edit(DocEdit::TextDelete {
                                pos: start,
                                len: actual,
                            });
                        }
                    }
                }
                RandOp::SetMap(k, v) => {
                    let _ = doc.apply_edit(DocEdit::MapSet {
                        key: k.clone(),
                        value: json!(*v),
                    });
                }
                RandOp::DeleteMap(k) => {
                    let _ = doc.apply_edit(DocEdit::MapDelete { key: k.clone() });
                }
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]

            #[test]
            fn proptest_loro_never_panics_on_arbitrary_malformed_snapshots_or_updates(
                raw in proptest::collection::vec(any::<u8>(), 0..512)
            ) {
                if let Ok(mut doc) = CrdtDoc::from_snapshot(&raw) {
                    let _ = doc.export_snapshot();
                    let _ = doc.export_clean_snapshot();
                    let _ = doc.to_json_summary();
                    let _ = doc.apply_update(&raw);
                }
                let mut empty = CrdtDoc::new();
                let _ = empty.apply_update(&raw);
            }

            #[test]
            fn proptest_three_replicas_converge_under_arbitrary_concurrent_edits_and_reordered_delivery(
                ops_a in proptest::collection::vec(rand_op_strategy(), 1..12),
                ops_b in proptest::collection::vec(rand_op_strategy(), 1..12),
                ops_c in proptest::collection::vec(rand_op_strategy(), 1..12),
                order in any::<[u8; 3]>(),
            ) {
                let mut a = CrdtDoc::with_peer_id(1).unwrap();
                let mut b = CrdtDoc::with_peer_id(2).unwrap();
                let mut c = CrdtDoc::with_peer_id(3).unwrap();

                let mut deltas = Vec::new();
                for op in &ops_a {
                    let vv = a.version_vector();
                    apply_rand_op(&mut a, op);
                    deltas.push(a.export_delta_since(&vv).unwrap());
                }
                for op in &ops_b {
                    let vv = b.version_vector();
                    apply_rand_op(&mut b, op);
                    deltas.push(b.export_delta_since(&vv).unwrap());
                }
                for op in &ops_c {
                    let vv = c.version_vector();
                    apply_rand_op(&mut c, op);
                    deltas.push(c.export_delta_since(&vv).unwrap());
                }

                // Deliver deltas in 3 distinct deterministic permutations + duplicate replays.
                let deliver = |doc: &mut CrdtDoc, seed: u8| {
                    let n = deltas.len();
                    if n == 0 {
                        return;
                    }
                    let stride = (usize::from(seed) * 2 + 1) % n.max(1);
                    let stride = if stride == 0 { 1 } else { stride };
                    for pass in 0..2 {
                        for i in 0..n {
                            let idx = (i * stride + pass) % n;
                            doc.apply_update(&deltas[idx]).unwrap();
                        }
                    }
                    // Full snapshot catch-up for any stride not coprime with n.
                    for d in &deltas {
                        doc.apply_update(d).unwrap();
                    }
                };
                deliver(&mut a, order[0]);
                deliver(&mut b, order[1]);
                deliver(&mut c, order[2]);

                prop_assert_eq!(a.text(), b.text());
                prop_assert_eq!(b.text(), c.text());
                prop_assert_eq!(a.map_json(), b.map_json());
                prop_assert_eq!(b.map_json(), c.map_json());
            }

            #[test]
            fn proptest_clean_and_shallow_snapshots_never_leak_deleted_secret_markers(
                secret in "[A-Z]{10,16}",
                public_tail in "[a-z0-9]{4,16}",
            ) {
                let mut doc = CrdtDoc::with_peer_id(77).unwrap();
                doc.apply_edit(DocEdit::TextInsert {
                    pos: 0,
                    text: secret.clone(),
                }).unwrap();
                doc.apply_edit(DocEdit::TextInsert {
                    pos: secret.len(),
                    text: public_tail.clone(),
                }).unwrap();
                doc.apply_edit(DocEdit::TextDelete {
                    pos: 0,
                    len: secret.len(),
                }).unwrap();

                let clean = doc.export_clean_snapshot().unwrap();
                prop_assert!(
                    !clean.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "deleted secret leaked into clean snapshot"
                );
                let reopened = CrdtDoc::from_snapshot(&clean).unwrap();
                prop_assert_eq!(reopened.text(), public_tail);

                let frontiers = doc.frontiers();
                let shallow = doc.export_shallow_snapshot(&frontiers).unwrap();
                prop_assert!(
                    !shallow.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "deleted secret leaked into shallow snapshot"
                );
            }
        }
    }
}
