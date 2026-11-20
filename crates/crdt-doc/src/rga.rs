use std::collections::{BTreeMap, BTreeSet};

use crate::CrdtError;
use crate::id::OpId;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RgaNode<T> {
    pub id: OpId,
    pub after: Option<OpId>,
    pub value: T,
    pub deleted: bool,
}

/// Shared causal Replicated Growable Array backing both text and lists.
/// Sibling conflicts at the same `after` origin are resolved deterministically by
/// descending `OpId` while preserving subtree contiguity across arbitrary
/// delivery permutations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RgaSeq<T> {
    nodes: Vec<RgaNode<T>>,
    positions: BTreeMap<OpId, usize>,
}

impl<T> Default for RgaSeq<T> {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            positions: BTreeMap::new(),
        }
    }
}

impl<T: Clone> RgaSeq<T> {
    pub(crate) fn contains(&self, id: OpId) -> bool {
        self.positions.contains_key(&id)
    }

    pub(crate) fn apply_insert(
        &mut self,
        id: OpId,
        after: Option<OpId>,
        value: T,
    ) -> Result<bool, CrdtError> {
        if self.positions.contains_key(&id) {
            return Ok(false);
        }
        let start = match after {
            None => 0,
            Some(origin) => {
                let idx = *self
                    .positions
                    .get(&origin)
                    .ok_or(CrdtError::MissingOrigin(origin))?;
                idx + 1
            }
        };

        let mut pos = start;
        let mut skipped: BTreeSet<OpId> = BTreeSet::new();
        while pos < self.nodes.len() {
            let candidate = &self.nodes[pos];
            if candidate.after == after {
                if candidate.id > id {
                    skipped.insert(candidate.id);
                    pos += 1;
                    continue;
                }
                break;
            }
            if let Some(parent) = candidate.after
                && skipped.contains(&parent)
            {
                skipped.insert(candidate.id);
                pos += 1;
                continue;
            }
            break;
        }

        self.nodes.insert(
            pos,
            RgaNode {
                id,
                after,
                value,
                deleted: false,
            },
        );
        for node_idx in pos..self.nodes.len() {
            self.positions.insert(self.nodes[node_idx].id, node_idx);
        }
        Ok(true)
    }

    pub(crate) fn apply_delete(&mut self, target: OpId) -> Result<bool, CrdtError> {
        let idx = *self
            .positions
            .get(&target)
            .ok_or(CrdtError::MissingTarget(target))?;
        if self.nodes[idx].deleted {
            return Ok(false);
        }
        self.nodes[idx].deleted = true;
        Ok(true)
    }

    pub(crate) fn visible_len(&self) -> usize {
        self.nodes.iter().filter(|n| !n.deleted).count()
    }

    pub(crate) fn visible_iter(&self) -> impl Iterator<Item = &T> {
        self.nodes.iter().filter(|n| !n.deleted).map(|n| &n.value)
    }

    pub(crate) fn visible_nodes(&self) -> impl Iterator<Item = &RgaNode<T>> {
        self.nodes.iter().filter(|n| !n.deleted)
    }

    pub(crate) fn origin_for_insert_at(
        &self,
        visible_idx: usize,
    ) -> Result<Option<OpId>, CrdtError> {
        if visible_idx == 0 {
            return Ok(None);
        }
        self.visible_nodes()
            .nth(visible_idx - 1)
            .map(|node| Some(node.id))
            .ok_or(CrdtError::OutOfBounds)
    }

    pub(crate) fn target_ids_for_delete(
        &self,
        visible_start: usize,
        count: usize,
    ) -> Result<Vec<OpId>, CrdtError> {
        let visible_total = self.visible_len();
        let end = visible_start
            .checked_add(count)
            .ok_or(CrdtError::OutOfBounds)?;
        if end > visible_total {
            return Err(CrdtError::OutOfBounds);
        }
        Ok(self
            .visible_nodes()
            .skip(visible_start)
            .take(count)
            .map(|node| node.id)
            .collect())
    }
}
