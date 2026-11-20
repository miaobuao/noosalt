use crate::CrdtError;
use crate::id::OpId;
use crate::rga::RgaSeq;
use crate::value::CrdtValue;

/// Causal RGA ordered list container over [`CrdtValue`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RgaList {
    seq: RgaSeq<CrdtValue>,
}

impl RgaList {
    pub fn len(&self) -> usize {
        self.seq.visible_len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains_id(&self, id: OpId) -> bool {
        self.seq.contains(id)
    }

    pub fn origin_for_insert_at(&self, index: usize) -> Result<Option<OpId>, CrdtError> {
        self.seq.origin_for_insert_at(index)
    }

    pub fn targets_for_delete(&self, start: usize, count: usize) -> Result<Vec<OpId>, CrdtError> {
        self.seq.target_ids_for_delete(start, count)
    }

    pub fn apply_insert(
        &mut self,
        id: OpId,
        after: Option<OpId>,
        value: CrdtValue,
    ) -> Result<bool, CrdtError> {
        self.seq.apply_insert(id, after, value)
    }

    pub fn apply_delete(&mut self, target: OpId) -> Result<bool, CrdtError> {
        self.seq.apply_delete(target)
    }

    pub fn items(&self) -> Vec<CrdtValue> {
        self.seq.visible_iter().cloned().collect()
    }
}
