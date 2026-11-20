use crate::CrdtError;
use crate::id::OpId;
use crate::rga::RgaSeq;

/// Causal RGA collaborative UTF-8 text container.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RgaText {
    seq: RgaSeq<char>,
}

impl RgaText {
    pub fn len_chars(&self) -> usize {
        self.seq.visible_len()
    }

    pub fn is_empty(&self) -> bool {
        self.len_chars() == 0
    }

    pub fn contains_id(&self, id: OpId) -> bool {
        self.seq.contains(id)
    }

    pub fn origin_for_insert_at(&self, char_idx: usize) -> Result<Option<OpId>, CrdtError> {
        self.seq.origin_for_insert_at(char_idx)
    }

    pub fn targets_for_delete(
        &self,
        start_char: usize,
        count: usize,
    ) -> Result<Vec<OpId>, CrdtError> {
        self.seq.target_ids_for_delete(start_char, count)
    }

    pub fn apply_insert(
        &mut self,
        id: OpId,
        after: Option<OpId>,
        ch: char,
    ) -> Result<bool, CrdtError> {
        self.seq.apply_insert(id, after, ch)
    }

    pub fn apply_delete(&mut self, target: OpId) -> Result<bool, CrdtError> {
        self.seq.apply_delete(target)
    }

    pub fn visible_chars(&self) -> impl Iterator<Item = char> + '_ {
        self.seq.visible_iter().copied()
    }
}

impl std::fmt::Display for RgaText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for ch in self.visible_chars() {
            f.write_str(ch.encode_utf8(&mut [0_u8; 4]))?;
        }
        Ok(())
    }
}
