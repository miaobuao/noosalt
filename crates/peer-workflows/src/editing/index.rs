use std::collections::BTreeMap;

use protocol_types::FileImportId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::local::RecordRevision;
use replica_kernel::Subject;
use replica_kernel::objects::MAX_CHUNK_BYTES;

use super::EditBinding;
use crate::IntentError;

#[derive(Default)]
pub(crate) struct EditIndex {
    entries: BTreeMap<Subject, BTreeMap<FileImportId, EditBinding>>,
}

impl EditIndex {
    pub fn get(&self, subject: Subject, id: FileImportId) -> Option<&EditBinding> {
        self.entries.get(&subject)?.get(&id)
    }

    pub fn validate(&self, binding: &EditBinding) -> Result<(), IntentError> {
        if !binding.consistent() {
            return Err(IntentError::InvalidFileEdit);
        }
        let new = &binding.status;
        let Some(previous) = self.get(binding.subject, new.id) else {
            return if new.revision == RecordRevision::FIRST
                && new.consumed_input == 0
                && new.incorporated == 0
                && new.pieces == 0
                && new.root.is_none()
            {
                Ok(())
            } else {
                Err(IntentError::InvalidFileEdit)
            };
        };
        let old = &previous.status;
        if old.root.is_some()
            || old.revision.next() != Some(new.revision)
            || old.target != new.target
            || old.origin != new.origin
            || old.input_length != new.input_length
            || previous.source != binding.source
            || previous.input != binding.input
            || new.consumed_input < old.consumed_input
            || new.consumed_input - old.consumed_input > MAX_CHUNK_BYTES
            || new.incorporated < old.incorporated
            || new.incorporated - old.incorporated > MAX_CHUNK_BYTES
            || if new.pieces == old.pieces {
                new.incorporated != old.incorporated
            } else {
                old.pieces.checked_add(1) != Some(new.pieces)
                    || new.consumed_input != old.consumed_input
            }
        {
            return Err(IntentError::InvalidFileEdit);
        }
        Ok(())
    }

    pub fn record(&mut self, binding: EditBinding) {
        self.entries
            .entry(binding.subject)
            .or_default()
            .insert(binding.status.id, binding);
    }

    pub fn ids(&self, subject: Subject) -> impl Iterator<Item = FileImportId> + '_ {
        self.entries
            .get(&subject)
            .into_iter()
            .flat_map(|entries| entries.keys().copied())
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        let total: usize = self.entries.values().map(BTreeMap::len).sum();
        encoder.array(total as u64);
        for entries in self.entries.values() {
            for binding in entries.values() {
                binding.encode(encoder);
            }
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let count = decoder.array_len()?;
        let mut index = Self::default();
        for _ in 0..count {
            let binding = EditBinding::decode(decoder)?;
            if index.get(binding.subject, binding.status.id).is_some() {
                return Err(DecodeError::InvalidValue);
            }
            index.record(binding);
        }
        Ok(index)
    }
}
