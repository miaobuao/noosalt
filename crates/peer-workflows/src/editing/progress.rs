use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{
    CanonicalSet, FileImportId, LocalRecordId, ObjectId, ResourceRef, RetentionRootId,
};
use replica_kernel::Subject;
use replica_kernel::objects::{
    EditBuildCheckpoint, MAX_CHUNK_BYTES, ManifestDescriptor, RangeReadCheckpoint,
};
use replica_kernel::repository::Repository;
use replica_kernel::retention::{ProtectionReason, ProtectionRoot};
use zeroize::{Zeroize, Zeroizing};

use super::FileEditStatus;
use crate::store::EncryptedStore;
use crate::{FileImportOrigin, IntentError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EditBinding {
    pub subject: Subject,
    pub status: FileEditStatus,
    pub source: ObjectId,
    pub input: ObjectId,
}

impl EditBinding {
    pub fn consistent(&self) -> bool {
        let status = self.status;
        matches!(status.origin, FileImportOrigin::ByteRange { start, end, .. } if start <= end)
            && status.consumed_input <= status.input_length
            && status.pieces < status.revision.get()
            && (status.root.is_none() || status.consumed_input == status.input_length)
    }

    pub fn protection(&self) -> ProtectionRoot {
        ProtectionRoot {
            id: RetentionRootId::for_file_edit(
                self.subject.user,
                self.subject.device,
                self.status.id,
            ),
            reason: ProtectionReason::UnfinishedOperation,
            objects: CanonicalSet::new(vec![self.source, self.input]),
        }
    }
}

impl WireValue for EditBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(13);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        let status = self.status;
        status.id.encode(encoder);
        status.target.encode(encoder);
        status.origin.encode(encoder);
        encoder.unsigned(status.input_length);
        encoder.unsigned(status.consumed_input);
        encoder.unsigned(status.incorporated);
        encoder.unsigned(status.pieces);
        if let Some(root) = status.root {
            root.encode(encoder);
        } else {
            encoder.null();
        }
        status.revision.encode(encoder);
        self.source.encode(encoder);
        self.input.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(13)?;
        SchemaVersion::decode(decoder)?;
        let binding = Self {
            subject: Subject::decode(decoder)?,
            status: FileEditStatus {
                id: FileImportId::decode(decoder)?,
                target: ResourceRef::decode(decoder)?,
                origin: FileImportOrigin::decode(decoder)?,
                input_length: decoder.unsigned()?,
                consumed_input: decoder.unsigned()?,
                incorporated: decoder.unsigned()?,
                pieces: decoder.unsigned()?,
                root: decoder.optional()?,
                revision: RecordRevision::decode(decoder)?,
            },
            source: ObjectId::decode(decoder)?,
            input: ObjectId::decode(decoder)?,
        };
        if !binding.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(binding)
    }
}

pub(crate) struct PendingInput {
    bytes: Zeroizing<Vec<u8>>,
    consumed: usize,
}

impl PendingInput {
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes, consumed: 0 }
    }

    pub fn remaining(&self) -> &[u8] {
        &self.bytes[self.consumed..]
    }

    pub fn consume(&mut self, count: usize) {
        self.bytes[self.consumed..self.consumed + count].zeroize();
        self.consumed += count;
    }
}

impl WireValue for PendingInput {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(self.remaining());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let bytes = decoder.bytes()?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_CHUNK_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self::new(Zeroizing::new(bytes.to_vec())))
    }
}

/// Authenticated local workflow data, not a deserialized read capability. The
/// sole K_index copy stays in its existing FileImport record, not this record.
pub(crate) struct FileEdit {
    pub binding: EditBinding,
    pub editor: EditBuildCheckpoint,
    pub input: RangeReadCheckpoint,
    pub pending: Option<PendingInput>,
}

pub(crate) fn same_root(a: &ManifestDescriptor, b: &ManifestDescriptor) -> bool {
    a.binding() == b.binding()
        && a.height() == b.height()
        && a.content_length() == b.content_length()
        && a.key().expose_secret() == b.key().expose_secret()
}

impl FileEdit {
    pub fn record_key(
        store: &EncryptedStore<impl Repository>,
        subject: Subject,
        id: FileImportId,
    ) -> Result<LocalRecordId, IntentError> {
        let mut locator = Encoder::default();
        locator.array(3);
        SchemaVersion.encode(&mut locator);
        subject.encode(&mut locator);
        id.encode(&mut locator);
        store.record_key(LocalRecordPurpose::FileEdit, &locator.into_bytes())
    }

    pub fn refresh(&mut self) {
        let status = &mut self.binding.status;
        status.consumed_input = self.editor.replacement_length();
        status.incorporated = self.editor.processed_length();
        status.root = self.editor.root().map(|root| root.binding().object_id);
    }

    pub fn consistent(&self) -> bool {
        let status = self.binding.status;
        let pending = self
            .pending
            .as_ref()
            .map_or(0, |p| p.remaining().len() as u64);
        self.binding.consistent()
            && status.origin.range() == Some(self.editor.range())
            && self.editor.source().binding().domain_id == status.target.domain
            && self.editor.source().binding().object_id == self.binding.source
            && self.input.source().binding().domain_id == status.target.domain
            && self.input.source().binding().object_id == self.binding.input
            && self.input.source().content_length() == status.input_length
            && self.input.range() == (0..status.input_length)
            && status.consumed_input.checked_add(pending) == Some(self.input.position())
            && self
                .pending
                .as_ref()
                .is_none_or(|p| (1..=MAX_CHUNK_BYTES).contains(&(p.remaining().len() as u64)))
            && status.consumed_input == self.editor.replacement_length()
            && status.incorporated == self.editor.processed_length()
            && status.root == self.editor.root().map(|root| root.binding().object_id)
            && (!self.editor.is_input_finished()
                || (pending == 0 && status.consumed_input == status.input_length))
    }
}

impl WireValue for FileEdit {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.binding.encode(encoder);
        self.editor.encode(encoder);
        self.input.encode(encoder);
        if let Some(pending) = &self.pending {
            pending.encode(encoder);
        } else {
            encoder.null();
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let edit = Self {
            binding: EditBinding::decode(decoder)?,
            editor: EditBuildCheckpoint::decode(decoder)?,
            input: RangeReadCheckpoint::decode(decoder)?,
            pending: decoder.optional()?,
        };
        if !edit.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(edit)
    }
}

#[cfg(test)]
mod tests;
