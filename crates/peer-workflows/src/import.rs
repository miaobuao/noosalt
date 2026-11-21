use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::{ChunkFingerprint, DomainIndexKey};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{FileImportId, LocalRecordId, ObjectId, ResourceRef};
use replica_kernel::Subject;
use replica_kernel::objects::{
    ChunkingCheckpoint, FileChunker, MAX_CHUNK_BYTES, ManifestBuilder, ManifestDescriptor,
};
use replica_kernel::repository::Repository;

use crate::IntentError;
use crate::store::EncryptedStore;

mod origin;
#[cfg(test)]
mod tests;
pub use origin::FileImportOrigin;

/// Fixed private provenance, not permission to read or edit the target/base.
/// A byte range need not be available or qualified before preserving input.
pub struct FileImportInput<'a> {
    pub target: ResourceRef,
    pub origin: FileImportOrigin,
    pub index: &'a DomainIndexKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileImportPhase {
    Receiving,
    Closing,
    /// All input was incorporated into a constructed tree. This is neither
    /// a current availability proof nor a shared file-save or backup receipt.
    Constructed,
}

impl WireValue for FileImportPhase {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Receiving => 0,
            Self::Closing => 1,
            Self::Constructed => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Receiving),
            1 => Ok(Self::Closing),
            2 => Ok(Self::Constructed),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileImportStatus {
    pub id: FileImportId,
    pub target: ResourceRef,
    pub origin: FileImportOrigin,
    /// The acknowledged prefix, including any unprocessed private window.
    pub received: u64,
    pub incorporated: u64,
    pub pieces: u64,
    pub phase: FileImportPhase,
    pub ready: bool,
    pub root: Option<ObjectId>,
    pub revision: RecordRevision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileImportAppend {
    /// Only this prefix of the submitted slice crossed the durable barrier.
    pub accepted: usize,
    pub status: FileImportStatus,
}

/// Private construction context for further body validation, not a save proof.
/// For a range origin this root contains only replacement input; the original
/// interval has not been fetched, checked against its base or assembled.
pub struct FileImportResult {
    pub status: FileImportStatus,
    pub index: DomainIndexKey,
    pub root: ManifestDescriptor,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ImportBinding {
    pub subject: Subject,
    pub status: FileImportStatus,
}

impl ImportBinding {
    fn consistent(&self) -> bool {
        let status = &self.status;
        status.origin.consistent()
            && status.incorporated <= status.received
            && status.received - status.incorporated <= MAX_CHUNK_BYTES
            && status.pieces < status.revision.get()
            && match status.phase {
                FileImportPhase::Receiving => status.root.is_none(),
                FileImportPhase::Closing => status.root.is_none() && status.ready,
                FileImportPhase::Constructed => {
                    status.root.is_some()
                        && !status.ready
                        && status.incorporated == status.received
                        && status.pieces != 0
                }
            }
    }
}

impl WireValue for ImportBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(12);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        let status = &self.status;
        status.id.encode(encoder);
        status.target.encode(encoder);
        status.origin.encode(encoder);
        encoder.unsigned(status.received);
        encoder.unsigned(status.incorporated);
        encoder.unsigned(status.pieces);
        status.phase.encode(encoder);
        encoder.unsigned(u64::from(status.ready));
        if let Some(root) = status.root {
            root.encode(encoder);
        } else {
            encoder.null();
        }
        status.revision.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(12)?;
        SchemaVersion::decode(decoder)?;
        let binding = Self {
            subject: Subject::decode(decoder)?,
            status: FileImportStatus {
                id: FileImportId::decode(decoder)?,
                target: ResourceRef::decode(decoder)?,
                origin: FileImportOrigin::decode(decoder)?,
                received: decoder.unsigned()?,
                incorporated: decoder.unsigned()?,
                pieces: decoder.unsigned()?,
                phase: FileImportPhase::decode(decoder)?,
                ready: match decoder.unsigned()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::InvalidValue),
                },
                root: decoder.optional()?,
                revision: RecordRevision::decode(decoder)?,
            },
        };
        if !binding.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(binding)
    }
}

pub(crate) struct InputReceipt {
    pub offset: u64,
    pub length: u64,
    pub fingerprint: ChunkFingerprint,
}

impl WireValue for InputReceipt {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        encoder.unsigned(self.offset);
        encoder.unsigned(self.length);
        self.fingerprint.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        let receipt = Self {
            offset: decoder.unsigned()?,
            length: decoder.unsigned()?,
            fingerprint: ChunkFingerprint::decode(decoder)?,
        };
        if receipt.length == 0
            || receipt.length > MAX_CHUNK_BYTES
            || receipt.offset.checked_add(receipt.length).is_none()
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(receipt)
    }
}

/// Contains input plaintext, K_index and private tree DEKs. Never log, clone,
/// serialize as a fact, or place outside the encrypted local repository.
pub(crate) struct FileImport {
    pub binding: ImportBinding,
    pub index: DomainIndexKey,
    pub chunker: FileChunker,
    pub builder: ManifestBuilder,
    pub receipt: Option<InputReceipt>,
}

impl FileImport {
    pub fn new(subject: Subject, id: FileImportId, input: &FileImportInput<'_>) -> Self {
        Self {
            binding: ImportBinding {
                subject,
                status: FileImportStatus {
                    id,
                    target: input.target,
                    origin: input.origin.clone(),
                    received: 0,
                    incorporated: 0,
                    pieces: 0,
                    phase: FileImportPhase::Receiving,
                    ready: false,
                    root: None,
                    revision: RecordRevision::FIRST,
                },
            },
            index: DomainIndexKey::from_bytes(input.target.domain, *input.index.expose_secret()),
            chunker: FileChunker::new(input.index),
            builder: ManifestBuilder::new(input.target.domain),
            receipt: None,
        }
    }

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
        store.record_key(LocalRecordPurpose::FileImport, &locator.into_bytes())
    }

    pub fn refresh(&mut self) {
        let status = &mut self.binding.status;
        status.received = self.chunker.received_length();
        status.incorporated = self.builder.content_length();
        status.root = self.builder.root().map(|root| root.binding().object_id);
        status.ready =
            self.chunker.boundary().is_some() || self.builder.pending_manifest().is_some();
        status.phase = if status.root.is_some() {
            FileImportPhase::Constructed
        } else if self.chunker.is_input_finished() {
            FileImportPhase::Closing
        } else {
            FileImportPhase::Receiving
        };
    }

    pub fn consistent(&self) -> bool {
        let status = &self.binding.status;
        self.binding.consistent()
            && self.index.domain() == status.target.domain
            && self.chunker.matches_index(&self.index)
            && self.builder.domain() == status.target.domain
            && self.chunker.received_length() == status.received
            && self.chunker.processed_length() == status.incorporated
            && self.builder.content_length() == status.incorporated
            && self.builder.is_input_finished() == self.chunker.is_complete()
            && status.root == self.builder.root().map(|root| root.binding().object_id)
            && status.ready
                == (self.chunker.boundary().is_some() || self.builder.pending_manifest().is_some())
            && match status.phase {
                FileImportPhase::Receiving => !self.chunker.is_input_finished(),
                FileImportPhase::Closing | FileImportPhase::Constructed => {
                    self.chunker.is_input_finished()
                }
            }
            && match &self.receipt {
                None => status.received == 0,
                Some(receipt) => {
                    (1..=MAX_CHUNK_BYTES).contains(&receipt.length)
                        && receipt.offset.checked_add(receipt.length) == Some(status.received)
                }
            }
    }
}

impl WireValue for FileImport {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.binding.encode(encoder);
        encoder.bytes(self.index.expose_secret());
        self.chunker.checkpoint().encode(encoder);
        self.builder.encode(encoder);
        if let Some(receipt) = &self.receipt {
            receipt.encode(encoder);
        } else {
            encoder.null();
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let binding = ImportBinding::decode(decoder)?;
        let index =
            DomainIndexKey::from_bytes(binding.status.target.domain, decoder.fixed_bytes()?);
        let checkpoint = ChunkingCheckpoint::decode(decoder)?;
        let chunker =
            FileChunker::resume(checkpoint, &index).map_err(|_| DecodeError::InvalidValue)?;
        let import = Self {
            binding,
            index,
            chunker,
            builder: ManifestBuilder::decode(decoder)?,
            receipt: decoder.optional()?,
        };
        if !import.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(import)
    }
}

#[derive(Default)]
pub(crate) struct ImportIndex {
    entries: BTreeMap<Subject, BTreeMap<FileImportId, ImportBinding>>,
    pending: BTreeMap<Subject, BTreeSet<FileImportId>>,
}

impl ImportIndex {
    pub fn get(&self, subject: Subject, id: FileImportId) -> Option<&ImportBinding> {
        self.entries.get(&subject)?.get(&id)
    }

    pub fn validate(&self, binding: &ImportBinding) -> Result<(), IntentError> {
        let new = &binding.status;
        if !binding.consistent() {
            return Err(IntentError::InvalidFileImport);
        }
        let Some(previous) = self.get(binding.subject, new.id) else {
            return if new.revision == RecordRevision::FIRST
                && new.received == 0
                && new.incorporated == 0
                && new.pieces == 0
                && !new.ready
                && new.phase == FileImportPhase::Receiving
            {
                Ok(())
            } else {
                Err(IntentError::InvalidFileImport)
            };
        };
        let old = &previous.status;
        if new.target != old.target
            || new.origin != old.origin
            || old.revision.next() != Some(new.revision)
            || old.phase == FileImportPhase::Constructed
            || new.received < old.received
            || new.incorporated < old.incorporated
        {
            return Err(IntentError::InvalidFileImport);
        }
        let valid = if new.received > old.received {
            old.phase == FileImportPhase::Receiving
                && new.phase == FileImportPhase::Receiving
                && !old.ready
                && new.incorporated == old.incorporated
                && new.pieces == old.pieces
        } else if old.pieces.checked_add(1) == Some(new.pieces) {
            old.ready
                && new.incorporated - old.incorporated <= MAX_CHUNK_BYTES
                && match old.phase {
                    FileImportPhase::Receiving => new.phase == FileImportPhase::Receiving,
                    FileImportPhase::Closing => {
                        new.phase == FileImportPhase::Closing
                            || (new.phase == FileImportPhase::Constructed
                                && new.incorporated == old.incorporated)
                    }
                    FileImportPhase::Constructed => false,
                }
        } else {
            old.phase == FileImportPhase::Receiving
                && new.phase == FileImportPhase::Closing
                && new.incorporated == old.incorporated
                && new.pieces == old.pieces
        };
        if !valid {
            return Err(IntentError::InvalidFileImport);
        }
        Ok(())
    }

    pub fn record(&mut self, binding: ImportBinding) {
        let subject = binding.subject;
        let id = binding.status.id;
        let ready = binding.status.ready;
        self.entries.entry(subject).or_default().insert(id, binding);
        let pending = self.pending.entry(subject).or_default();
        if ready {
            pending.insert(id);
        } else {
            pending.remove(&id);
        }
    }

    pub fn ids(&self, subject: Subject) -> impl Iterator<Item = FileImportId> + '_ {
        self.entries
            .get(&subject)
            .into_iter()
            .flat_map(|imports| imports.keys().copied())
    }

    pub fn next_pending(&self, subject: Subject) -> Option<FileImportId> {
        self.pending.get(&subject)?.first().copied()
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
            let binding = ImportBinding::decode(decoder)?;
            if index.get(binding.subject, binding.status.id).is_some() {
                return Err(DecodeError::InvalidValue);
            }
            index.record(binding);
        }
        Ok(index)
    }
}
