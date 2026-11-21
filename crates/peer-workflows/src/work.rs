use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::{AeadOpenedPlaintext, ObjectBinding, ObjectKey, SealedObject, open_object};
use protocol_types::cipher::{CipherHeaderV1, CipherKind, CipherObjectV1};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{
    CanonicalSet, FileVersionId, LocalRecordId, ObjectId, ObjectWorkId, ResourceRef,
    RetentionRootId,
};
use replica_kernel::Subject;
use replica_kernel::objects::open_manifest;
use replica_kernel::repository::Repository;
use replica_kernel::retention::{ProtectionReason, ProtectionRoot};

use crate::IntentError;
use crate::editing::{EditBinding, EditIndex};
use crate::import::{ImportBinding, ImportIndex};
use crate::store::EncryptedStore;

mod body;
pub(crate) use body::WorkContent;
pub use body::{ChunkWorkInput, ChunkWorkPiece, ManifestWorkInput, ManifestWorkPiece};

/// Private ingestion, not a file-save intent or permission to read its base.
/// Payload bytes stay opaque, including not-yet-validated manifest plaintext.
pub struct ObjectWorkInput<'a> {
    pub target: ResourceRef,
    pub base: Option<FileVersionId>,
    pub kind: CipherKind,
    pub storage_children: CanonicalSet<ObjectId>,
    pub plaintext: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectWorkPhase {
    /// Ciphertext and its DEK are recoverable from the encrypted work record.
    Staged,
    /// The object crossed its namespace barrier; the encrypted record keeps its
    /// DEK and header, not a second permanent copy of the body. Recheck actual
    /// bytes before reading. Neither phase proves a complete file or backup.
    Published,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectWorkStatus {
    pub id: ObjectWorkId,
    pub target: ResourceRef,
    pub base: Option<FileVersionId>,
    pub object: ObjectId,
    pub plaintext_length: u64,
    pub phase: ObjectWorkPhase,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkBinding {
    pub subject: Subject,
    pub id: ObjectWorkId,
    pub target: ResourceRef,
    pub base: Option<FileVersionId>,
    pub object: ObjectId,
    pub length: u64,
}

impl WorkBinding {
    pub fn root(&self) -> ProtectionRoot {
        ProtectionRoot {
            id: RetentionRootId::for_object_work(self.subject.user, self.subject.device, self.id),
            reason: ProtectionReason::UnfinishedOperation,
            objects: CanonicalSet::new(vec![self.object]),
        }
    }

    pub fn status(&self, phase: ObjectWorkPhase) -> ObjectWorkStatus {
        ObjectWorkStatus {
            id: self.id,
            target: self.target,
            base: self.base,
            object: self.object,
            plaintext_length: self.length,
            phase,
        }
    }
}

impl WireValue for WorkBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.id.encode(encoder);
        self.target.encode(encoder);
        match self.base {
            Some(base) => base.encode(encoder),
            None => encoder.null(),
        }
        self.object.encode(encoder);
        encoder.unsigned(self.length);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            id: ObjectWorkId::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            base: decoder.optional()?,
            object: ObjectId::decode(decoder)?,
            length: decoder.unsigned()?,
        })
    }
}

pub(crate) enum WorkPayload {
    Staged(CipherObjectV1),
    Published(CipherHeaderV1),
}

impl WorkPayload {
    pub fn header(&self) -> &CipherHeaderV1 {
        match self {
            Self::Staged(object) => &object.header,
            Self::Published(header) => header,
        }
    }

    pub fn phase(&self) -> ObjectWorkPhase {
        match self {
            Self::Staged(_) => ObjectWorkPhase::Staged,
            Self::Published(_) => ObjectWorkPhase::Published,
        }
    }
}

/// Neither Debug nor Clone: encoding this record discloses a DEK and belongs
/// only inside EncryptedStore's zeroizing encryption buffer.
pub(crate) struct ObjectWork {
    pub binding: WorkBinding,
    pub payload: WorkPayload,
    pub key: ObjectKey,
    pub content: WorkContent,
}

impl ObjectWork {
    pub fn prepared(
        subject: Subject,
        id: ObjectWorkId,
        input: &ObjectWorkInput<'_>,
        sealed: SealedObject,
        content: WorkContent,
    ) -> Self {
        Self {
            binding: WorkBinding {
                subject,
                id,
                target: input.target,
                base: input.base,
                object: sealed.object.id(),
                length: sealed.object.header.plaintext_length,
            },
            payload: WorkPayload::Staged(sealed.object),
            key: sealed.key,
            content,
        }
    }

    pub fn object_binding(&self) -> ObjectBinding {
        ObjectBinding {
            object_id: self.binding.object,
            domain_id: self.binding.target.domain,
            kind: self.payload.header().kind,
            plaintext_length: self.binding.length,
        }
    }

    pub fn record_key(
        store: &EncryptedStore<impl Repository>,
        subject: Subject,
        id: ObjectWorkId,
    ) -> Result<LocalRecordId, IntentError> {
        let mut locator = Encoder::default();
        locator.array(3);
        SchemaVersion.encode(&mut locator);
        subject.encode(&mut locator);
        id.encode(&mut locator);
        store.record_key(LocalRecordPurpose::ObjectWork, &locator.into_bytes())
    }

    pub fn revision(&self) -> RecordRevision {
        match self.payload {
            WorkPayload::Staged(_) => RecordRevision::FIRST,
            WorkPayload::Published(_) => RecordRevision::FIRST.next().unwrap(),
        }
    }

    pub fn open(&self, object: &CipherObjectV1) -> Result<AeadOpenedPlaintext, IntentError> {
        if &object.header != self.payload.header() {
            return Err(IntentError::InvalidObjectWork);
        }
        let plaintext = open_object(object, self.object_binding(), &self.key)?;
        if matches!(self.content, WorkContent::Manifest { .. }) {
            let (descriptor, position) = self.content.manifest_descriptor(
                self.object_binding(),
                ObjectKey::from_bytes(*self.key.expose_secret()),
            )?;
            open_manifest(object, &descriptor, position)?;
        }
        Ok(plaintext)
    }

    pub fn matches(
        &self,
        input: &ObjectWorkInput<'_>,
        object: &CipherObjectV1,
    ) -> Result<bool, IntentError> {
        Ok(self.binding.target == input.target
            && self.binding.base == input.base
            && self.payload.header().kind == input.kind
            && self.payload.header().storage_children == input.storage_children
            && self.open(object)?.as_bytes() == input.plaintext)
    }

    pub(crate) fn consistent(&self) -> bool {
        let header = self.payload.header();
        header.domain_id == self.binding.target.domain
            && header.plaintext_length == self.binding.length
            && self.content.consistent(self.object_binding(), &self.key)
            && match &self.payload {
                WorkPayload::Staged(object) => object.id() == self.binding.object,
                WorkPayload::Published(_) => true,
            }
    }
}

impl WireValue for ObjectWork {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.binding.encode(encoder);
        match &self.payload {
            WorkPayload::Staged(object) => {
                encoder.unsigned(0);
                object.encode(encoder);
            }
            WorkPayload::Published(header) => {
                encoder.unsigned(1);
                header.encode(encoder);
            }
        }
        encoder.bytes(self.key.expose_secret());
        self.content.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let binding = WorkBinding::decode(decoder)?;
        let payload = match decoder.unsigned()? {
            0 => WorkPayload::Staged(CipherObjectV1::decode(decoder)?),
            1 => {
                let header = CipherHeaderV1::decode(decoder)?;
                header.validate()?;
                WorkPayload::Published(header)
            }
            _ => return Err(DecodeError::UnsupportedProfile),
        };
        let work = Self {
            binding,
            payload,
            key: ObjectKey::from_bytes(decoder.fixed_bytes()?),
            content: WorkContent::decode(decoder)?,
        };
        if !work.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(work)
    }
}

/// Derived only from the authenticated journal. Secret-bearing records are
/// checked separately against its exact effect fingerprints during recovery.
#[derive(Default)]
pub(crate) struct WorkIndex {
    entries: BTreeMap<Subject, BTreeMap<ObjectWorkId, (WorkBinding, ObjectWorkPhase)>>,
    pending: BTreeMap<Subject, BTreeSet<ObjectWorkId>>,
    pub imports: ImportIndex,
    pub edits: EditIndex,
    pub fetches: crate::fetch::FetchIndex,
}

impl WorkIndex {
    pub fn validate_edit(&self, binding: &EditBinding) -> Result<(), IntentError> {
        self.edits.validate(binding)?;
        let status = &binding.status;
        let import = &self
            .imports
            .get(binding.subject, status.id)
            .ok_or(IntentError::InvalidFileEdit)?
            .status;
        if import.phase != crate::FileImportPhase::Constructed
            || import.target != status.target
            || import.origin != status.origin
            || import.received != status.input_length
            || import.root != Some(binding.input)
        {
            return Err(IntentError::InvalidFileEdit);
        }
        if let Some(previous) = self.edits.get(binding.subject, status.id)
            && previous.status.pieces != status.pieces
        {
            let id = ObjectWorkId::for_file_edit(status.id, previous.status.pieces);
            let (piece, phase) = self
                .get(binding.subject, id)
                .ok_or(IntentError::InvalidFileEdit)?;
            let incorporated = status.incorporated - previous.status.incorporated;
            if *phase != ObjectWorkPhase::Published
                || piece.target != status.target
                || piece.base != status.origin.base()
                || (incorporated != 0 && piece.length != incorporated)
            {
                return Err(IntentError::InvalidFileEdit);
            }
        }
        Ok(())
    }

    pub fn update_import(&mut self, binding: &ImportBinding) -> Result<(), IntentError> {
        self.imports.validate(binding)?;
        let status = &binding.status;
        let previous = self
            .imports
            .get(binding.subject, status.id)
            .map(|entry| entry.status.clone());
        if let Some(previous) = previous
            && status.pieces > previous.pieces
        {
            let id = ObjectWorkId::for_file_import(status.id, previous.pieces);
            let (piece, phase) = self
                .get(binding.subject, id)
                .ok_or(IntentError::InvalidFileImport)?;
            let incorporated = status.incorporated - previous.incorporated;
            if *phase != ObjectWorkPhase::Published
                || piece.target != status.target
                || piece.base != status.origin.base()
                || (incorporated != 0 && piece.length != incorporated)
                || status.root.is_some_and(|root| root != piece.object)
            {
                return Err(IntentError::InvalidFileImport);
            }
        }
        self.imports.record(binding.clone());
        Ok(())
    }

    pub fn get(
        &self,
        subject: Subject,
        id: ObjectWorkId,
    ) -> Option<&(WorkBinding, ObjectWorkPhase)> {
        self.entries.get(&subject)?.get(&id)
    }

    pub fn stage(&mut self, binding: &WorkBinding) -> Result<(), IntentError> {
        let entries = self.entries.entry(binding.subject).or_default();
        if entries.contains_key(&binding.id) {
            return Err(IntentError::InvalidObjectWork);
        }
        entries.insert(binding.id, (binding.clone(), ObjectWorkPhase::Staged));
        self.pending
            .entry(binding.subject)
            .or_default()
            .insert(binding.id);
        Ok(())
    }

    pub fn complete(&mut self, binding: &WorkBinding) -> Result<(), IntentError> {
        let entry = self
            .entries
            .get_mut(&binding.subject)
            .and_then(|entries| entries.get_mut(&binding.id))
            .ok_or(IntentError::InvalidObjectWork)?;
        if entry.0 != *binding || entry.1 != ObjectWorkPhase::Staged {
            return Err(IntentError::InvalidObjectWork);
        }
        entry.1 = ObjectWorkPhase::Published;
        self.pending
            .get_mut(&binding.subject)
            .unwrap()
            .remove(&binding.id);
        Ok(())
    }

    pub fn ids(&self, subject: Subject) -> impl Iterator<Item = ObjectWorkId> + '_ {
        self.entries
            .get(&subject)
            .into_iter()
            .flat_map(|entries| entries.keys().copied())
    }

    pub fn next_pending(&self, subject: Subject) -> Option<ObjectWorkId> {
        self.pending.get(&subject)?.first().copied()
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        let total: usize = self.entries.values().map(BTreeMap::len).sum();
        encoder.array(total as u64);
        for entries in self.entries.values() {
            for (binding, phase) in entries.values() {
                encoder.array(2);
                binding.encode(encoder);
                encoder.unsigned(match phase {
                    ObjectWorkPhase::Staged => 0,
                    ObjectWorkPhase::Published => 1,
                });
            }
        }
        self.imports.encode_snapshot(encoder);
        self.edits.encode_snapshot(encoder);
        self.fetches.encode_snapshot(encoder);
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let count = decoder.array_len()?;
        let mut entries: BTreeMap<Subject, BTreeMap<ObjectWorkId, (WorkBinding, ObjectWorkPhase)>> =
            BTreeMap::new();
        let mut pending: BTreeMap<Subject, BTreeSet<ObjectWorkId>> = BTreeMap::new();
        for _ in 0..count {
            decoder.array(2)?;
            let binding = WorkBinding::decode(decoder)?;
            let phase = match decoder.unsigned()? {
                0 => ObjectWorkPhase::Staged,
                1 => ObjectWorkPhase::Published,
                _ => return Err(DecodeError::UnsupportedProfile),
            };
            let subject_entries = entries.entry(binding.subject).or_default();
            if subject_entries.contains_key(&binding.id) {
                return Err(DecodeError::InvalidValue);
            }
            if phase == ObjectWorkPhase::Staged {
                pending
                    .entry(binding.subject)
                    .or_default()
                    .insert(binding.id);
            }
            subject_entries.insert(binding.id, (binding, phase));
        }
        let imports = ImportIndex::decode_snapshot(decoder)?;
        let edits = EditIndex::decode_snapshot(decoder)?;
        let fetches = crate::fetch::FetchIndex::decode_snapshot(decoder)?;
        Ok(Self {
            entries,
            pending,
            imports,
            edits,
            fetches,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_crypto::{EntropySource, EntropyUnavailable, seal_object};
    use protocol_types::{AccessDomainId, DeviceId, ResourceId, UserId};
    use zeroize::Zeroizing;

    struct Entropy(u8);
    impl EntropySource for Entropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(self.0);
            self.0 += 1;
            Ok(())
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn secret_work_codec_rejects_inconsistent_bindings_and_never_confuses_key_only_with_body() {
        let domain = AccessDomainId::from_bytes([1; 32]);
        let sealed = seal_object(
            domain,
            CipherKind::DataChunk,
            CanonicalSet::new(vec![]),
            b"\0\xffopaque",
            &mut Entropy(2),
        )
        .unwrap();
        let mut work = ObjectWork {
            binding: WorkBinding {
                subject: Subject {
                    user: UserId::from_bytes([3; 32]),
                    device: DeviceId::from_bytes([4; 32]),
                },
                id: ObjectWorkId::from_bytes([5; 32]),
                target: ResourceRef {
                    domain,
                    resource: ResourceId::from_bytes([6; 32]),
                },
                base: None,
                object: sealed.object.id(),
                length: sealed.object.header.plaintext_length,
            },
            payload: WorkPayload::Staged(sealed.object.clone()),
            key: sealed.key,
            content: WorkContent::Opaque,
        };
        for published in [false, true] {
            if published {
                work.payload = WorkPayload::Published(sealed.object.header.clone());
            }
            let bytes = Zeroizing::new(work.to_canonical_bytes());
            let decoded = ObjectWork::from_canonical_bytes(&bytes).unwrap();
            assert_eq!(
                decoded.open(&sealed.object).unwrap().as_bytes(),
                b"\0\xffopaque"
            );
            assert_eq!(
                decoded.payload.phase() == ObjectWorkPhase::Published,
                published
            );
            for length in 0..bytes.len() {
                assert!(ObjectWork::from_canonical_bytes(&bytes[..length]).is_err());
            }
            let mut unknown = Zeroizing::new(bytes.to_vec());
            unknown[1] = 2;
            assert!(ObjectWork::from_canonical_bytes(&unknown).is_err());
            let mut trailing = Zeroizing::new(bytes.to_vec());
            trailing.push(0);
            assert!(ObjectWork::from_canonical_bytes(&trailing).is_err());
            work.binding.length += 1;
            assert!(
                ObjectWork::from_canonical_bytes(&Zeroizing::new(work.to_canonical_bytes()))
                    .is_err()
            );
            work.binding.length -= 1;
        }
        let mut index = WorkIndex::default();
        assert!(index.complete(&work.binding).is_err());
        index.stage(&work.binding).unwrap();
        assert_eq!(
            index.next_pending(work.binding.subject),
            Some(work.binding.id)
        );
        assert!(index.stage(&work.binding).is_err());
        index.complete(&work.binding).unwrap();
        assert_eq!(index.next_pending(work.binding.subject), None);
        assert!(index.complete(&work.binding).is_err());
    }
}
