use resource_core::LocalWorkHandle;
use resource_core::objects::{ManifestPosition, ObjectError, open_manifest};
use resource_core::repository::{ObjectRepository, Repository, RepositoryError};
use resource_crypto::EntropySource;
use resource_types::local::{LocalRecordPurpose, RecordRevision};
use resource_types::{FileImportId, ObjectWorkId};

use super::ResourceSession;
use crate::import::{FileImport, InputReceipt};
use crate::journal::SessionEvent;
use crate::{
    ChunkWorkInput, FileImportAppend, FileImportInput, FileImportPhase, FileImportResult,
    FileImportStatus, IntentError, ManifestWorkInput,
};

impl<R: Repository> ResourceSession<R> {
    /// Persist a fixed private import and one recoverable K_index copy. This
    /// grants no target/base authority and does not create shared metadata.
    pub fn begin_file_import(
        &mut self,
        handle: &LocalWorkHandle,
        id: FileImportId,
        input: &FileImportInput<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileImportStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        if input.target.domain != input.index.domain() {
            return Err(ObjectError::WrongDomain.into());
        }
        if !input.origin.consistent() {
            return Err(ObjectError::InvalidRange.into());
        }
        if self.work.imports.get(subject, id).is_some() {
            let import = self.load_file_import(handle, id)?;
            let status = import.binding.status;
            if status.target != input.target
                || status.origin != input.origin
                || !input.index.verify(&[], import.index.fingerprint(&[]))
            {
                return Err(IntentError::FileImportConflict);
            }
            return Ok(status);
        }
        self.persist_file_import(FileImport::new(subject, id, input), None, entropy)
    }

    /// Sequential, prefix-accepting input. Retry the last nonempty append at
    /// its original offset: only the acknowledged prefix is compared, never
    /// the unaccepted suffix. Older offsets cannot verify previously held bytes.
    pub fn append_file_import(
        &mut self,
        handle: &LocalWorkHandle,
        id: FileImportId,
        offset: u64,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileImportAppend, IntentError> {
        let mut import = self.load_file_import(handle, id)?;
        let status = import.binding.status;
        if let Some(receipt) = &import.receipt
            && offset == receipt.offset
        {
            let accepted =
                usize::try_from(receipt.length).map_err(|_| IntentError::InvalidFileImport)?;
            if !bytes
                .get(..accepted)
                .is_some_and(|prefix| import.index.verify(prefix, receipt.fingerprint))
            {
                return Err(IntentError::FileImportConflict);
            }
            return Ok(FileImportAppend { accepted, status });
        }
        if offset != status.received {
            return Err(IntentError::FileImportOffsetMismatch {
                expected: status.received,
                actual: offset,
            });
        }
        if status.phase != FileImportPhase::Receiving {
            return Err(ObjectError::InputFinished.into());
        }
        if status.ready {
            return Err(ObjectError::PendingOutput.into());
        }
        let accepted = import.chunker.push(bytes)?;
        if accepted == 0 {
            return Ok(FileImportAppend { accepted, status });
        }
        import.receipt = Some(InputReceipt {
            offset,
            length: accepted as u64,
            fingerprint: import.index.fingerprint(&bytes[..accepted]),
        });
        let status = self.persist_file_import(import, Some(status.revision), entropy)?;
        Ok(FileImportAppend { accepted, status })
    }

    /// EOF is durable and explicit; short appends never close the input.
    pub fn finish_file_import(
        &mut self,
        handle: &LocalWorkHandle,
        id: FileImportId,
        entropy: &mut impl EntropySource,
    ) -> Result<FileImportStatus, IntentError> {
        let mut import = self.load_file_import(handle, id)?;
        let status = import.binding.status;
        if status.phase != FileImportPhase::Receiving {
            return Ok(status);
        }
        import.chunker.finish_input();
        if import.chunker.is_complete() {
            import.builder.finish_input();
        }
        self.persist_file_import(import, Some(status.revision), entropy)
    }

    /// One object step, using the existing typed work and publication path.
    /// The fixed ordinal stays in the old checkpoint until publication and
    /// progress commit succeed, so every intervening retry uses the same piece.
    pub fn advance_file_import(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: FileImportId,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<FileImportStatus>, IntentError> {
        self.work_subject_for_stage(objects, handle)?;
        let mut import = self.load_file_import(handle, id)?;
        let status = import.binding.status;
        if !status.ready {
            return Ok(None);
        }
        status
            .revision
            .next()
            .ok_or(RepositoryError::CounterExhausted)?;
        let pieces = status
            .pieces
            .checked_add(1)
            .ok_or(RepositoryError::CounterExhausted)?;
        let work = ObjectWorkId::for_file_import(id, status.pieces);
        if let Some(pending) = import.builder.pending_manifest() {
            let piece = self.stage_manifest_work(
                objects,
                handle,
                work,
                &ManifestWorkInput {
                    target: status.target,
                    base: status.origin.base(),
                    node: pending.node(),
                    position: pending.position(),
                },
                entropy,
            )?;
            self.publish_object_work(objects, handle, work, entropy)?;
            import.builder.accept_manifest(piece.sealed)?;
        } else {
            let plaintext = import
                .chunker
                .pending_bytes()
                .ok_or(IntentError::InvalidFileImport)?;
            let piece = self.stage_chunk_work(
                objects,
                handle,
                work,
                &ChunkWorkInput {
                    target: status.target,
                    base: status.origin.base(),
                    index: &import.index,
                    plaintext,
                },
                entropy,
            )?;
            self.publish_object_work(objects, handle, work, entropy)?;
            import.builder.push_chunk(piece.descriptor)?;
            import.chunker.consume_chunk()?;
            if import.chunker.is_complete() {
                import.builder.finish_input();
            }
        }
        import.binding.status.pieces = pieces;
        self.persist_file_import(import, Some(status.revision), entropy)
            .map(Some)
    }

    /// Indexed scheduling over ready imports, not a scan of completed history.
    pub fn advance_pending_file_import(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<FileImportStatus>, IntentError> {
        let subject = self.work_subject_for_stage(objects, handle)?;
        let Some(id) = self.work.imports.next_pending(subject) else {
            return Ok(None);
        };
        self.advance_file_import(objects, handle, id, entropy)
    }

    pub fn file_import_status(
        &self,
        handle: &LocalWorkHandle,
        id: FileImportId,
    ) -> Result<FileImportStatus, IntentError> {
        Ok(self.load_file_import(handle, id)?.binding.status)
    }

    pub fn file_import_ids(
        &self,
        handle: &LocalWorkHandle,
    ) -> Result<impl Iterator<Item = FileImportId> + '_, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        Ok(self.work.imports.ids(subject))
    }

    /// Recheck the actual published root before returning its private context.
    /// Descendant availability still requires the separate body validator.
    pub fn read_file_import_result(
        &self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: FileImportId,
    ) -> Result<FileImportResult, IntentError> {
        let import = self.load_file_import(handle, id)?;
        let status = import.binding.status;
        if status.phase != FileImportPhase::Constructed {
            return Err(IntentError::IncompleteFileImport);
        }
        let ordinal = status
            .pieces
            .checked_sub(1)
            .ok_or(IntentError::InvalidFileImport)?;
        let piece =
            self.read_manifest_work(objects, handle, ObjectWorkId::for_file_import(id, ordinal))?;
        let root = import.builder.into_root()?;
        open_manifest(&piece.sealed.object, &root, ManifestPosition::Root)?;
        Ok(FileImportResult {
            status,
            index: import.index,
            root,
        })
    }

    pub(super) fn load_file_import(
        &self,
        handle: &LocalWorkHandle,
        id: FileImportId,
    ) -> Result<FileImport, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        let binding = self
            .work
            .imports
            .get(subject, id)
            .ok_or(IntentError::UnknownFileImport)?;
        let key = FileImport::record_key(&self.store, subject, id)?;
        let (import, record) = self
            .store
            .read::<FileImport>(key, LocalRecordPurpose::FileImport)?
            .ok_or(IntentError::InvalidFileImport)?;
        if import.binding != *binding || record.revision != binding.status.revision {
            return Err(IntentError::InvalidFileImport);
        }
        Ok(import)
    }

    fn persist_file_import(
        &mut self,
        mut import: FileImport,
        expected: Option<RecordRevision>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileImportStatus, IntentError> {
        import.refresh();
        import.binding.status.revision = match expected {
            Some(revision) => revision.next().ok_or(RepositoryError::CounterExhausted)?,
            None => RecordRevision::FIRST,
        };
        if !import.consistent() {
            return Err(IntentError::InvalidFileImport);
        }
        let binding = import.binding;
        let key = FileImport::record_key(&self.store, binding.subject, binding.status.id)?;
        let write = self.store.prepare_write(
            key,
            LocalRecordPurpose::FileImport,
            expected,
            &import,
            entropy,
        )?;
        let event = SessionEvent::FileImport(binding);
        event.apply(
            &mut self.kernel,
            &mut self.retention,
            &mut self.work,
            &mut self.user_setup,
            &mut self.control_work,
            &mut self.protection,
            &self.store,
        )?;
        self.blocked = true;
        self.persist_event(event, vec![write], entropy)?;
        Ok(binding.status)
    }
}
