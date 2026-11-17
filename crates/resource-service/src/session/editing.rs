use std::sync::Arc;

use resource_core::objects::{
    FileEditBuilder, FileRangeReader, ManifestDescriptor, ManifestPosition, ObjectError,
    open_manifest,
};
use resource_core::repository::{ObjectRepository, Repository, RepositoryError};
use resource_core::{Caller, LocalWorkHandle, RuleError};
use resource_crypto::{DomainIndexKey, EntropySource};
use resource_types::local::{LocalRecordPurpose, RecordRevision};
use resource_types::{FileImportId, ObjectWorkId};

use super::ResourceSession;
use crate::editing::{EditBinding, FileEdit, PendingInput, same_root};
use crate::import::ImportBinding;
use crate::journal::SessionEvent;
use crate::{
    ChunkWorkInput, FileEditAssembly, FileEditResult, FileEditStatus, FileImportPhase, IntentError,
    ManifestWorkInput,
};

struct EditInput {
    binding: ImportBinding,
    index: DomainIndexKey,
    root: Arc<ManifestDescriptor>,
}

impl<R: Repository> ResourceSession<R> {
    /// Begin or reopen assembly of an already constructed range input. No
    /// input acknowledgement depends on this exact baseline being readable.
    /// The first checkpoint and both dependency roots commit atomically.
    pub fn open_file_edit(
        &mut self,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        handle: &LocalWorkHandle,
        id: FileImportId,
        entropy: &mut impl EntropySource,
    ) -> Result<FileEditAssembly, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.local_work_subject(handle)?;
        if kernel.caller_subject(caller)? != subject {
            return Err(RuleError::WrongSubject.into());
        }
        self.check_object_repository(objects)?;
        let input = self.file_edit_input(handle, id)?;
        let status = input.binding.status;
        let base = status.origin.base().ok_or(IntentError::InvalidFileEdit)?;
        let range = status.origin.range().ok_or(IntentError::InvalidFileEdit)?;
        let version = self.kernel.open_file_read(
            caller,
            resource_core::FileReadRequest {
                target: status.target,
                version: base.fact_id(),
                proofs: &[],
            },
        )?;
        self.kernel
            .check_domain_index_key(status.target.domain, &input.index)?;
        let source = self
            .kernel
            .read_file_version(&version)?
            .content
            .clone()
            .into_root();
        if self.work.edits.get(subject, id).is_some() {
            let edit = self.load_file_edit(handle, &input)?;
            if !same_root(edit.editor.source(), &source) {
                return Err(IntentError::InvalidFileEdit);
            }
            // Recovery data never revives a capability, even when complete.
            FileEditBuilder::resume(edit.editor, &input.index)?;
            FileRangeReader::resume(edit.input, &input.index)?;
        } else {
            let editor = FileEditBuilder::new(Arc::clone(&source), &input.index, range)?;
            (source.content_length() - (editor.range().end - editor.range().start))
                .checked_add(status.received)
                .ok_or(ObjectError::LengthOverflow)?;
            let reader =
                FileRangeReader::new(Arc::clone(&input.root), &input.index, 0..status.received)?;
            let edit = FileEdit {
                binding: EditBinding {
                    subject,
                    status: FileEditStatus {
                        id,
                        target: status.target,
                        origin: status.origin,
                        input_length: status.received,
                        consumed_input: 0,
                        incorporated: 0,
                        pieces: 0,
                        root: None,
                        revision: RecordRevision::FIRST,
                    },
                    source: source.binding().object_id,
                    input: input.root.binding().object_id,
                },
                editor: editor.into_checkpoint(),
                input: reader.into_checkpoint(),
                pending: None,
            };
            self.persist_file_edit(edit, None, entropy)?;
        }
        let guard = self.guard_file_read(objects, caller, version)?;
        Ok(FileEditAssembly { id, guard })
    }

    /// One construction step. Shared source/structural reads always use the
    /// live guard; a LocalWorkHandle alone can never supply baseline bytes.
    /// Object output reuses the existing typed work/publication barriers.
    pub fn advance_file_edit(
        &mut self,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        handle: &LocalWorkHandle,
        assembly: &FileEditAssembly,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<FileEditStatus>, IntentError> {
        self.check_file_read_guard(objects, caller, &assembly.guard)?;
        let input = self.file_edit_input(handle, assembly.id)?;
        let edit = self.load_file_edit(handle, &input)?;
        self.check_edit_guard(assembly, &edit)?;
        let status = edit.binding.status;
        if status.root.is_some() {
            return Ok(None);
        }
        status
            .revision
            .next()
            .ok_or(RepositoryError::CounterExhausted)?;
        let FileEdit {
            mut binding,
            editor,
            input: reader_state,
            mut pending,
        } = edit;
        let mut editor = FileEditBuilder::resume(editor, &input.index)?;
        let mut reader_state = reader_state;
        if editor.pending_manifest().is_some() || editor.boundary().is_some() {
            let pieces = status
                .pieces
                .checked_add(1)
                .ok_or(RepositoryError::CounterExhausted)?;
            let work = ObjectWorkId::for_file_edit(status.id, status.pieces);
            if let Some(proposal) = editor.pending_manifest() {
                let piece = self.stage_manifest_work(
                    objects,
                    handle,
                    work,
                    &ManifestWorkInput {
                        target: status.target,
                        base: status.origin.base(),
                        node: proposal.node(),
                        position: proposal.position(),
                    },
                    entropy,
                )?;
                self.publish_object_work(objects, handle, work, entropy)?;
                editor.accept_manifest(piece.sealed)?;
            } else {
                let piece = self.stage_chunk_work(
                    objects,
                    handle,
                    work,
                    &ChunkWorkInput {
                        target: status.target,
                        base: status.origin.base(),
                        index: &input.index,
                        plaintext: editor.pending_bytes().ok_or(IntentError::InvalidFileEdit)?,
                    },
                    entropy,
                )?;
                self.publish_object_work(objects, handle, work, entropy)?;
                editor.accept_chunk_reference(piece.descriptor)?;
            }
            binding.status.pieces = pieces;
        } else if let Some(request) = editor.next_object() {
            let object = self.read_indexed_object(objects, request.object_id)?;
            editor.supply(&object)?;
        } else if editor.needs_input() {
            if let Some(bytes) = &mut pending {
                let accepted = editor.push(bytes.remaining())?;
                if accepted == 0 {
                    return Err(IntentError::InvalidFileEdit);
                }
                bytes.consume(accepted);
                if bytes.remaining().is_empty() {
                    pending = None;
                }
            } else {
                let mut reader = FileRangeReader::resume(reader_state, &input.index)?;
                if let Some(request) = reader.next_object() {
                    let object = self.read_indexed_object(objects, request.object_id)?;
                    if let Some(fragment) = reader.supply(&object)? {
                        pending = Some(PendingInput::new(fragment.into_selected_bytes()));
                    }
                } else if reader.position() == status.input_length {
                    editor.finish_input();
                } else {
                    return Err(IntentError::InvalidFileEdit);
                }
                reader_state = reader.into_checkpoint();
            }
        } else {
            return Err(IntentError::InvalidFileEdit);
        }
        self.persist_file_edit(
            FileEdit {
                binding,
                editor: editor.into_checkpoint(),
                input: reader_state,
                pending,
            },
            Some(status.revision),
            entropy,
        )
        .map(Some)
    }

    /// Finish only under current qualification and reauthenticate the actual
    /// indexed root. This does not validate untouched descendants or save a
    /// shared version. The lease is released on success and failure alike.
    pub fn finish_file_edit(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        handle: &LocalWorkHandle,
        assembly: FileEditAssembly,
    ) -> Result<FileEditResult, IntentError> {
        let result = (|| {
            self.check_file_read_guard(objects, caller, &assembly.guard)?;
            let input = self.file_edit_input(handle, assembly.id)?;
            let edit = self.load_file_edit(handle, &input)?;
            self.check_edit_guard(&assembly, &edit)?;
            let root = Arc::clone(edit.editor.root().ok_or(IntentError::IncompleteFileEdit)?);
            let object = self.read_indexed_object(objects, root.binding().object_id)?;
            open_manifest(&object, &root, ManifestPosition::Root)?;
            Ok(FileEditResult {
                status: edit.binding.status,
                index: input.index,
                root,
            })
        })();
        let released = self.release_object_lease(assembly.guard.lease);
        result.and_then(|result| released.map(|()| result))
    }

    /// Runtime cleanup only. Neither cancellation nor construction releases
    /// the durable original/input obligations or erases acknowledged input.
    pub fn cancel_file_edit(&mut self, assembly: FileEditAssembly) -> Result<(), IntentError> {
        self.release_object_lease(assembly.guard.lease)
    }

    pub fn file_edit_status(
        &self,
        handle: &LocalWorkHandle,
        id: FileImportId,
    ) -> Result<FileEditStatus, IntentError> {
        let input = self.file_edit_input(handle, id)?;
        Ok(self.load_file_edit(handle, &input)?.binding.status)
    }

    pub fn file_edit_ids(
        &self,
        handle: &LocalWorkHandle,
    ) -> Result<impl Iterator<Item = FileImportId> + '_, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        Ok(self.work.edits.ids(subject))
    }

    fn check_edit_guard(
        &self,
        assembly: &FileEditAssembly,
        edit: &FileEdit,
    ) -> Result<(), IntentError> {
        if assembly.guard.version.subject() != edit.binding.subject {
            return Err(RuleError::WrongSubject.into());
        }
        let status = edit.binding.status;
        if assembly.id != status.id
            || assembly.guard.version.target() != status.target
            || Some(assembly.guard.version.version())
                != status.origin.base().map(|base| base.fact_id())
            || !same_root(
                edit.editor.source(),
                self.kernel
                    .read_file_version(&assembly.guard.version)?
                    .content
                    .root(),
            )
        {
            return Err(IntentError::InvalidFileEdit);
        }
        Ok(())
    }

    fn file_edit_input(
        &self,
        handle: &LocalWorkHandle,
        id: FileImportId,
    ) -> Result<EditInput, IntentError> {
        let import = self.load_file_import(handle, id)?;
        if import.binding.status.origin.range().is_none() {
            return Err(IntentError::InvalidFileEdit);
        }
        if import.binding.status.phase != FileImportPhase::Constructed {
            return Err(IntentError::IncompleteFileImport);
        }
        Ok(EditInput {
            binding: import.binding,
            index: import.index,
            root: Arc::new(import.builder.into_root()?),
        })
    }

    fn load_file_edit(
        &self,
        handle: &LocalWorkHandle,
        input: &EditInput,
    ) -> Result<FileEdit, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        let id = input.binding.status.id;
        if subject != input.binding.subject {
            return Err(RuleError::WrongSubject.into());
        }
        let binding = self
            .work
            .edits
            .get(subject, id)
            .ok_or(IntentError::UnknownFileEdit)?;
        let key = FileEdit::record_key(&self.store, subject, id)?;
        let (edit, record) = self
            .store
            .read::<FileEdit>(key, LocalRecordPurpose::FileEdit)?
            .ok_or(IntentError::InvalidFileEdit)?;
        if edit.binding != *binding
            || record.revision != binding.status.revision
            || !same_root(edit.input.source(), &input.root)
        {
            return Err(IntentError::InvalidFileEdit);
        }
        Ok(edit)
    }

    fn persist_file_edit(
        &mut self,
        mut edit: FileEdit,
        expected: Option<RecordRevision>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileEditStatus, IntentError> {
        edit.refresh();
        edit.binding.status.revision = match expected {
            Some(revision) => revision.next().ok_or(RepositoryError::CounterExhausted)?,
            None => RecordRevision::FIRST,
        };
        if !edit.consistent() {
            return Err(IntentError::InvalidFileEdit);
        }
        let binding = edit.binding;
        let key = FileEdit::record_key(&self.store, binding.subject, binding.status.id)?;
        let write = self.store.prepare_write(
            key,
            LocalRecordPurpose::FileEdit,
            expected,
            &edit,
            entropy,
        )?;
        let event = SessionEvent::FileEdit(binding);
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
