use resource_core::LocalWorkHandle;
use resource_core::Subject;
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::retention::ObjectDescriptor;
use resource_crypto::{AeadOpenedPlaintext, EntropySource, seal_object};
use resource_types::ObjectWorkId;
use resource_types::cipher::CipherObjectV1;
use resource_types::local::{LocalRecordPurpose, RecordRevision};

use super::{IntentError, ResourceSession, SessionEvent};
use crate::work::{ObjectWork, WorkContent, WorkPayload};
use crate::{ObjectWorkInput, ObjectWorkPhase, ObjectWorkStatus};

impl<R: Repository> ResourceSession<R> {
    /// Durably preserve one immutable private work piece and its key before
    /// object publication. Retrying never consumes new object-key entropy.
    /// Its target/base are provenance only, never shared read/write authority.
    pub fn stage_object_work(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
        input: &ObjectWorkInput<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectWorkStatus, IntentError> {
        let subject = self.work_subject_for_stage(objects, handle)?;
        if self.work.get(subject, id).is_some() {
            let work = self.load_object_work(handle, id)?;
            let object = self.resolve_work_object(objects, &work)?;
            if work.content != WorkContent::Opaque || !work.matches(input, &object)? {
                return Err(IntentError::ObjectWorkConflict);
            }
            return Ok(work.binding.status(work.payload.phase()));
        }
        let sealed = seal_object(
            input.target.domain,
            input.kind,
            input.storage_children.clone(),
            input.plaintext,
            entropy,
        )?;
        self.stage_work_record(
            ObjectWork::prepared(subject, id, input, sealed, WorkContent::Opaque),
            entropy,
        )
    }

    pub(super) fn work_subject_for_stage(
        &self,
        objects: &impl ObjectRepository,
        handle: &LocalWorkHandle,
    ) -> Result<Subject, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        self.check_object_repository(objects)?;
        Ok(subject)
    }

    pub(super) fn stage_work_record(
        &mut self,
        work: ObjectWork,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectWorkStatus, IntentError> {
        if !work.consistent() {
            return Err(IntentError::InvalidObjectWork);
        }
        let WorkPayload::Staged(object) = &work.payload else {
            return Err(IntentError::InvalidObjectWork);
        };
        self.retention
            .check_publication(&ObjectDescriptor::of(object)?)?;
        let binding = work.binding.clone();
        let key = ObjectWork::record_key(&self.store, binding.subject, binding.id)?;
        let write =
            self.store
                .prepare_write(key, LocalRecordPurpose::ObjectWork, None, &work, entropy)?;
        let event = SessionEvent::StageObjectWork(binding.clone());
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
        Ok(binding.status(ObjectWorkPhase::Staged))
    }

    pub fn object_work_status(
        &self,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
    ) -> Result<ObjectWorkStatus, IntentError> {
        let work = self.load_object_work(handle, id)?;
        Ok(work.binding.status(work.payload.phase()))
    }

    /// Enumerate this subject's private work from the authenticated journal,
    /// not a repository-wide plaintext scan or caller-supplied address list.
    pub fn object_work_ids(
        &self,
        handle: &LocalWorkHandle,
    ) -> Result<impl Iterator<Item = ObjectWorkId> + '_, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        Ok(self.work.ids(subject))
    }

    /// Local ciphertext publication only. It neither admits shared metadata
    /// nor sends new secrets to former members. Persist key-only compaction
    /// after the object and index barriers, never before them.
    pub fn publish_object_work(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectWorkStatus, IntentError> {
        let mut work = self.load_object_work(handle, id)?;
        let object = self.resolve_work_object(objects, &work)?;
        // Verify that the retained key really opens these bytes before losing
        // the staged recovery source. Opaque work still proves AEAD only;
        // typed manifests additionally check their recorded structure.
        work.open(&object)?;
        self.publish_object(objects, &object, entropy)?;
        if work.payload.phase() == ObjectWorkPhase::Staged {
            let key = ObjectWork::record_key(&self.store, work.binding.subject, id)?;
            work.payload = WorkPayload::Published(object.header);
            let write = self.store.prepare_write(
                key,
                LocalRecordPurpose::ObjectWork,
                Some(RecordRevision::FIRST),
                &work,
                entropy,
            )?;
            let event = SessionEvent::PublishObjectWork(work.binding.clone());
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
        }
        Ok(work.binding.status(ObjectWorkPhase::Published))
    }

    /// One bounded scheduler step over already durable private work. Selection
    /// is indexed; completing one piece does not rescan all earlier pieces.
    pub fn advance_object_work(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<ObjectWorkStatus>, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        let Some(id) = self.work.next_pending(subject) else {
            return Ok(None);
        };
        self.publish_object_work(objects, handle, id, entropy)
            .map(Some)
    }

    /// Reads only this subject's private submitted bytes. Every call rechecks
    /// the handle; a work ID, base fact or retention root is not read authority.
    /// Returned manifest bytes still need their separate structural validator.
    pub fn read_object_work(
        &self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
    ) -> Result<AeadOpenedPlaintext, IntentError> {
        let work = self.load_object_work(handle, id)?;
        let object = self.resolve_work_object(objects, &work)?;
        work.open(&object)
    }

    pub(super) fn load_object_work(
        &self,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
    ) -> Result<ObjectWork, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.local_work_subject(handle)?;
        let (binding, phase) = self
            .work
            .get(subject, id)
            .ok_or(IntentError::UnknownObjectWork)?;
        let key = ObjectWork::record_key(&self.store, subject, id)?;
        let (work, record) = self
            .store
            .read::<ObjectWork>(key, LocalRecordPurpose::ObjectWork)?
            .ok_or(IntentError::InvalidObjectWork)?;
        if work.binding != *binding
            || work.payload.phase() != *phase
            || record.revision != work.revision()
        {
            return Err(IntentError::InvalidObjectWork);
        }
        Ok(work)
    }

    pub(super) fn resolve_work_object(
        &self,
        objects: &mut impl ObjectRepository,
        work: &ObjectWork,
    ) -> Result<CipherObjectV1, IntentError> {
        self.check_object_repository(objects)?;
        match &work.payload {
            WorkPayload::Staged(object) => Ok(object.clone()),
            WorkPayload::Published(_) => {
                objects.recover()?;
                let object = objects
                    .read(work.binding.object)?
                    .ok_or(IntentError::MissingWorkObject)?;
                if object.id() != work.binding.object || &object.header != work.payload.header() {
                    return Err(IntentError::InvalidObjectWork);
                }
                Ok(object)
            }
        }
    }
}
