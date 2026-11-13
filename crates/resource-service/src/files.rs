use std::collections::BTreeMap;

use resource_core::files::{FileVersion, FileVersionProposal, ResourceFact, ResourceMetadata};
use resource_core::repository::{Repository, StoredRecord};
use resource_core::{Caller, FileWritePlan, Kernel, PreparedAdmission, RuleError};
use resource_crypto::{DeviceSigner, EntropySource};
use resource_types::local::{LocalRecordPurpose, RecordRevision};
use resource_types::{CanonicalSet, FactId, IntentDigest, LocalRecordId, OperationId};

use crate::operation::FileOperation;
use crate::{FileWriteIntent, IntentError, ResourceSession};

mod body;
pub use body::{FileCommitCheckpoint, FileCommitValidation};
mod editing;
pub use editing::FileEditSubmission;

/// Durable workflow stages, not body/key availability or file-save receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileOperationStage {
    Submitted,
    /// A fixed metadata proposal, not readiness to publish or a saved file.
    Planned,
    /// Signed metadata is durable. This proves no body/key availability.
    MetadataCommitted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileOperationStatus {
    pub id: OperationId,
    pub request: IntentDigest,
    pub stage: FileOperationStage,
    pub revision: RecordRevision,
    pub metadata: Option<FactId>,
}

impl FileOperation {
    fn status(&self, revision: RecordRevision) -> FileOperationStatus {
        FileOperationStatus {
            id: self.id,
            request: self.intent.digest(),
            stage: if self.admitted.is_some() {
                FileOperationStage::MetadataCommitted
            } else if self.fact.is_some() {
                FileOperationStage::Planned
            } else {
                FileOperationStage::Submitted
            },
            revision,
            metadata: self.admitted.as_ref().map(|fact| fact.id()),
        }
    }
}

/// Retries are scoped to the authenticated device subject and operation ID.
/// No operation state advances shared metadata; only the kernel can admit it.
#[derive(Default)]
pub struct FileIntentService {
    plans: BTreeMap<LocalRecordId, FileWritePlan>,
}

impl FileIntentService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Cached plans are process-local; replay always requires current qualification.
    pub fn clear_plans(&mut self) {
        self.plans.clear();
    }

    pub fn submit(
        &mut self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        intent: FileWriteIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<FileOperationStatus, IntentError> {
        let (kernel, store) = session.parts_mut()?;
        let subject = kernel.caller_subject(caller)?;
        let key = FileOperation::key(store, subject, id)?;
        if let Some((operation, record)) = FileOperation::load(store, key, subject, id)? {
            Self::check_access(kernel, caller, &operation.intent)?;
            Self::check_result(kernel, caller, &operation)?;
            if operation.intent != intent {
                return Err(IntentError::OperationConflict);
            }
            return Ok(operation.status(record.revision));
        }
        Self::check_access(kernel, caller, &intent)?;
        let operation = FileOperation {
            subject,
            id,
            intent,
            fact: None,
            admitted: None,
        };
        operation.persist(store, key, None, entropy)?;
        Ok(operation.status(RecordRevision::FIRST))
    }

    pub fn observe(
        &self,
        session: &ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
    ) -> Result<FileOperationStatus, IntentError> {
        let (kernel, _) = session.parts()?;
        let (operation, record) = self.load(session, caller, id)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        Ok(operation.status(record.revision))
    }

    /// Once prepared, a retry never silently rebases or replaces a stale plan.
    /// Signing/admitting it separately rechecks the kernel's current generations.
    pub fn prepare(
        &mut self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<&FileWritePlan, IntentError> {
        let (kernel, store) = session.parts_mut()?;
        let subject = kernel.caller_subject(caller)?;
        let key = FileOperation::key(store, subject, id)?;
        let (mut operation, record) =
            FileOperation::load(store, key, subject, id)?.ok_or(IntentError::UnknownOperation)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        Self::check_result(kernel, caller, &operation)?;
        if operation.fact.is_none() {
            let proposal = Self::resolve(kernel, caller, &operation.intent)?;
            let plan = kernel.plan_file_version(caller, &proposal)?;
            operation.fact = Some(plan.fact().clone());
            operation.persist(store, key, Some(record.revision), entropy)?;
            self.plans.insert(key, plan);
        }
        self.plans
            .get(&key)
            .ok_or(IntentError::NeedsReauthorization)
    }

    /// A controlled read of fixed data, never a recovered capability.
    pub fn fixed_fact(
        &self,
        session: &ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
    ) -> Result<ResourceFact, IntentError> {
        let (kernel, _) = session.parts()?;
        let (operation, _) = self.load(session, caller, id)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        operation.fact.ok_or(IntentError::UnplannedOperation)
    }

    /// A host recovery step, not a user prompt. Rechecks current qualification
    /// and legal ancestry without changing any fixed fact byte or policy.
    pub fn reauthorize(
        &self,
        session: &ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        signer: &impl DeviceSigner,
    ) -> Result<PreparedAdmission, IntentError> {
        let (kernel, _) = session.parts()?;
        let fact = self.fixed_fact(session, caller, id)?;
        Ok(kernel.prepare_fixed_file_admission(caller, &fact, signer)?)
    }

    /// Atomically commit the exact fixed metadata and its operation result.
    /// The caller must separately establish any promised body/save closure.
    pub fn commit(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        prepared: PreparedAdmission,
        entropy: &mut impl EntropySource,
    ) -> Result<FileOperationStatus, IntentError> {
        let (mut operation, record) = self.load(session, caller, id)?;
        let (kernel, store) = session.parts()?;
        Self::check_access(kernel, caller, &operation.intent)?;
        if operation.fact.as_ref() != Some(&prepared.fact().body) {
            return Err(IntentError::InvalidOperation);
        }
        if let Some(admitted) = &operation.admitted {
            return if admitted == prepared.fact() {
                Ok(operation.status(record.revision))
            } else {
                Err(IntentError::InvalidOperation)
            };
        }
        let subject = kernel.caller_subject(caller)?;
        let key = FileOperation::key(store, subject, id)?;
        operation.admitted = Some(prepared.fact().clone());
        let write = store.prepare_write(
            key,
            LocalRecordPurpose::FileOperation,
            Some(record.revision),
            &operation,
            entropy,
        )?;
        let revision = write.revision()?;
        session.commit_admission_with_writes(prepared, vec![write], entropy)?;
        Ok(operation.status(revision))
    }

    fn load(
        &self,
        session: &ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
    ) -> Result<(FileOperation, StoredRecord), IntentError> {
        let (kernel, store) = session.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let key = FileOperation::key(store, subject, id)?;
        let (operation, record) =
            FileOperation::load(store, key, subject, id)?.ok_or(IntentError::UnknownOperation)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        Self::check_result(kernel, caller, &operation)?;
        Ok((operation, record))
    }

    fn check_result(
        kernel: &Kernel,
        caller: &Caller,
        operation: &FileOperation,
    ) -> Result<(), IntentError> {
        if let Some(fact) = &operation.admitted {
            let target = operation.intent.target();
            let handle = kernel.open_read(caller, target.domain, target.resource)?;
            if kernel.read_fact(&handle, fact.id())? != fact {
                return Err(IntentError::InvalidOperation);
            }
        }
        Ok(())
    }

    fn resolve(
        kernel: &Kernel,
        caller: &Caller,
        intent: &FileWriteIntent,
    ) -> Result<FileVersionProposal, RuleError> {
        let target = intent.target();
        let (profile, parents, version) = match intent {
            FileWriteIntent::Create {
                profile, content, ..
            } => (
                *profile,
                Vec::new(),
                FileVersion {
                    content: content.clone(),
                    adopted_from: None,
                },
            ),
            FileWriteIntent::Save { base, content, .. } => {
                let handle = kernel.open_read(caller, target.domain, target.resource)?;
                let base = kernel.read_fact(&handle, base.fact_id())?;
                if !matches!(base.body.metadata, ResourceMetadata::File(_)) {
                    return Err(RuleError::WrongResourceKind);
                }
                (
                    base.body.profile,
                    vec![base.id()],
                    FileVersion {
                        content: content.clone(),
                        adopted_from: None,
                    },
                )
            }
            FileWriteIntent::Restore { source, .. } => {
                let handle = kernel.open_read(caller, target.domain, target.resource)?;
                let source = kernel.read_fact(&handle, source.fact_id())?;
                let ResourceMetadata::File(version) = &source.body.metadata else {
                    return Err(RuleError::WrongResourceKind);
                };
                let current = kernel
                    .file_history(&handle)?
                    .current()
                    .ok_or(RuleError::MissingResource(target))?;
                let mut version = version.clone();
                version.adopted_from = Some(source.id());
                (source.body.profile, vec![current], version)
            }
        };
        Ok(FileVersionProposal {
            target,
            profile,
            parents: CanonicalSet::new(parents),
            version,
        })
    }

    fn check_access(
        kernel: &Kernel,
        caller: &Caller,
        intent: &FileWriteIntent,
    ) -> Result<(), RuleError> {
        let target = intent.target();
        kernel.open_read(caller, target.domain, target.resource)?;
        if !intent.valid_binding() {
            return Err(RuleError::InvalidResourceMetadata);
        }
        Ok(())
    }
}
