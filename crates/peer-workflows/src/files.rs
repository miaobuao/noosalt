use std::collections::BTreeMap;

use protocol_crypto::{DeviceSigner, EntropySource};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{CanonicalSet, FactId, IntentDigest, LocalRecordId, OperationId};
use replica_kernel::files::{FileVersion, FileVersionProposal, ResourceFact, ResourceMetadata};
use replica_kernel::repository::{Repository, StoredRecord};
use replica_kernel::{Caller, FileWritePlan, Kernel, PreparedAdmission, RuleError, SignedGrantV1};

use crate::operation::FileOperation;
use crate::store::EncryptedStore;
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
    pub(crate) fn status(&self, revision: RecordRevision) -> FileOperationStatus {
        FileOperationStatus {
            id: self.id,
            request: self.intent.digest(),
            stage: if self.committed {
                FileOperationStage::MetadataCommitted
            } else if self.fact.is_some() {
                FileOperationStage::Planned
            } else {
                FileOperationStage::Submitted
            },
            revision,
            metadata: self
                .candidate
                .as_ref()
                .filter(|_| self.committed)
                .map(|fact| fact.id()),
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
        self.submit_with_grant(session, caller, id, intent, None, entropy)
    }

    pub fn submit_with_grant(
        &mut self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        intent: FileWriteIntent,
        write_grant: Option<Box<SignedGrantV1>>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileOperationStatus, IntentError> {
        let (kernel, store) = session.parts_mut()?;
        let subject = kernel.caller_subject(caller)?;
        let key = FileOperation::key(store, subject, id)?;
        if let Some((operation, record)) = FileOperation::load(store, key, subject, id)? {
            Self::check_access(
                kernel,
                caller,
                &operation.intent,
                operation.write_grant.as_deref(),
            )?;
            Self::check_result(kernel, caller, &operation)?;
            if operation.intent != intent || operation.write_grant != write_grant {
                return Err(IntentError::OperationConflict);
            }
            return Ok(operation.status(record.revision));
        }
        Self::check_access(kernel, caller, &intent, write_grant.as_deref())?;
        let operation = FileOperation {
            subject,
            id,
            intent,
            fact: None,
            candidate: None,
            committed: false,
            write_grant,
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
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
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
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
        Self::check_result(kernel, caller, &operation)?;
        if operation.fact.is_none() {
            let proposal = Self::resolve(kernel, caller, &operation.intent)?;
            let plan = kernel.plan_file_version_with_grant(
                caller,
                &proposal,
                operation.write_grant.clone(),
            )?;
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
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
        operation.fact.ok_or(IntentError::UnplannedOperation)
    }

    /// Retain the original signed candidate before returning a preparation.
    /// Later attempts requalify it without another signer call. Uncertain
    /// preparation uses the original session transition and exact effects.
    pub fn prepare_admission(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, IntentError> {
        let (mut operation, record) = self.load(session, caller, id)?;
        let (kernel, store) = session.parts()?;
        if operation.candidate.is_some() {
            return Self::requalify(kernel, store, caller, &operation);
        }
        let fixed = operation
            .fact
            .as_ref()
            .ok_or(IntentError::UnplannedOperation)?;
        kernel.check_file_fact_context_with_grant(
            caller,
            &fixed.context(),
            operation.write_grant.as_deref(),
        )?;
        let secret = crate::facts::load_fact_secret(kernel, store, &fixed.context())?;
        let prepared =
            kernel.prepare_fixed_file_admission(caller, fixed, &secret, signer, entropy)?;
        let key = FileOperation::key(store, operation.subject, id)?;
        operation.candidate = Some(prepared.fact().original().clone());
        session.persist_file_candidate(key, record.revision, operation, entropy)?;
        Ok(prepared)
    }

    /// Rechecks the stored original candidate without signing, entropy or
    /// writes. Decoded workflow data never restores a runtime capability.
    pub fn reauthorize(
        &self,
        session: &ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
    ) -> Result<PreparedAdmission, IntentError> {
        let (operation, _) = self.load(session, caller, id)?;
        let (kernel, store) = session.parts()?;
        Self::requalify(kernel, store, caller, &operation)
    }

    fn requalify(
        kernel: &Kernel,
        store: &EncryptedStore<impl Repository>,
        caller: &Caller,
        operation: &FileOperation,
    ) -> Result<PreparedAdmission, IntentError> {
        let candidate = operation
            .candidate
            .as_ref()
            .ok_or(IntentError::UnpreparedOperation)?;
        kernel.check_file_fact_context_with_grant(
            caller,
            &candidate.encrypted.header.context,
            operation.write_grant.as_deref(),
        )?;
        let opened = crate::facts::open_original(kernel, store, candidate)?;
        if operation.fact.as_ref() != Some(opened.body()) {
            return Err(IntentError::InvalidOperation);
        }
        Ok(kernel.prepare_signed_file_admission(caller, &opened)?)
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
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
        if operation.fact.as_ref() != Some(prepared.fact().body()) {
            return Err(IntentError::InvalidOperation);
        }
        let candidate = operation
            .candidate
            .as_ref()
            .ok_or(IntentError::UnpreparedOperation)?;
        if candidate != prepared.fact().original() {
            return Err(IntentError::InvalidOperation);
        }
        if operation.committed {
            return Ok(operation.status(record.revision));
        }
        let subject = kernel.caller_subject(caller)?;
        let key = FileOperation::key(store, subject, id)?;
        operation.committed = true;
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
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
        Self::check_result(kernel, caller, &operation)?;
        Ok((operation, record))
    }

    pub(crate) fn check_result(
        kernel: &Kernel,
        caller: &Caller,
        operation: &FileOperation,
    ) -> Result<(), IntentError> {
        if operation.committed {
            let fact = operation
                .candidate
                .as_ref()
                .ok_or(IntentError::InvalidOperation)?;
            let target = operation.intent.target();
            let handle = kernel.open_read(caller, target.domain, target.resource, &[])?;
            let opened = kernel.read_fact(&handle, fact.id())?;
            if opened.original() != fact || operation.fact.as_ref() != Some(opened.body()) {
                return Err(IntentError::InvalidOperation);
            }
        }
        Ok(())
    }

    pub(crate) fn resolve(
        kernel: &Kernel,
        caller: &Caller,
        intent: &FileWriteIntent,
    ) -> Result<FileVersionProposal, RuleError> {
        let target = intent.target();
        let (profile, parents, version) = match intent {
            FileWriteIntent::Create {
                profile,
                content,
                write_policy,
                ..
            } => (
                *profile,
                Vec::new(),
                FileVersion::genesis(content.clone(), *write_policy),
            ),
            FileWriteIntent::Save { base, content, .. } => {
                let handle = kernel.open_read(caller, target.domain, target.resource, &[])?;
                let base = kernel.read_fact(&handle, base.fact_id())?;
                if !matches!(base.body().metadata, ResourceMetadata::File(_)) {
                    return Err(RuleError::WrongResourceKind);
                }
                (
                    base.body().profile,
                    vec![base.id()],
                    FileVersion::next(content.clone(), None),
                )
            }
            FileWriteIntent::Restore { source, .. } => {
                let handle = kernel.open_read(caller, target.domain, target.resource, &[])?;
                let source = kernel.read_fact(&handle, source.fact_id())?;
                let ResourceMetadata::File(version) = &source.body().metadata else {
                    return Err(RuleError::WrongResourceKind);
                };
                let current = kernel
                    .file_history(&handle)?
                    .current()
                    .ok_or(RuleError::MissingResource(target))?;
                let mut version = version.clone();
                version.adopted_from = Some(source.id());
                // Restoring a genesis version into a non-genesis fact must drop its genesis policy.
                version.write_policy = None;
                (source.body().profile, vec![current], version)
            }
            FileWriteIntent::Merge {
                parents, content, ..
            } => {
                if parents.as_slice().is_empty() {
                    return Err(RuleError::InvalidResourceMetadata);
                }
                let handle = kernel.open_read(caller, target.domain, target.resource, &[])?;
                let mut expected_profile = None;
                let mut parent_ids = Vec::with_capacity(parents.as_slice().len());
                for parent in parents.as_slice() {
                    let fact = kernel.read_fact(&handle, parent.fact_id())?;
                    if !matches!(fact.body().metadata, ResourceMetadata::File(_)) {
                        return Err(RuleError::WrongResourceKind);
                    }
                    match expected_profile {
                        None => expected_profile = Some(fact.body().profile),
                        Some(profile) if profile == fact.body().profile => {}
                        Some(_) => return Err(RuleError::InvalidResourceMetadata),
                    }
                    parent_ids.push(fact.id());
                }
                (
                    expected_profile.ok_or(RuleError::InvalidResourceMetadata)?,
                    parent_ids,
                    FileVersion::next(content.clone(), None),
                )
            }
        };
        Ok(FileVersionProposal {
            target,
            profile,
            parents: CanonicalSet::new(parents),
            version,
        })
    }

    pub(crate) fn check_access(
        kernel: &Kernel,
        caller: &Caller,
        intent: &FileWriteIntent,
        write_grant: Option<&SignedGrantV1>,
    ) -> Result<(), RuleError> {
        let target = intent.target();
        if let Some(grant) = write_grant {
            kernel.check_write_resource_grant(caller, target, grant)?;
        }
        kernel.open_read(caller, target.domain, target.resource, &[])?;
        if !intent.valid_binding() {
            return Err(RuleError::InvalidResourceMetadata);
        }
        Ok(())
    }
}
