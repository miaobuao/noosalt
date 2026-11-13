use std::collections::BTreeMap;

use resource_core::files::{FileVersion, FileVersionProposal, ResourceFact, ResourceMetadata};
use resource_core::repository::{Repository, StoredRecord};
use resource_core::{Caller, FileWritePlan, Kernel, PreparedAdmission, RuleError};
use resource_crypto::{DeviceSigner, EntropySource, LocalStoreKey};
use resource_types::intent::FileWriteIntent;
use resource_types::local::RecordRevision;
use resource_types::{CanonicalSet, IntentDigest, LocalRecordId, LocalStoreId, OperationId};

use crate::IntentError;
use crate::operation::FileOperation;
use crate::store::OperationStore;

/// Durable workflow stages, not body/key availability or file-save receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileOperationStage {
    Submitted,
    /// A fixed metadata proposal, not readiness to publish or a saved file.
    Planned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileOperationStatus {
    pub id: OperationId,
    pub request: IntentDigest,
    pub stage: FileOperationStage,
    pub revision: RecordRevision,
}

impl FileOperation {
    fn status(&self, revision: RecordRevision) -> FileOperationStatus {
        FileOperationStatus {
            id: self.id,
            request: self.intent.digest(),
            stage: if self.fact.is_some() {
                FileOperationStage::Planned
            } else {
                FileOperationStage::Submitted
            },
            revision,
        }
    }
}

/// Retries are scoped to the authenticated device subject and operation ID.
/// No operation state advances shared metadata; only the kernel can admit it.
pub struct FileIntentService<R: Repository> {
    store: OperationStore<R>,
    plans: BTreeMap<LocalRecordId, FileWritePlan>,
}

impl<R: Repository> FileIntentService<R> {
    /// Requires an installation K_store already protected by its host.
    pub fn create(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IntentError> {
        Ok(Self {
            store: OperationStore::create(repository, store, key, entropy)?,
            plans: BTreeMap::new(),
        })
    }

    /// Restores workflow data only. The host must restore control evidence and
    /// invalidate old sessions before reopening resource services.
    pub fn open(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
    ) -> Result<Self, IntentError> {
        Ok(Self {
            store: OperationStore::open(repository, store, key)?,
            plans: BTreeMap::new(),
        })
    }

    pub fn recover(&mut self) -> Result<(), IntentError> {
        self.plans.clear();
        self.store.recover()
    }

    /// Closing the unlocked workflow drops its K_store copy and live plans.
    pub fn into_repository(self) -> R {
        self.store.into_repository()
    }

    pub fn submit(
        &mut self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
        intent: FileWriteIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<FileOperationStatus, IntentError> {
        let subject = kernel.caller_subject(caller)?;
        let key = self.store.operation_key(subject, id)?;
        if let Some((operation, record)) = self.store.read_operation(key, subject, id)? {
            Self::check_access(kernel, caller, &operation.intent)?;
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
        };
        self.store.write_operation(key, None, &operation, entropy)?;
        Ok(operation.status(RecordRevision::FIRST))
    }

    pub fn observe(
        &self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
    ) -> Result<FileOperationStatus, IntentError> {
        let (operation, record) = self.load(kernel, caller, id)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        Ok(operation.status(record.revision))
    }

    /// Once prepared, a retry never silently rebases or replaces a stale plan.
    /// Signing/admitting it separately rechecks the kernel's current generations.
    pub fn prepare(
        &mut self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<&FileWritePlan, IntentError> {
        let (mut operation, record) = self.load(kernel, caller, id)?;
        let key = self.store.operation_key(operation.subject, id)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        if operation.fact.is_none() {
            let proposal = Self::resolve(kernel, caller, &operation.intent)?;
            let plan = kernel.plan_file_version(caller, &proposal)?;
            operation.fact = Some(plan.fact().clone());
            self.store
                .write_operation(key, Some(record.revision), &operation, entropy)?;
            self.plans.insert(key, plan);
        }
        self.plans
            .get(&key)
            .ok_or(IntentError::NeedsReauthorization)
    }

    /// A controlled read of fixed data, never a recovered capability.
    pub fn fixed_fact(
        &self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
    ) -> Result<ResourceFact, IntentError> {
        let (operation, _) = self.load(kernel, caller, id)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        operation.fact.ok_or(IntentError::UnplannedOperation)
    }

    /// A host recovery step, not a user prompt. Rechecks current qualification
    /// and legal ancestry without changing any fixed fact byte or policy.
    pub fn reauthorize(
        &self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
        signer: &impl DeviceSigner,
    ) -> Result<PreparedAdmission, IntentError> {
        let fact = self.fixed_fact(kernel, caller, id)?;
        Ok(kernel.prepare_fixed_file_admission(caller, &fact, signer)?)
    }

    fn load(
        &self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
    ) -> Result<(FileOperation, StoredRecord), IntentError> {
        let subject = kernel.caller_subject(caller)?;
        let key = self.store.operation_key(subject, id)?;
        self.store
            .read_operation(key, subject, id)?
            .ok_or(IntentError::UnknownOperation)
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
                    root: content.root,
                    length: content.length,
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
                        root: content.root,
                        length: content.length,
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
        Ok(())
    }
}
