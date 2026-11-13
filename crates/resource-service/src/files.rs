use std::collections::BTreeMap;
use std::fmt;

use resource_core::files::{FileVersion, FileVersionProposal, ResourceMetadata};
use resource_core::{Caller, FileWritePlan, Kernel, RuleError, Subject};
use resource_types::intent::FileWriteIntent;
use resource_types::{CanonicalSet, IntentDigest, OperationId};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntentError {
    Rule(RuleError),
    OperationConflict,
    UnknownOperation,
}

impl From<RuleError> for IntentError {
    fn from(error: RuleError) -> Self {
        Self::Rule(error)
    }
}

impl fmt::Display for IntentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for IntentError {}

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
}

struct FileOperation {
    intent: FileWriteIntent,
    plan: Option<FileWritePlan>,
}

impl FileOperation {
    fn status(&self, id: OperationId) -> FileOperationStatus {
        FileOperationStatus {
            id,
            request: self.intent.digest(),
            stage: if self.plan.is_some() {
                FileOperationStage::Planned
            } else {
                FileOperationStage::Submitted
            },
        }
    }
}

/// Retries are scoped to the authenticated device subject and operation ID.
/// No operation state advances shared metadata; only the kernel can admit it.
#[derive(Default)]
pub struct FileIntentService {
    operations: BTreeMap<(Subject, OperationId), FileOperation>,
}

impl FileIntentService {
    pub fn submit(
        &mut self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
        intent: FileWriteIntent,
    ) -> Result<FileOperationStatus, IntentError> {
        let key = (kernel.caller_subject(caller)?, id);
        if let Some(operation) = self.operations.get(&key) {
            Self::check_access(kernel, caller, &operation.intent)?;
            if operation.intent != intent {
                return Err(IntentError::OperationConflict);
            }
            return Ok(operation.status(id));
        }
        Self::check_access(kernel, caller, &intent)?;
        let operation = FileOperation { intent, plan: None };
        let status = operation.status(id);
        self.operations.insert(key, operation);
        Ok(status)
    }

    pub fn observe(
        &self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
    ) -> Result<FileOperationStatus, IntentError> {
        let key = (kernel.caller_subject(caller)?, id);
        let operation = self
            .operations
            .get(&key)
            .ok_or(IntentError::UnknownOperation)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        Ok(operation.status(id))
    }

    /// Once prepared, a retry never silently rebases or replaces a stale plan.
    /// Signing/admitting it separately rechecks the kernel's current generations.
    pub fn prepare(
        &mut self,
        kernel: &Kernel,
        caller: &Caller,
        id: OperationId,
    ) -> Result<&FileWritePlan, IntentError> {
        let key = (kernel.caller_subject(caller)?, id);
        let operation = self
            .operations
            .get_mut(&key)
            .ok_or(IntentError::UnknownOperation)?;
        Self::check_access(kernel, caller, &operation.intent)?;
        if operation.plan.is_none() {
            let proposal = Self::resolve(kernel, caller, &operation.intent)?;
            operation.plan = Some(kernel.plan_file_version(caller, &proposal)?);
        }
        Ok(operation.plan.as_ref().unwrap())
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
