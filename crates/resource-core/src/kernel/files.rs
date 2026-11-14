use std::sync::Arc;

use resource_crypto::DeviceSigner;
use resource_types::{FactId, ResourceRef};

use crate::files::{
    FileVersion, FileVersionProposal, ResourceFact, ResourceMetadata, SignedResourceFact,
};
use crate::{Caller, Kernel, PreparedAdmission, ReadHandle, RuleError, Subject};

use super::Generations;

/// A fixed, authorized metadata proposal. Keeping this plan across retries
/// preserves the observed base; it proves no body/key availability or durability.
pub struct FileWritePlan {
    fact: ResourceFact,
    caller: Subject,
    instance: [u8; 32],
    generations: Generations,
}

impl FileWritePlan {
    pub fn fact(&self) -> &ResourceFact {
        &self.fact
    }
}

/// Current read qualification bound to one eligible immutable version. It is
/// runtime-only and proves neither available bytes nor a collection lease.
///
/// ```compile_fail
/// use resource_core::FileReadHandle;
/// fn forge() -> FileReadHandle {
///     FileReadHandle { read: todo!(), version: todo!(), binding: todo!() }
/// }
/// ```
pub struct FileReadHandle {
    read: ReadHandle,
    version: FactId,
    // Keeping the old allocation alive prevents address reuse from reviving it.
    binding: Arc<()>,
}

impl FileReadHandle {
    pub fn subject(&self) -> Subject {
        self.read.caller
    }

    pub fn target(&self) -> ResourceRef {
        ResourceRef {
            domain: self.read.domain,
            resource: self.read.resource,
        }
    }

    pub fn version(&self) -> FactId {
        self.version
    }
}

impl Kernel {
    /// Eligibility and causal closure are checked once. Ordinary new versions
    /// cannot retarget this handle; a new genesis invalidates it conservatively.
    pub fn open_file_read(
        &self,
        caller: &Caller,
        target: ResourceRef,
        version: FactId,
    ) -> Result<FileReadHandle, RuleError> {
        let read = self.open_read(caller, target.domain, target.resource)?;
        let fact = self.read_fact(&read, version)?;
        if !matches!(fact.body.metadata, ResourceMetadata::File(_)) {
            return Err(RuleError::WrongResourceKind);
        }
        let authority = self.authority(target.domain)?;
        self.files.qualify_file_version(
            version,
            &authority.seal_basis(authority.current_control()?)?,
        )?;
        let binding = self
            .files
            .binding_revision(target.domain, target.resource)
            .ok_or(RuleError::MissingFact(version))?
            .clone();
        Ok(FileReadHandle {
            read,
            version,
            binding,
        })
    }

    /// Each controlled fragment checks current qualification and the resource
    /// binding marker, without scanning members or reordering file history.
    pub fn read_file_version(&self, handle: &FileReadHandle) -> Result<&FileVersion, RuleError> {
        self.check_read_handle(&handle.read)?;
        if !self
            .files
            .binding_revision(handle.read.domain, handle.read.resource)
            .is_some_and(|binding| Arc::ptr_eq(binding, &handle.binding))
        {
            return Err(RuleError::StaleGeneration);
        }
        let fact = self
            .files
            .fact(handle.version)
            .ok_or(RuleError::MissingFact(handle.version))?;
        let ResourceMetadata::File(version) = &fact.body.metadata else {
            return Err(RuleError::WrongResourceKind);
        };
        Ok(version)
    }

    /// Restored workflow data has no generations. Reauthorize the exact fixed
    /// candidate using current evidence, never by resolving user intent again.
    pub fn prepare_fixed_file_admission(
        &self,
        caller: &Caller,
        fixed: &ResourceFact,
        signer: &impl DeviceSigner,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_caller(caller)?;
        if fixed.author.subject != caller.subject {
            return Err(RuleError::WrongSubject);
        }
        let authority = self.authority(fixed.domain)?;
        authority.can_read(caller.subject.user)?;
        authority.can_edit(caller.subject.user)?;
        if !matches!(&fixed.metadata, ResourceMetadata::File(_)) {
            return Err(RuleError::WrongResourceKind);
        }
        let fact = SignedResourceFact::sign(fixed.clone(), signer)?;
        self.prepare_signed_file_admission(caller, &fact)
    }

    /// Requalify an original signed candidate without invoking a signer or
    /// resolving the user's intent again. No runtime credential is restored.
    pub fn prepare_signed_file_admission(
        &self,
        caller: &Caller,
        fact: &SignedResourceFact,
    ) -> Result<PreparedAdmission, RuleError> {
        let prepared = self.prepare_admission(caller, fact)?;
        self.validate_fixed_file_candidate(fact)?;
        Ok(prepared)
    }

    /// Validate a private preparation at its original journal position, without
    /// admitting metadata, retaining history or producing a live capability.
    pub fn replay_file_preparation(&self, fact: &SignedResourceFact) -> Result<(), RuleError> {
        self.validate_current_admission(fact)?;
        self.validate_fixed_file_candidate(fact)
    }

    fn validate_fixed_file_candidate(&self, fact: &SignedResourceFact) -> Result<(), RuleError> {
        let fixed = &fact.body;
        let ResourceMetadata::File(version) = &fixed.metadata else {
            return Err(RuleError::WrongResourceKind);
        };
        let authority = self.authority(fixed.domain)?;
        // An exact self-admitted genesis is an idempotent retry, not a second
        // creation. Other genesis candidates must still pass the normal gate.
        if !fixed.is_genesis() || self.files.fact(fact.id()).is_none() {
            self.files.validate_file_proposal(
                &FileVersionProposal {
                    target: resource_types::ResourceRef {
                        domain: fixed.domain,
                        resource: fixed.resource,
                    },
                    profile: fixed.profile,
                    parents: fixed.parents.clone(),
                    version: version.clone(),
                },
                authority.seal_basis(authority.current_control()?)?,
            )?;
        }
        Ok(())
    }

    pub fn plan_file_version(
        &self,
        caller: &Caller,
        proposal: &FileVersionProposal,
    ) -> Result<FileWritePlan, RuleError> {
        self.check_caller(caller)?;
        let target = proposal.target;
        let authority = self.authority(target.domain)?;
        authority.can_read(caller.subject.user)?;
        authority.can_edit(caller.subject.user)?;
        let policy = authority.current_control()?;
        let author = self.current_subject(caller.subject)?.reference();
        self.files
            .validate_file_proposal(proposal, authority.seal_basis(policy)?)?;
        Ok(FileWritePlan {
            fact: ResourceFact {
                domain: target.domain,
                resource: target.resource,
                profile: proposal.profile,
                author,
                policy,
                parents: proposal.parents.clone(),
                metadata: ResourceMetadata::File(proposal.version.clone()),
            },
            caller: caller.subject,
            instance: self.instance,
            generations: self.generations(target.domain)?,
        })
    }

    /// This model admits metadata only. A host must not report a completed save
    /// or restore without independently establishing body/key and storage safety.
    pub fn prepare_file_plan_admission(
        &self,
        caller: &Caller,
        plan: &FileWritePlan,
        signer: &impl DeviceSigner,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_caller(caller)?;
        if caller.subject != plan.caller {
            return Err(RuleError::WrongSubject);
        }
        self.check_generations(plan.instance, plan.fact.domain, &plan.generations)?;
        let fact = SignedResourceFact::sign(plan.fact.clone(), signer)?;
        self.prepare_admission(caller, &fact)
    }
}
