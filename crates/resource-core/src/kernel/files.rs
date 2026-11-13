use resource_crypto::DeviceSigner;

use crate::files::{FileVersionProposal, ResourceFact, ResourceMetadata, SignedResourceFact};
use crate::{Caller, Kernel, PreparedAdmission, RuleError, Subject};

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

impl Kernel {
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
        let ResourceMetadata::File(version) = &fixed.metadata else {
            return Err(RuleError::WrongResourceKind);
        };
        let fact = SignedResourceFact::sign(fixed.clone(), signer)?;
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
        self.prepare_admission(caller, &fact)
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
