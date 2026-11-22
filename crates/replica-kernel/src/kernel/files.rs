use protocol_crypto::{DeviceSigner, EntropySource, PhaseSecret};
use protocol_types::fact::FactContextV1;
use protocol_types::seal::ResourceSealProof;
use protocol_types::{
    CanonicalSet, DomainControlId, FactId, ProtocolProfileId, ResourceKind, ResourceRef,
};

use crate::files::{
    DirectoryChange, FileVersion, FileVersionProposal, OpenedResourceFact, ResourceFact,
    ResourceHistoryBasis, ResourceMetadata,
};
use crate::lifetime::{Invalidated, Revision};
use crate::{Caller, Kernel, PreparedAdmission, RuleError, Subject};

use super::Generations;
use super::reading::ReadQualification;

/// Exact version and untrusted metadata evidence. This data carries no member,
/// source-disclosure, body-availability or runtime qualification credential.
#[derive(Clone, Copy)]
pub struct FileReadRequest<'a> {
    pub target: ResourceRef,
    pub version: FactId,
    pub proofs: &'a [(DomainControlId, ResourceSealProof)],
}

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

/// A fixed, authorized directory proposal preserving its observed causal basis.
pub struct DirectoryWritePlan {
    fact: ResourceFact,
    caller: Subject,
    instance: [u8; 32],
    generations: Generations,
}

impl DirectoryWritePlan {
    pub fn fact(&self) -> &ResourceFact {
        &self.fact
    }
}

/// Current read qualification bound to one eligible immutable version. It is
/// runtime-only and proves neither available bytes nor a collection lease.
///
/// ```compile_fail
/// use replica_kernel::FileReadHandle;
/// fn forge() -> FileReadHandle {
///     FileReadHandle { read: todo!(), version: todo!(), binding: todo!() }
/// }
/// ```
pub struct FileReadHandle {
    read: ReadQualification,
    version: FactId,
    // Keeping the old allocation alive prevents address reuse from reviving it.
    binding: Revision,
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

    pub(super) fn binding_invalidated(&self) -> Invalidated {
        self.binding.closed()
    }

    pub(super) fn invalidations(&self) -> [Invalidated; 3] {
        self.read.invalidations()
    }
}

impl Kernel {
    pub fn plan_directory_change(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: CanonicalSet<FactId>,
        change: DirectoryChange,
    ) -> Result<DirectoryWritePlan, RuleError> {
        self.plan_directory_change_with_grant(caller, target, profile, parents, change, None)
    }

    pub fn plan_directory_change_with_grant(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: CanonicalSet<FactId>,
        change: DirectoryChange,
        write_grant: Option<Box<crate::grants::SignedGrantV1>>,
    ) -> Result<DirectoryWritePlan, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(target.domain)?;
        authority.can_read_content(caller.subject.user)?;
        let caller_role = authority.current_role(caller.subject.user)?;
        let has_valid_write_grant = if let Some(grant) = write_grant.as_deref() {
            self.verify_live_write_grant(
                authority,
                target.domain,
                target.resource,
                caller.subject.user,
                grant,
            )?;
            true
        } else {
            false
        };
        if !has_valid_write_grant && !caller_role.can_edit() {
            return Err(RuleError::NotAuthorized);
        }
        let policy = authority.current_control()?;
        let source = self
            .current_phase_source(caller.subject, target.domain)?
            .binding();
        if source.context.profile != profile {
            return Err(RuleError::WrongScope);
        }
        let author = self.current_subject(caller.subject)?.reference();
        let current_author = |subject| self.current_subject(subject).is_ok();
        self.files.validate_directory_proposal(
            target,
            profile,
            &parents,
            &change,
            ResourceHistoryBasis::settled(
                authority.seal_basis(policy, target.resource)?,
                &current_author,
            ),
            caller.subject.user,
            caller_role,
            has_valid_write_grant,
        )?;
        Ok(DirectoryWritePlan {
            fact: ResourceFact {
                domain: target.domain,
                resource: target.resource,
                profile,
                author,
                policy,
                parents,
                metadata: ResourceMetadata::Directory(change),
                write_grant,
            },
            caller: caller.subject,
            instance: self.instance,
            generations: self.generations(target.domain)?,
        })
    }

    #[expect(clippy::too_many_arguments)]
    pub fn prepare_directory_admission(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: CanonicalSet<FactId>,
        change: DirectoryChange,
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, RuleError> {
        let plan = self.plan_directory_change(caller, target, profile, parents, change)?;
        self.prepare_directory_plan_admission(caller, &plan, secret, signer, entropy)
    }

    pub fn prepare_directory_plan_admission(
        &self,
        caller: &Caller,
        plan: &DirectoryWritePlan,
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_caller(caller)?;
        if caller.subject != plan.caller {
            return Err(RuleError::WrongSubject);
        }
        self.check_generations(plan.instance, plan.fact.domain, &plan.generations)?;
        self.prepare_fixed_directory_admission(caller, &plan.fact, secret, signer, entropy)
    }

    pub fn prepare_fixed_directory_admission(
        &self,
        caller: &Caller,
        fixed: &ResourceFact,
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_fact_context_with_grant(
            caller,
            &fixed.context(),
            ResourceKind::Directory,
            fixed.write_grant.as_deref(),
        )?;
        let source = self.historical_phase_secret_source(fixed.domain, fixed.policy)?;
        let fact = OpenedResourceFact::seal(fixed.clone(), source, secret, signer, entropy)?;
        self.prepare_signed_directory_admission(caller, &fact)
    }

    pub fn check_directory_fact_context(
        &self,
        caller: &Caller,
        context: &FactContextV1,
    ) -> Result<(), RuleError> {
        self.check_fact_context(caller, context, ResourceKind::Directory)
    }

    pub fn check_directory_fact_context_with_grant(
        &self,
        caller: &Caller,
        context: &FactContextV1,
        write_grant: Option<&crate::grants::SignedGrantV1>,
    ) -> Result<(), RuleError> {
        self.check_fact_context_with_grant(caller, context, ResourceKind::Directory, write_grant)
    }

    pub fn prepare_signed_directory_admission(
        &self,
        caller: &Caller,
        fact: &OpenedResourceFact,
    ) -> Result<PreparedAdmission, RuleError> {
        let prepared = self.prepare_admission(caller, fact)?;
        self.validate_fixed_directory_candidate(fact)?;
        Ok(prepared)
    }

    pub fn replay_directory_preparation(&self, fact: &OpenedResourceFact) -> Result<(), RuleError> {
        self.validate_current_admission(fact)?;
        self.validate_fixed_directory_candidate(fact)
    }

    fn validate_fixed_directory_candidate(
        &self,
        fact: &OpenedResourceFact,
    ) -> Result<(), RuleError> {
        let fixed = fact.body();
        let ResourceMetadata::Directory(change) = &fixed.metadata else {
            return Err(RuleError::WrongResourceKind);
        };
        let authority = self.authority(fixed.domain)?;
        let author_role = authority.current_role(fixed.author.subject.user)?;
        let has_valid_write_grant = if let Some(grant) = fixed.write_grant.as_deref() {
            self.verify_live_write_grant(
                authority,
                fixed.domain,
                fixed.resource,
                fixed.author.subject.user,
                grant,
            )?;
            true
        } else {
            false
        };
        let current_author = |subject| self.current_subject(subject).is_ok();
        if !fixed.is_genesis() || self.files.fact(fact.id()).is_none() {
            self.files.validate_directory_proposal(
                ResourceRef {
                    domain: fixed.domain,
                    resource: fixed.resource,
                },
                fixed.profile,
                &fixed.parents,
                change,
                ResourceHistoryBasis::settled(
                    authority.seal_basis(authority.current_control()?, fixed.resource)?,
                    &current_author,
                ),
                fixed.author.subject.user,
                author_role,
                has_valid_write_grant,
            )?;
        }
        Ok(())
    }

    /// Eligibility and causal closure are checked once. Ordinary new versions
    /// cannot retarget this handle; a new genesis invalidates it conservatively.
    pub fn open_file_read(
        &self,
        caller: &Caller,
        request: FileReadRequest<'_>,
    ) -> Result<FileReadHandle, RuleError> {
        let FileReadRequest {
            target,
            version,
            proofs,
        } = request;
        let read = self.open_read(caller, target.domain, target.resource, proofs)?;
        self.pin_file_read(read, version)
    }

    pub(super) fn pin_file_read(
        &self,
        read: super::ReadHandle,
        version: FactId,
    ) -> Result<FileReadHandle, RuleError> {
        let target = read.target();
        let fact = self.read_fact(&read, version)?;
        if !matches!(fact.body().metadata, ResourceMetadata::File(_)) {
            return Err(RuleError::WrongResourceKind);
        }
        let binding = self
            .files
            .binding_revision(target.domain, target.resource)
            .ok_or(RuleError::MissingFact(version))?
            .clone();
        Ok(FileReadHandle {
            // A fixed version needs only the compact invalidation guard after
            // qualification, not a retained copy of its entire proof prefix.
            read: read.into_qualification(),
            version,
            binding,
        })
    }

    /// Source disclosure and ancestry were qualified at opening. Each fragment
    /// checks the same control/identity generations and resource binding marker,
    /// without scanning members, grants or reordering file history.
    pub fn read_file_version(&self, handle: &FileReadHandle) -> Result<&FileVersion, RuleError> {
        self.check_read_qualification(&handle.read)?;
        if !self
            .files
            .binding_revision(handle.read.domain, handle.read.resource)
            .is_some_and(|binding| binding == &handle.binding)
        {
            return Err(RuleError::StaleGeneration);
        }
        let fact = self
            .files
            .fact(handle.version)
            .ok_or(RuleError::MissingFact(handle.version))?;
        let ResourceMetadata::File(version) = &fact.body().metadata else {
            return Err(RuleError::WrongResourceKind);
        };
        Ok(version)
    }

    /// Exact selected version and all its content-fact ancestors, once each,
    /// in canonical fact-ID order. Every source must be currently disclosable;
    /// failure returns no partial closure. Unrelated versions are not visited.
    ///
    /// These signed originals are not a runtime capability or a complete
    /// recovery bundle: control, identity, key material and body objects are
    /// separate dependencies. Recheck qualification before subsequent output.
    pub fn read_file_version_facts(
        &self,
        handle: &FileReadHandle,
    ) -> Result<Vec<&OpenedResourceFact>, RuleError> {
        self.read_file_version(handle)?;
        let authority = self.authority(handle.read.domain)?;
        // Qualification may stop at a verified seal. Original export must
        // include those ancestors too, through the existing complete DAG walk.
        let ids = self
            .files
            .causal_past(&CanonicalSet::new(vec![handle.version]))?;
        let mut facts = Vec::with_capacity(ids.len());
        for id in ids {
            let fact = self.files.fact(id).ok_or(RuleError::MissingFact(id))?;
            authority.can_disclose_source(handle.read.caller.user, fact.body().policy)?;
            facts.push(fact);
        }
        Ok(facts)
    }

    /// Restored workflow data has no generations. Reauthorize the exact fixed
    /// candidate using current evidence, never by resolving user intent again.
    pub fn prepare_fixed_file_admission(
        &self,
        caller: &Caller,
        fixed: &ResourceFact,
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_fact_context_with_grant(
            caller,
            &fixed.context(),
            ResourceKind::File,
            fixed.write_grant.as_deref(),
        )?;
        let source = self.historical_phase_secret_source(fixed.domain, fixed.policy)?;
        let fact = OpenedResourceFact::seal(fixed.clone(), source, secret, signer, entropy)?;
        self.prepare_signed_file_admission(caller, &fact)
    }

    /// Public preflight before protected phase-material IO. This produces no
    /// credential and validates no private payload; admission checks both.
    pub fn check_file_fact_context(
        &self,
        caller: &Caller,
        context: &FactContextV1,
    ) -> Result<(), RuleError> {
        self.check_fact_context(caller, context, ResourceKind::File)
    }

    pub fn check_file_fact_context_with_grant(
        &self,
        caller: &Caller,
        context: &FactContextV1,
        write_grant: Option<&crate::grants::SignedGrantV1>,
    ) -> Result<(), RuleError> {
        self.check_fact_context_with_grant(caller, context, ResourceKind::File, write_grant)
    }

    fn check_fact_context(
        &self,
        caller: &Caller,
        context: &FactContextV1,
        kind: ResourceKind,
    ) -> Result<(), RuleError> {
        self.check_fact_context_with_grant(caller, context, kind, None)
    }

    fn check_fact_context_with_grant(
        &self,
        caller: &Caller,
        context: &FactContextV1,
        kind: ResourceKind,
        write_grant: Option<&crate::grants::SignedGrantV1>,
    ) -> Result<(), RuleError> {
        self.check_caller(caller)?;
        if context.author.subject != caller.subject {
            return Err(RuleError::WrongSubject);
        }
        if context.kind != kind {
            return Err(RuleError::WrongResourceKind);
        }
        let authority = self.authority(context.domain)?;
        authority.can_read_content(caller.subject.user)?;
        let has_valid_write_grant = if let Some(grant) = write_grant {
            self.verify_live_write_grant(
                authority,
                context.domain,
                context.resource,
                caller.subject.user,
                grant,
            )?;
            true
        } else {
            false
        };
        if !has_valid_write_grant {
            authority.can_edit(caller.subject.user)?;
        }
        let authorization =
            authority.historical_writer(context.policy, &self.current_bound(context.author)?)?;
        if authorization.phase != authority.current_phase()? {
            return Err(RuleError::ClosedPhase);
        }
        if self
            .historical_phase_secret_source(context.domain, context.policy)?
            .context
            .profile
            != context.profile
        {
            return Err(RuleError::WrongScope);
        }
        self.current_phase_source(caller.subject, context.domain)?;
        Ok(())
    }

    /// Requalify an original signed candidate without invoking a signer or
    /// resolving the user's intent again. No runtime credential is restored.
    pub fn prepare_signed_file_admission(
        &self,
        caller: &Caller,
        fact: &OpenedResourceFact,
    ) -> Result<PreparedAdmission, RuleError> {
        let prepared = self.prepare_admission(caller, fact)?;
        self.validate_fixed_file_candidate(fact)?;
        Ok(prepared)
    }

    /// Validate a private preparation at its original journal position, without
    /// admitting metadata, retaining history or producing a live capability.
    pub fn replay_file_preparation(&self, fact: &OpenedResourceFact) -> Result<(), RuleError> {
        self.validate_current_admission(fact)?;
        self.validate_fixed_file_candidate(fact)
    }

    fn validate_fixed_file_candidate(&self, fact: &OpenedResourceFact) -> Result<(), RuleError> {
        let fixed = fact.body();
        let ResourceMetadata::File(version) = &fixed.metadata else {
            return Err(RuleError::WrongResourceKind);
        };
        let authority = self.authority(fixed.domain)?;
        let author_role = authority.current_role(fixed.author.subject.user)?;
        let has_valid_write_grant = if let Some(grant) = fixed.write_grant.as_deref() {
            self.verify_live_write_grant(
                authority,
                fixed.domain,
                fixed.resource,
                fixed.author.subject.user,
                grant,
            )?;
            true
        } else {
            false
        };
        let current_author = |subject| self.current_subject(subject).is_ok();
        // An exact self-admitted genesis is an idempotent retry, not a second
        // creation. Other genesis candidates must still pass the normal gate.
        if !fixed.is_genesis() || self.files.fact(fact.id()).is_none() {
            self.files.validate_file_proposal(
                &FileVersionProposal {
                    target: protocol_types::ResourceRef {
                        domain: fixed.domain,
                        resource: fixed.resource,
                    },
                    profile: fixed.profile,
                    parents: fixed.parents.clone(),
                    version: version.clone(),
                },
                ResourceHistoryBasis::settled(
                    authority.seal_basis(authority.current_control()?, fixed.resource)?,
                    &current_author,
                ),
                fixed.author.subject.user,
                author_role,
                has_valid_write_grant,
            )?;
        }
        Ok(())
    }

    pub fn plan_file_version(
        &self,
        caller: &Caller,
        proposal: &FileVersionProposal,
    ) -> Result<FileWritePlan, RuleError> {
        self.plan_file_version_with_grant(caller, proposal, None)
    }

    pub fn plan_file_version_with_grant(
        &self,
        caller: &Caller,
        proposal: &FileVersionProposal,
        write_grant: Option<Box<crate::grants::SignedGrantV1>>,
    ) -> Result<FileWritePlan, RuleError> {
        self.check_caller(caller)?;
        let target = proposal.target;
        let authority = self.authority(target.domain)?;
        authority.can_read_content(caller.subject.user)?;
        let caller_role = authority.current_role(caller.subject.user)?;
        let has_valid_write_grant = if let Some(grant) = write_grant.as_deref() {
            self.verify_live_write_grant(
                authority,
                target.domain,
                target.resource,
                caller.subject.user,
                grant,
            )?;
            true
        } else {
            false
        };
        if !has_valid_write_grant && !caller_role.can_edit() {
            return Err(RuleError::NotAuthorized);
        }
        let policy = authority.current_control()?;
        let author = self.current_subject(caller.subject)?.reference();
        let current_author = |subject| self.current_subject(subject).is_ok();
        let basis = ResourceHistoryBasis::settled(
            authority.seal_basis(policy, target.resource)?,
            &current_author,
        );
        self.files.validate_file_proposal(
            proposal,
            basis,
            caller.subject.user,
            caller_role,
            has_valid_write_grant,
        )?;
        Ok(FileWritePlan {
            fact: ResourceFact {
                domain: target.domain,
                resource: target.resource,
                profile: proposal.profile,
                author,
                policy,
                parents: proposal.parents.clone(),
                metadata: ResourceMetadata::File(proposal.version.clone()),
                write_grant,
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
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_caller(caller)?;
        if caller.subject != plan.caller {
            return Err(RuleError::WrongSubject);
        }
        self.check_generations(plan.instance, plan.fact.domain, &plan.generations)?;
        self.prepare_fixed_file_admission(caller, &plan.fact, secret, signer, entropy)
    }
}
