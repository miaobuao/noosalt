use protocol_crypto::{DeviceSigner, EntropySource, PhaseSecret};
use protocol_types::fact::FactContextV1;
use protocol_types::{
    CanonicalSet, FactId, ProtocolProfileId, ResourceKind, ResourceRef, ResourceWritePolicy,
};

use crate::files::{LogFact, LogSegment, OpenedResourceFact, ResourceFact, ResourceMetadata};
use crate::{Caller, Kernel, PreparedAdmission, RuleError, Subject};

use super::Generations;

/// Fixed, authorized append-log metadata proposal preserving its observed causal
/// basis across retries.
pub struct LogWritePlan {
    fact: ResourceFact,
    caller: Subject,
    instance: [u8; 32],
    generations: Generations,
}

impl LogWritePlan {
    pub fn fact(&self) -> &ResourceFact {
        &self.fact
    }
}

impl Kernel {
    pub fn plan_log_initialize(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
    ) -> Result<LogWritePlan, RuleError> {
        self.plan_log_initialize_with_grant(caller, target, profile, write_policy, None)
    }

    pub fn plan_log_initialize_with_grant(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
        write_grant: Option<Box<crate::grants::SignedGrantV1>>,
    ) -> Result<LogWritePlan, RuleError> {
        self.plan_log_change(
            caller,
            target,
            profile,
            CanonicalSet::new(Vec::new()),
            LogFact::Initialize { write_policy },
            write_grant,
        )
    }

    pub fn plan_log_append(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: CanonicalSet<FactId>,
        segment: LogSegment,
    ) -> Result<LogWritePlan, RuleError> {
        self.plan_log_append_with_grant(caller, target, profile, parents, segment, None)
    }

    pub fn plan_log_append_with_grant(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: CanonicalSet<FactId>,
        segment: LogSegment,
        write_grant: Option<Box<crate::grants::SignedGrantV1>>,
    ) -> Result<LogWritePlan, RuleError> {
        self.plan_log_change(
            caller,
            target,
            profile,
            parents,
            LogFact::AppendSegment(segment),
            write_grant,
        )
    }

    fn plan_log_change(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: CanonicalSet<FactId>,
        log_fact: LogFact,
        write_grant: Option<Box<crate::grants::SignedGrantV1>>,
    ) -> Result<LogWritePlan, RuleError> {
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
        self.files.validate_log_proposal(
            target,
            profile,
            &parents,
            &log_fact,
            self.settled_basis(authority, policy, target.resource, &current_author)?,
            caller.subject,
            caller_role,
            has_valid_write_grant,
        )?;
        Ok(LogWritePlan {
            fact: ResourceFact {
                domain: target.domain,
                resource: target.resource,
                profile,
                author,
                policy,
                parents,
                metadata: ResourceMetadata::AppendLog(log_fact),
                write_grant,
            },
            caller: caller.subject,
            instance: self.instance,
            generations: self.generations(target.domain)?,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn prepare_log_admission(
        &self,
        caller: &Caller,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: CanonicalSet<FactId>,
        log_fact: LogFact,
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, RuleError> {
        let plan = self.plan_log_change(caller, target, profile, parents, log_fact, None)?;
        self.prepare_log_plan_admission(caller, &plan, secret, signer, entropy)
    }

    pub fn prepare_log_plan_admission(
        &self,
        caller: &Caller,
        plan: &LogWritePlan,
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_caller(caller)?;
        if caller.subject != plan.caller {
            return Err(RuleError::WrongSubject);
        }
        self.check_generations(plan.instance, plan.fact.domain, &plan.generations)?;
        self.prepare_fixed_log_admission(caller, &plan.fact, secret, signer, entropy)
    }

    pub fn prepare_fixed_log_admission(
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
            ResourceKind::AppendLog,
            fixed.write_grant.as_deref(),
        )?;
        let source = self.historical_phase_secret_source(fixed.domain, fixed.policy)?;
        let fact = OpenedResourceFact::seal(fixed.clone(), source, secret, signer, entropy)?;
        self.prepare_signed_log_admission(caller, &fact)
    }

    pub fn check_log_fact_context(
        &self,
        caller: &Caller,
        context: &FactContextV1,
    ) -> Result<(), RuleError> {
        self.check_fact_context(caller, context, ResourceKind::AppendLog)
    }

    pub fn check_log_fact_context_with_grant(
        &self,
        caller: &Caller,
        context: &FactContextV1,
        write_grant: Option<&crate::grants::SignedGrantV1>,
    ) -> Result<(), RuleError> {
        self.check_fact_context_with_grant(caller, context, ResourceKind::AppendLog, write_grant)
    }

    pub fn prepare_signed_log_admission(
        &self,
        caller: &Caller,
        fact: &OpenedResourceFact,
    ) -> Result<PreparedAdmission, RuleError> {
        let prepared = self.prepare_admission(caller, fact)?;
        self.validate_fixed_log_candidate(fact)?;
        Ok(prepared)
    }

    pub fn replay_log_preparation(&self, fact: &OpenedResourceFact) -> Result<(), RuleError> {
        self.validate_current_admission(fact)?;
        self.validate_fixed_log_candidate(fact)
    }

    fn validate_fixed_log_candidate(&self, fact: &OpenedResourceFact) -> Result<(), RuleError> {
        let fixed = fact.body();
        let ResourceMetadata::AppendLog(log_fact) = &fixed.metadata else {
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
            let control = authority.current_control()?;
            self.files.validate_log_proposal(
                ResourceRef {
                    domain: fixed.domain,
                    resource: fixed.resource,
                },
                fixed.profile,
                &fixed.parents,
                log_fact,
                self.settled_basis(authority, control, fixed.resource, &current_author)?,
                fixed.author.subject,
                author_role,
                has_valid_write_grant,
            )?;
        }
        Ok(())
    }
}
