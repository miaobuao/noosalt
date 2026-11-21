use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_crypto::{EntropySource, HpkeReceivingKey, PhaseSecret, seal_history_key_envelope};
use protocol_types::envelope::KeyEnvelopeV1;
use protocol_types::{AccessDomainId, CanonicalSet, DomainControlId, IntentNonce, UserId};

use super::keys::{envelope_for, recipient};
use super::{Caller, Generations, Kernel};
use crate::keys::{
    HistoryGrantPlan, HistoryGrantSource, HistoryKeyGrant, HistoryMaterialEvidence,
    PhaseSecretBinding, RecipientPlan,
};
use crate::{RuleError, Subject};

/// Current forwarding qualification for one completed explicit grant. This
/// holds only original encrypted bytes and cannot authorize a new grant.
pub struct HistoryKeyPublication {
    caller: Subject,
    instance: [u8; 32],
    domain: AccessDomainId,
    source: Arc<HistoryGrantSource>,
    generations: Generations,
}

/// A current recipient's access to one explicitly granted historical source.
/// Neither this capability nor the grant's completion is decoded from storage.
///
/// ```compile_fail
/// use replica_kernel::HistoricalPhaseSecretHandle;
/// fn forge() -> HistoricalPhaseSecretHandle { HistoricalPhaseSecretHandle { publication: todo!() } }
/// ```
pub struct HistoricalPhaseSecretHandle {
    publication: HistoryKeyPublication,
}

impl HistoricalPhaseSecretHandle {
    pub fn subject(&self) -> Subject {
        self.publication.caller
    }
}

impl Kernel {
    /// Plan the exact selected history and current target devices before any
    /// secret-store IO. This pure data is not a grant or signing capability.
    pub fn plan_history_key_grant(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        policy: DomainControlId,
        targets: &CanonicalSet<UserId>,
        nonce: IntentNonce,
    ) -> Result<HistoryGrantPlan, RuleError> {
        self.check_key_distribution_authority(caller, domain)?;
        let authority = self.authority(domain)?;
        let source = authority.historical_phase_secret_source(policy)?.clone();
        let mut identities = BTreeMap::new();
        for user in targets.as_slice() {
            identities.insert(*user, self.identity(*user)?.current_control()?);
        }
        let plan = HistoryGrantPlan {
            recipients: RecipientPlan {
                domain,
                base: authority.current_control()?,
                phase: source.context.phase,
                profile: source.context.profile,
                nonce,
                recipients: self.recipients_at(&identities)?,
                identities,
            },
            policy,
            source,
        };
        authority.check_history_grant_requester(caller.subject.user, &plan)?;
        Ok(plan)
    }

    /// Recheck the original plan and secret before generating any envelopes.
    /// No new phase secret, index key, control or completion is created here.
    pub fn prepare_history_key_grant(
        &self,
        caller: &Caller,
        plan: &HistoryGrantPlan,
        secret: &PhaseSecret,
        entropy: &mut impl EntropySource,
    ) -> Result<HistoryKeyGrant, RuleError> {
        self.check_history_key_grant_plan(caller, plan)?;
        if !secret.verify_commitment(&plan.source.context, plan.source.commitment) {
            return Err(protocol_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        let context = plan.context();
        let envelopes = plan
            .recipients
            .recipients
            .iter()
            .map(|recipient| seal_history_key_envelope(&context, recipient, secret, entropy))
            .collect::<Result<_, _>>()?;
        Ok(HistoryKeyGrant {
            plan: plan.clone(),
            envelopes,
        })
    }

    /// Data validation only, before protected-material IO. Preparation and
    /// signing recheck it; a decoded or previously checked plan is no token.
    pub fn check_history_key_grant_plan(
        &self,
        caller: &Caller,
        plan: &HistoryGrantPlan,
    ) -> Result<(), RuleError> {
        let recipients = &plan.recipients;
        self.check_key_distribution_authority(caller, recipients.domain)?;
        let authority = self.authority(recipients.domain)?;
        if recipients.base != authority.current_control()? {
            return Err(RuleError::StaleGeneration);
        }
        authority.check_history_grant_requester(caller.subject.user, plan)?;
        self.require_exact_current_recipients(recipients)
    }

    pub(super) fn validate_history_key_grant(
        &self,
        domain: AccessDomainId,
        grant: &HistoryKeyGrant,
    ) -> Result<(), RuleError> {
        let plan = &grant.plan.recipients;
        if plan.domain != domain
            || self.recipients_at(&plan.identities)? != plan.recipients
            || !plan
                .recipients
                .iter()
                .eq(grant.envelopes.iter().map(|envelope| &envelope.recipient))
        {
            return Err(RuleError::RecipientsMismatch);
        }
        Ok(())
    }

    pub fn open_history_key_publication(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        grant: DomainControlId,
    ) -> Result<HistoryKeyPublication, RuleError> {
        self.check_caller(caller)?;
        let source = self.current_history_grant(caller.subject, domain, grant)?;
        Ok(HistoryKeyPublication {
            caller: caller.subject,
            instance: self.instance,
            domain,
            source: Arc::clone(source),
            generations: self.generations(domain)?,
        })
    }

    pub fn history_key_envelope<'a>(
        &self,
        publication: &'a HistoryKeyPublication,
        target: Subject,
    ) -> Result<&'a KeyEnvelopeV1, RuleError> {
        self.check_history_key_publication(publication)?;
        envelope_for(&publication.source.grant.envelopes, target)
    }

    pub fn open_historical_phase_secret_handle(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        grant: DomainControlId,
    ) -> Result<HistoricalPhaseSecretHandle, RuleError> {
        let publication = self.open_history_key_publication(caller, domain, grant)?;
        envelope_for(&publication.source.grant.envelopes, caller.subject)?;
        Ok(HistoricalPhaseSecretHandle { publication })
    }

    pub fn historical_phase_secret_binding<'a>(
        &self,
        handle: &'a HistoricalPhaseSecretHandle,
    ) -> Result<&'a PhaseSecretBinding, RuleError> {
        self.check_history_key_publication(&handle.publication)?;
        Ok(&handle.publication.source.grant.plan.source)
    }

    pub fn decrypt_historical_phase_secret(
        &self,
        handle: &HistoricalPhaseSecretHandle,
        receiving: &HpkeReceivingKey,
    ) -> Result<PhaseSecret, RuleError> {
        let binding = self.historical_phase_secret_binding(handle)?;
        let source = &handle.publication.source;
        HistoryMaterialEvidence {
            binding,
            context: source.context(),
            recipient: recipient(&self.current_subject(handle.subject())?),
            envelope: envelope_for(&source.grant.envelopes, handle.subject())?,
        }
        .decrypt(receiving)
    }

    pub fn check_historical_phase_secret_observation(
        &self,
        subject: Subject,
        grant: DomainControlId,
        binding: &PhaseSecretBinding,
    ) -> Result<(), RuleError> {
        let source = self.history_material_source(subject, binding.context.domain, grant)?;
        if &source.grant.plan.source != binding {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    /// Receive this device's original encrypted material even when metadata
    /// seals are missing. No member latch, read or publication is granted.
    pub fn history_material_evidence(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        grant: DomainControlId,
    ) -> Result<HistoryMaterialEvidence<'_>, RuleError> {
        self.check_caller(caller)?;
        let source = self.history_material_source(caller.subject, domain, grant)?;
        Ok(HistoryMaterialEvidence {
            binding: &source.grant.plan.source,
            context: source.context(),
            recipient: recipient(&self.current_subject(caller.subject)?),
            envelope: envelope_for(&source.grant.envelopes, caller.subject)?,
        })
    }

    fn history_material_source(
        &self,
        subject: Subject,
        domain: AccessDomainId,
        grant: DomainControlId,
    ) -> Result<&Arc<HistoryGrantSource>, RuleError> {
        self.current_subject(subject)?;
        let source = self.authority(domain)?.history_material_source(grant)?;
        self.require_no_retired_recipients(&source.grant.plan.recipients)?;
        envelope_for(&source.grant.envelopes, subject)?;
        Ok(source)
    }

    fn current_history_grant(
        &self,
        subject: Subject,
        domain: AccessDomainId,
        grant: DomainControlId,
    ) -> Result<&Arc<HistoryGrantSource>, RuleError> {
        self.current_subject(subject)?;
        let authority = self.authority(domain)?;
        authority.can_read(subject.user)?;
        let source = authority.history_grant_source(grant)?;
        for target in source.grant.plan.recipients.identities.keys() {
            authority.can_read(*target)?;
        }
        self.require_no_retired_recipients(&source.grant.plan.recipients)?;
        Ok(source)
    }

    fn check_history_key_publication(
        &self,
        publication: &HistoryKeyPublication,
    ) -> Result<(), RuleError> {
        self.check_generations(
            publication.instance,
            publication.domain,
            &publication.generations,
        )?;
        self.current_subject(publication.caller)?;
        self.authority(publication.domain)?
            .can_read(publication.caller.user)
    }
}
