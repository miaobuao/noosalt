use protocol_crypto::{
    DeviceSigner, EntropySource, HpkeReceivingKey, ManagementSigner, PhaseSecret,
};
use protocol_types::{AccessDomainId, DomainControlId, OperationId};
use replica_kernel::authority::DomainProposal;
use replica_kernel::keys::{HistoryGrantPlan, HistoryKeyGrant};
use replica_kernel::repository::Repository;
use replica_kernel::{
    Caller, ControlRecord, HistoricalPhaseSecretHandle, HistoryKeyPublication, RuleError,
};

use super::ResourceSession;
use super::secrets::PhaseMaterialSource;
use crate::control_work::{DomainControlWorkIntent, DomainControlWorkKind};
use crate::secrets::StoredPhaseSecret;
use crate::{HistoryKeyGrantIntent, HistoryKeyGrantStatus, IntentError, PhaseSecretStatus};

impl<R: Repository> ResourceSession<R> {
    /// Persist only the exact signed request and its original envelopes. The
    /// existing source material is neither copied nor replaced by this work.
    pub fn prepare_history_key_grant(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: HistoryKeyGrantIntent,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<HistoryKeyGrantStatus, IntentError> {
        Ok(self
            .prepare_domain_control_work(
                caller,
                id,
                DomainControlWorkIntent::HistoryGrant(Box::new(intent)),
                signer,
                entropy,
            )?
            .into())
    }

    pub fn prepare_history_key_grant_with_stored_keys(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: HistoryKeyGrantIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<HistoryKeyGrantStatus, IntentError> {
        Ok(self
            .prepare_domain_control_work_with_stored_key(
                caller,
                id,
                DomainControlWorkIntent::HistoryGrant(Box::new(intent)),
                entropy,
            )?
            .into())
    }

    pub fn history_key_grant_status(
        &self,
        caller: &Caller,
        id: OperationId,
    ) -> Result<HistoryKeyGrantStatus, IntentError> {
        Ok(self
            .prepared_domain_control(caller, id, DomainControlWorkKind::HistoryGrant)?
            .status
            .into())
    }

    pub fn issue_prepared_history_key_grant(
        &mut self,
        caller: &Caller,
        id: OperationId,
        signer: &impl ManagementSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        self.issue_prepared_domain_control(
            caller,
            id,
            DomainControlWorkKind::HistoryGrant,
            signer,
            entropy,
        )
    }

    pub fn issue_prepared_history_key_grant_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        self.issue_prepared_domain_control_with_stored_key(
            caller,
            id,
            DomainControlWorkKind::HistoryGrant,
            entropy,
        )
    }

    /// Complete only this original grant and reopen current forwarding
    /// qualification. This is not evidence of remote delivery or receipt.
    pub fn advance_history_key_grant_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<HistoryKeyPublication, IntentError> {
        let (domain, control) = self.complete_prepared_domain_control_with_stored_key(
            caller,
            id,
            DomainControlWorkKind::HistoryGrant,
            entropy,
        )?;
        Ok(self
            .kernel()?
            .open_history_key_publication(caller, domain, control)?)
    }

    /// Verify selected history and the current management/target scope before
    /// reading the original confirmed secret. No replacement key generation or
    /// grant issuance is implied by this isolated envelope preparation.
    pub fn prepare_history_key_grant_with_stored_secret(
        &self,
        caller: &Caller,
        plan: &HistoryGrantPlan,
        entropy: &mut impl EntropySource,
    ) -> Result<HistoryKeyGrant, IntentError> {
        let (kernel, store) = self.parts()?;
        kernel.check_history_key_grant_plan(caller, plan)?;
        let secret = StoredPhaseSecret::load(store, &plan.source)?
            .ok_or(IntentError::UnknownPhaseSecret)?
            .secret;
        Ok(kernel.prepare_history_key_grant(caller, plan, &secret, entropy)?)
    }

    pub fn cache_historical_phase_secret_with_stored_key(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        grant: DomainControlId,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        self.kernel()?
            .history_material_evidence(caller, domain, grant)?;
        let receiving = self.local_receiving_key(caller)?;
        self.cache_historical_phase_secret(caller, domain, grant, &receiving, entropy)
    }

    /// Receipt preserves one original signed source for metadata validation.
    /// Pending seals may be completed later; cached bytes never grant reads,
    /// secret loading or forwarding through the ordinary output capabilities.
    pub fn cache_historical_phase_secret(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        grant: DomainControlId,
        receiving: &HpkeReceivingKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        let kernel = self.kernel()?;
        let evidence = kernel.history_material_evidence(caller, domain, grant)?;
        let binding = evidence.binding.clone();
        let secret = evidence.decrypt(receiving)?;
        self.cache_received_phase_secret(
            caller.subject(),
            binding,
            secret,
            PhaseMaterialSource::HistoryGrant(grant),
            entropy,
        )
    }

    /// The grant handle is fresh runtime qualification, not a decoded source.
    /// A returned key does not authorize any later output after invalidation.
    pub fn load_historical_phase_secret(
        &self,
        caller: &Caller,
        handle: &HistoricalPhaseSecretHandle,
    ) -> Result<PhaseSecret, IntentError> {
        let (kernel, store) = self.parts()?;
        if kernel.caller_subject(caller)? != handle.subject() {
            return Err(RuleError::WrongSubject.into());
        }
        let binding = kernel.historical_phase_secret_binding(handle)?;
        Ok(StoredPhaseSecret::load(store, binding)?
            .ok_or(IntentError::UnknownPhaseSecret)?
            .secret)
    }
}
