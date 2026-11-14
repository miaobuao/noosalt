use resource_core::keys::{HistoryGrantPlan, HistoryKeyGrant};
use resource_core::repository::Repository;
use resource_core::{Caller, HistoricalPhaseSecretHandle, RuleError};
use resource_crypto::{EntropySource, HpkeReceivingKey, PhaseSecret};
use resource_types::{AccessDomainId, DomainControlId};

use super::ResourceSession;
use crate::secrets::StoredPhaseSecret;
use crate::{IntentError, PhaseSecretStatus};

impl<R: Repository> ResourceSession<R> {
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
            .open_historical_phase_secret_handle(caller, domain, grant)?;
        let receiving = self.local_receiving_key(caller)?;
        self.cache_historical_phase_secret(caller, domain, grant, &receiving, entropy)
    }

    pub fn cache_historical_phase_secret(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        grant: DomainControlId,
        receiving: &HpkeReceivingKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        let kernel = self.kernel()?;
        let handle = kernel.open_historical_phase_secret_handle(caller, domain, grant)?;
        let binding = kernel.historical_phase_secret_binding(&handle)?.clone();
        let secret = kernel.decrypt_historical_phase_secret(&handle, receiving)?;
        self.cache_received_phase_secret(handle.subject(), binding, secret, Some(grant), entropy)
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
