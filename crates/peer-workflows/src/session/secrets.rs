use protocol_crypto::{EntropySource, HpkeReceivingKey, PhaseSecret};
use protocol_types::local::RecordRevision;
use protocol_types::{AccessDomainId, DomainControlId};
use replica_kernel::keys::PhaseSecretBinding;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, PhaseSecretHandle, RuleError, Subject};

use super::ResourceSession;
use crate::journal::{SessionEntry, SessionEvent};
use crate::secrets::{
    HistoricalPhaseSecretObservation, PURPOSE, PhaseMaterialObservation, PhaseSecretObservation,
    StoredPhaseSecret,
};
use crate::{IntentError, PhaseSecretStatus};

#[derive(Clone, Copy)]
pub(super) enum PhaseMaterialSource {
    Current,
    Policy(DomainControlId),
    HistoryGrant(DomainControlId),
}

impl<R: Repository> ResourceSession<R> {
    pub(super) fn confirm_replayed_phase_material(
        &self,
        entry: &SessionEntry,
    ) -> Result<(), IntentError> {
        let binding = match &entry.event {
            SessionEvent::CachePhaseSecret(observation) => &observation.binding,
            SessionEvent::CacheHistoricalPhaseSecret(observation) => &observation.binding,
            SessionEvent::CachePhaseMaterial(observation) => &observation.binding,
            _ => return Ok(()),
        };
        let key = StoredPhaseSecret::key(&self.store, binding)?;
        let (revision, fingerprint) = entry
            .effects
            .get(&key)
            .ok_or(IntentError::InvalidSessionState)?;
        if *revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidSessionState);
        }
        self.store.verify_effect(key, *revision, *fingerprint)
    }

    pub fn cache_current_phase_secret_with_stored_key(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        self.kernel()?.open_phase_secret_handle(caller, domain)?;
        let receiving = self.local_receiving_key(caller)?;
        self.cache_current_phase_secret(caller, domain, &receiving, entropy)
    }

    /// Open only this device's envelope in the current verified complete
    /// distribution. Keep one immutable installation-encrypted material record
    /// and its original observation/effect in the existing session transaction.
    pub fn cache_current_phase_secret(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        receiving: &HpkeReceivingKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        let kernel = self.kernel()?;
        let handle = kernel.open_phase_secret_handle(caller, domain)?;
        let binding = kernel.phase_secret_binding(&handle)?.clone();
        let secret = kernel.decrypt_phase_secret(&handle, receiving)?;
        self.cache_received_phase_secret(
            handle.subject(),
            binding,
            secret,
            PhaseMaterialSource::Current,
            entropy,
        )
    }

    pub fn cache_current_phase_material_with_stored_key(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        self.kernel()?.phase_material_evidence(caller, domain)?;
        let receiving = self.local_receiving_key(caller)?;
        self.cache_current_phase_material(caller, domain, &receiving, entropy)
    }

    /// Install this device's signed material for metadata validation while the
    /// current head may await seals. Ordinary handles and CryptoReady keep their
    /// original completion checks; this returns only a protected-record status.
    pub fn cache_current_phase_material(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        receiving: &HpkeReceivingKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        let evidence = self.kernel()?.phase_material_evidence(caller, domain)?;
        let binding = evidence.binding.clone();
        let secret = evidence.decrypt(receiving)?;
        self.cache_received_phase_secret(
            caller.subject(),
            binding,
            secret,
            PhaseMaterialSource::Current,
            entropy,
        )
    }

    pub fn cache_phase_material_at_with_stored_key(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        policy: DomainControlId,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        self.kernel()?
            .phase_material_evidence_at(caller, domain, policy)?;
        let receiving = self.local_receiving_key(caller)?;
        self.cache_phase_material_at(caller, domain, policy, &receiving, entropy)
    }

    /// Receive this device's original selected-ancestor envelope. The explicit
    /// policy is replayed in the same journal; it grants no historical output.
    pub fn cache_phase_material_at(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        policy: DomainControlId,
        receiving: &HpkeReceivingKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        let evidence = self
            .kernel()?
            .phase_material_evidence_at(caller, domain, policy)?;
        let binding = evidence.binding.clone();
        let secret = evidence.decrypt(receiving)?;
        self.cache_received_phase_secret(
            caller.subject(),
            binding,
            secret,
            PhaseMaterialSource::Policy(policy),
            entropy,
        )
    }

    pub(super) fn cache_received_phase_secret(
        &mut self,
        subject: Subject,
        binding: PhaseSecretBinding,
        secret: PhaseSecret,
        source: PhaseMaterialSource,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseSecretStatus, IntentError> {
        self.cache_received_phase_secret_with_guard(
            subject,
            binding,
            secret,
            source,
            entropy,
            &mut |_| Ok(()),
        )
    }

    pub(super) fn cache_received_phase_secret_with_guard(
        &mut self,
        subject: Subject,
        binding: PhaseSecretBinding,
        secret: PhaseSecret,
        source: PhaseMaterialSource,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&replica_kernel::Kernel) -> Result<(), IntentError>,
    ) -> Result<PhaseSecretStatus, IntentError> {
        let (kernel, store) = self.parts()?;
        let status = PhaseSecretStatus {
            binding: binding.clone(),
            revision: RecordRevision::FIRST,
        };
        if let Some(stored) =
            StoredPhaseSecret::load_with_guard(store, &binding, &mut || guard(kernel))?
        {
            if !stored.secret.same_secret(&secret) {
                return Err(IntentError::InvalidPhaseSecret);
            }
            return Ok(status);
        }
        let key = StoredPhaseSecret::key(store, &binding)?;
        let record = StoredPhaseSecret { binding, secret };
        guard(&self.kernel)?;
        let write = store.prepare_write(key, PURPOSE, None, &record, entropy);
        guard(&self.kernel)?;
        let write = write?;
        let event = match source {
            PhaseMaterialSource::HistoryGrant(grant) => {
                SessionEvent::CacheHistoricalPhaseSecret(HistoricalPhaseSecretObservation {
                    subject,
                    grant,
                    binding: record.binding,
                })
            }
            PhaseMaterialSource::Current => {
                SessionEvent::CachePhaseSecret(PhaseSecretObservation {
                    subject,
                    binding: record.binding,
                })
            }
            PhaseMaterialSource::Policy(policy) => {
                SessionEvent::CachePhaseMaterial(PhaseMaterialObservation {
                    subject,
                    policy,
                    binding: record.binding,
                })
            }
        };
        self.persist_event_with_guard(event, vec![write], None, entropy, guard)?;
        Ok(status)
    }

    /// Recheck current caller and runtime qualification before touching the
    /// material record. Returning a key does not authorize subsequent output;
    /// its host must cancel users and drop secret values at its lock boundary.
    pub fn load_phase_secret(
        &self,
        caller: &Caller,
        handle: &PhaseSecretHandle,
    ) -> Result<PhaseSecret, IntentError> {
        let (kernel, store) = self.parts()?;
        if kernel.caller_subject(caller)? != handle.subject() {
            return Err(RuleError::WrongSubject.into());
        }
        let binding = kernel.phase_secret_binding(handle)?;
        Ok(StoredPhaseSecret::load(store, binding)?
            .ok_or(IntentError::UnknownPhaseSecret)?
            .secret)
    }
}
