use std::collections::BTreeSet;

use protocol_crypto::{EntropySource, HpkeReceivingKey};
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, DomainControlId};
use replica_kernel::keys::{DomainIndexBinding, PhaseSecretBinding};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, DeviceSession, Kernel, RuleError};

use super::ResourceSession;
use super::secrets::PhaseMaterialSource;
use crate::IntentError;
use crate::domain_index::StoredDomainIndexKey;
use crate::secrets::StoredPhaseSecret;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DomainMaterialReconciliation {
    pub cached_phase_secrets: Vec<PhaseSecretBinding>,
    pub existing_phase_secrets: Vec<PhaseSecretBinding>,
    pub cached_domain_index: Option<DomainIndexBinding>,
    pub existing_domain_index: Option<DomainIndexBinding>,
}

struct MaterialSnapshot {
    head: DomainControlId,
    generation: u64,
    identity_generation: u64,
}

impl MaterialSnapshot {
    fn check(
        &self,
        kernel: &Kernel,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<(), IntentError> {
        let subject = kernel.caller_subject(caller)?;
        let authority = kernel.authority(domain)?;
        if authority.qualified_control()? != self.head
            || authority.generation() != self.generation
            || kernel.identity(subject.user)?.generation() != self.identity_generation
        {
            return Err(RuleError::StaleGeneration.into());
        }
        Ok(())
    }
}

impl<R: Repository> ResourceSession<R> {
    /// Receive eligible signed envelopes without granting read admission.
    /// Already durable material is checked before accessing private keys.
    pub fn reconcile_domain_materials(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainMaterialReconciliation, IntentError> {
        self.reconcile_domain_materials_with_guard(caller, domain, entropy, &mut |_| Ok(()))
    }

    /// Also binds material IO to the device session driving a replication round.
    pub fn reconcile_replica_domain_materials(
        &mut self,
        caller: &Caller,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainMaterialReconciliation, IntentError> {
        if caller.subject() != session.local_subject() {
            return Err(RuleError::WrongSubject.into());
        }
        self.reconcile_domain_materials_with_guard(caller, domain, entropy, &mut |kernel| {
            kernel.check_device_session(session, connection)?;
            Ok(())
        })
    }

    fn reconcile_domain_materials_with_guard(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
    ) -> Result<DomainMaterialReconciliation, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let kernel = self.kernel()?;
        guard(kernel)?;
        kernel.check_caller_local(caller)?;
        let subject = kernel.caller_subject(caller)?;
        let authority = kernel.authority(domain)?;
        let snapshot = MaterialSnapshot {
            head: authority.qualified_control()?,
            generation: authority.generation(),
            identity_generation: kernel.identity(subject.user)?.generation(),
        };
        let policies = authority.selected_phase_key_policies()?;
        let grants = authority.selected_history_grants()?;
        let mut result = DomainMaterialReconciliation::default();
        let mut seen = BTreeSet::new();
        let mut receiving: Option<HpkeReceivingKey> = None;
        let mut check = |kernel: &Kernel| {
            snapshot.check(kernel, caller, domain)?;
            guard(kernel)
        };
        for source in policies
            .into_iter()
            .map(PhaseMaterialSource::Policy)
            .chain(grants.into_iter().map(PhaseMaterialSource::HistoryGrant))
            .chain(std::iter::once(PhaseMaterialSource::Current))
        {
            check(&self.kernel)?;
            let evidence: Result<_, RuleError> = match source {
                PhaseMaterialSource::Current => self
                    .kernel
                    .phase_material_evidence(caller, domain)
                    .and_then(|ev| {
                        let public = ev.open_public_read().transpose()?;
                        Ok((ev.binding.clone(), public))
                    }),
                PhaseMaterialSource::Policy(policy) => self
                    .kernel
                    .phase_material_evidence_at(caller, domain, policy)
                    .and_then(|ev| {
                        let public = ev.open_public_read().transpose()?;
                        Ok((ev.binding.clone(), public))
                    }),
                PhaseMaterialSource::HistoryGrant(grant) => self
                    .kernel
                    .history_material_evidence(caller, domain, grant)
                    .map(|ev| (ev.binding.clone(), None)),
            };
            let (binding, public_read_secret) = match evidence {
                Ok(pair) => pair,
                Err(RuleError::NotAuthorized | RuleError::WaitingKeys) => continue,
                Err(RuleError::StaleGeneration)
                    if matches!(
                        source,
                        PhaseMaterialSource::Policy(_) | PhaseMaterialSource::HistoryGrant(_)
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if !seen.insert(binding.to_canonical_bytes()) {
                continue;
            }
            if StoredPhaseSecret::load_with_guard(&self.store, &binding, &mut || {
                check(&self.kernel)
            })?
            .is_some()
            {
                result.existing_phase_secrets.push(binding);
                continue;
            }
            let secret = if let Some(secret) = public_read_secret {
                secret
            } else {
                let key = match receiving.as_ref() {
                    Some(key) => key,
                    None => {
                        receiving.insert(self.local_receiving_key_with_guard(caller, &mut check)?)
                    }
                };
                check(&self.kernel)?;
                match source {
                    PhaseMaterialSource::Current => self
                        .kernel
                        .phase_material_evidence(caller, domain)?
                        .decrypt(key)?,
                    PhaseMaterialSource::Policy(policy) => self
                        .kernel
                        .phase_material_evidence_at(caller, domain, policy)?
                        .decrypt(key)?,
                    PhaseMaterialSource::HistoryGrant(grant) => self
                        .kernel
                        .history_material_evidence(caller, domain, grant)?
                        .decrypt(key)?,
                }
            };
            self.cache_received_phase_secret_with_guard(
                subject,
                binding.clone(),
                secret,
                source,
                entropy,
                &mut check,
            )?;
            result.cached_phase_secrets.push(binding);
        }

        check(&self.kernel)?;
        let index = self.kernel.open_domain_index_handle(caller, domain);
        let handle = match index {
            Ok(handle) => Some(handle),
            Err(RuleError::NotAuthorized | RuleError::WaitingSeal | RuleError::WaitingKeys) => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(handle) = handle {
            match self.kernel.open_phase_secret_handle(caller, domain) {
                Ok(_) => {
                    let binding = self.kernel.domain_index_binding(&handle)?.clone();
                    let is_public_read = self.kernel.authority(domain)?.visibility()
                        == protocol_types::DomainVisibility::PublicRead;
                    check(&self.kernel)?;
                    if StoredDomainIndexKey::load_with_guard(&self.store, &binding, &mut || {
                        check(&self.kernel)
                    })?
                    .is_some()
                    {
                        result.existing_domain_index = Some(binding);
                    } else if is_public_read {
                        self.cache_current_domain_index_key_with_guard(
                            caller, domain, None, entropy, &mut check,
                        )?;
                        result.cached_domain_index = Some(binding);
                    } else {
                        if receiving.is_none() {
                            receiving =
                                Some(self.local_receiving_key_with_guard(caller, &mut check)?);
                        }
                        self.cache_current_domain_index_key_with_guard(
                            caller,
                            domain,
                            receiving.as_ref(),
                            entropy,
                            &mut check,
                        )?;
                        result.cached_domain_index = Some(binding);
                    }
                }
                Err(RuleError::NotAuthorized | RuleError::WaitingSeal | RuleError::WaitingKeys) => {
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(result)
    }
}
