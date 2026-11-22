use protocol_crypto::{
    CryptoError, DomainIndexKey, EntropySource, HpkeReceivingKey, ManagementSigner,
    ManagementSigningKey, ProtectablePrivateKey,
};
use protocol_types::local::RecordRevision;
use protocol_types::{AccessDomainId, IntentNonce, ProtocolProfileId};
use replica_kernel::authority::DomainGenesis;
use replica_kernel::repository::Repository;
use replica_kernel::{
    Caller, ControlTransition, DomainIndexHandle, PreparedKeyDistribution, RuleError,
};

use super::ResourceSession;
use crate::domain_index::{DomainIndexObservation, PURPOSE, StoredDomainIndexKey};
use crate::journal::SessionEvent;
use crate::{DomainIndexStatus, IntentError, PrivateKeyBinding};

impl<R: Repository> ResourceSession<R> {
    /// Use only confirmed original index material, even while the next phase
    /// is waiting for keys. No missing-key generation, signing, persistence or
    /// CryptoReady is implied by this isolated preparation.
    pub fn prepare_key_distribution_with_stored_index(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedKeyDistribution, IntentError> {
        let kernel = self.kernel()?;
        kernel.check_key_distribution_authority(caller, domain)?;
        let handle = kernel.open_domain_index_handle(caller, domain)?;
        let index = self.load_domain_index_key(caller, &handle)?;
        Ok(kernel.prepare_key_distribution(caller, domain, profile, nonce, &index, entropy)?)
    }

    pub fn cache_current_domain_index_key_with_stored_key(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainIndexStatus, IntentError> {
        self.kernel()?.open_phase_secret_handle(caller, domain)?;
        let is_public_read = self.kernel()?.authority(domain)?.visibility()
            == protocol_types::DomainVisibility::PublicRead;
        if is_public_read {
            return self.cache_current_domain_index_key_with_guard(
                caller,
                domain,
                None,
                entropy,
                &mut |_| Ok(()),
            );
        }
        let receiving = self.local_receiving_key(caller)?;
        self.cache_current_domain_index_key(caller, domain, &receiving, entropy)
    }

    /// Persist original random material and its signed genesis together before
    /// acknowledging local creation. Observing someone else's genesis remains
    /// the ordinary control path and does not invent a missing index key.
    pub fn create_domain_with_index(
        &mut self,
        caller: &Caller,
        genesis: &DomainGenesis,
        index: &DomainIndexKey,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainIndexStatus, IntentError> {
        self.create_domain_with_material(caller, genesis, index, None, entropy)
    }

    pub(crate) fn create_domain_with_management(
        &mut self,
        caller: &Caller,
        genesis: &DomainGenesis,
        index: &DomainIndexKey,
        management: &ManagementSigningKey,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainIndexStatus, IntentError> {
        if management.scope() != genesis.manager.scope
            || management.public_key() != genesis.manager.public_key
            || genesis.manager.host != genesis.owner.subject
        {
            return Err(IntentError::InvalidPrivateKey);
        }
        self.create_domain_with_material(caller, genesis, index, Some(management), entropy)
    }

    fn create_domain_with_material(
        &mut self,
        caller: &Caller,
        genesis: &DomainGenesis,
        index: &DomainIndexKey,
        management: Option<&ManagementSigningKey>,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainIndexStatus, IntentError> {
        let (kernel, store) = self.parts()?;
        if kernel.caller_subject(caller)? != genesis.owner.subject {
            return Err(RuleError::WrongSubject.into());
        }
        if index.domain() != genesis.domain {
            return Err(CryptoError::DomainMismatch.into());
        }
        if !index.verify_commitment(genesis.index_commitment) {
            return Err(CryptoError::IndexCommitmentMismatch.into());
        }
        let binding = replica_kernel::keys::DomainIndexBinding {
            domain: genesis.domain,
            genesis: genesis.id(),
            commitment: genesis.index_commitment,
        };
        let status = DomainIndexStatus {
            binding: binding.clone(),
            revision: RecordRevision::FIRST,
        };
        if let Ok(authority) = kernel.authority(genesis.domain) {
            let handle = kernel.open_domain_index_handle(caller, genesis.domain)?;
            if authority.domain_index_binding() != &binding {
                return Err(IntentError::InvalidDomainIndexKey);
            }
            self.load_domain_index_key(caller, &handle)?;
            if let Some(management) = management {
                PrivateKeyBinding {
                    subject: genesis.owner.subject,
                    key: management.local_key_id(),
                }
                .load::<ManagementSigningKey>(store)?
                .ok_or(IntentError::UnknownPrivateKey)?;
            }
            return Ok(status);
        }
        let key = StoredDomainIndexKey::key(store, &binding)?;
        let record = StoredDomainIndexKey {
            binding,
            key: DomainIndexKey::from_bytes(index.domain(), *index.expose_secret()),
        };
        let mut writes = vec![store.prepare_write(key, PURPOSE, None, &record, entropy)?];
        if let Some(management) = management {
            let binding = PrivateKeyBinding {
                subject: genesis.owner.subject,
                key: management.local_key_id(),
            };
            writes.push(store.prepare_private_key(
                binding.record_key(store)?,
                management,
                entropy,
            )?);
        }
        self.kernel.create_domain(caller, genesis)?;
        self.persist_event(
            SessionEvent::Control(ControlTransition::CreateDomain(Box::new(genesis.clone()))),
            writes,
            entropy,
        )?;
        Ok(status)
    }

    /// Authenticate this device's exact current envelope even on an idempotent
    /// receipt. A valid HPKE ciphertext cannot replace the genesis commitment.
    pub fn cache_current_domain_index_key(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        receiving: &HpkeReceivingKey,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainIndexStatus, IntentError> {
        self.cache_current_domain_index_key_with_guard(
            caller,
            domain,
            Some(receiving),
            entropy,
            &mut |_| Ok(()),
        )
    }

    pub(super) fn cache_current_domain_index_key_with_guard(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        receiving: Option<&HpkeReceivingKey>,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&replica_kernel::Kernel) -> Result<(), IntentError>,
    ) -> Result<DomainIndexStatus, IntentError> {
        let (kernel, store) = self.parts()?;
        guard(kernel)?;
        let handle = kernel.open_domain_index_handle(caller, domain)?;
        let binding = kernel.domain_index_binding(&handle)?.clone();
        let index = if kernel.authority(domain)?.visibility()
            == protocol_types::DomainVisibility::PublicRead
        {
            kernel.open_public_read_domain_index(caller, domain)?
        } else {
            let receiving = receiving.ok_or(RuleError::NotAuthorized)?;
            kernel.decrypt_domain_index_key(&handle, receiving)?
        };
        let phase = kernel.open_phase_secret_handle(caller, domain)?;
        let source = kernel.phase_secret_binding(&phase)?.clone();
        let status = DomainIndexStatus {
            binding: binding.clone(),
            revision: RecordRevision::FIRST,
        };
        if StoredDomainIndexKey::load_with_guard(store, &binding, &mut || guard(kernel))?.is_some()
        {
            return Ok(status);
        }
        let key = StoredDomainIndexKey::key(store, &binding)?;
        let record = StoredDomainIndexKey {
            binding,
            key: index,
        };
        guard(kernel)?;
        let write = store.prepare_write(key, PURPOSE, None, &record, entropy);
        guard(kernel)?;
        let write = write?;
        self.persist_event_with_guard(
            SessionEvent::CacheDomainIndex(DomainIndexObservation {
                subject: handle.subject(),
                binding: record.binding,
                source,
            }),
            vec![write],
            None,
            entropy,
            guard,
        )?;
        Ok(status)
    }

    /// Stable local material does not depend on completing the next phase.
    /// Current read qualification is still checked before any repository IO.
    pub fn load_domain_index_key(
        &self,
        caller: &Caller,
        handle: &DomainIndexHandle,
    ) -> Result<DomainIndexKey, IntentError> {
        let (kernel, store) = self.parts()?;
        if kernel.caller_subject(caller)? != handle.subject() {
            return Err(RuleError::WrongSubject.into());
        }
        let binding = kernel.domain_index_binding(handle)?;
        Ok(StoredDomainIndexKey::load(store, binding)?
            .ok_or(IntentError::UnknownDomainIndexKey)?
            .key)
    }
}
