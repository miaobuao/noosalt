use protocol_crypto::{DeviceSigner, EntropySource, ManagementSigner};
use protocol_types::OperationId;
use replica_kernel::authority::DomainProposal;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlRecord};

use super::ResourceSession;
use crate::control_work::{DomainControlWorkIntent, DomainControlWorkKind};
use crate::{CryptoReady, DomainRotationIntent, DomainRotationStatus, IntentError};

impl<R: Repository> ResourceSession<R> {
    /// Persist the original device-signed request, not a management signature.
    /// After issuance the host receives its own envelope through the ordinary
    /// confirmed-material path, never from a private prepared secret copy.
    pub fn prepare_domain_rotation(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: DomainRotationIntent,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainRotationStatus, IntentError> {
        Ok(self
            .prepare_domain_control_work(
                caller,
                id,
                DomainControlWorkIntent::Rotation(intent),
                signer,
                entropy,
            )?
            .into())
    }

    /// Exact retries do not load a private key or consume entropy. A missing
    /// original index or signing key never authorizes replacement generation.
    pub fn prepare_domain_rotation_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: DomainRotationIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainRotationStatus, IntentError> {
        Ok(self
            .prepare_domain_control_work_with_stored_key(
                caller,
                id,
                DomainControlWorkIntent::Rotation(intent),
                entropy,
            )?
            .into())
    }

    /// Fixed work observation does not prove current signability or readiness.
    pub fn domain_rotation_status(
        &self,
        caller: &Caller,
        id: OperationId,
    ) -> Result<DomainRotationStatus, IntentError> {
        Ok(self
            .prepared_domain_control(caller, id, DomainControlWorkKind::Rotation)?
            .status
            .into())
    }

    pub fn issue_prepared_domain_rotation(
        &mut self,
        caller: &Caller,
        id: OperationId,
        signer: &impl ManagementSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        self.issue_prepared_domain_control(
            caller,
            id,
            DomainControlWorkKind::Rotation,
            signer,
            entropy,
        )
    }

    pub fn issue_prepared_domain_rotation_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        self.issue_prepared_domain_control_with_stored_key(
            caller,
            id,
            DomainControlWorkKind::Rotation,
            entropy,
        )
    }

    /// Resume original issuance, seal validation and material receipt. Each
    /// transaction keeps its original recovery; a later policy is not this work.
    pub fn advance_domain_rotation_with_stored_keys(
        &mut self,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<CryptoReady, IntentError> {
        let (domain, _) = self.complete_prepared_domain_control_with_stored_key(
            caller,
            id,
            DomainControlWorkKind::Rotation,
            entropy,
        )?;
        self.cache_current_phase_secret_with_stored_key(caller, domain, entropy)?;
        self.cache_current_domain_index_key_with_stored_key(caller, domain, entropy)?;
        self.open_crypto_ready(caller, domain)
    }
}
