use std::sync::Arc;

use resource_core::authority::{DomainChange, DomainProposal};
use resource_core::repository::Repository;
use resource_core::{Caller, ControlRecord, Request, RuleError, SignedRequest};
use resource_crypto::{DeviceSigner, DeviceSigningKey, EntropySource, ManagementSigner};
use resource_types::control::ControlScope;
use resource_types::local::LocalPrivateKeyId;
use resource_types::{DomainControlId, OperationId};

use super::ResourceSession;
use crate::journal::SessionEvent;
use crate::rotation::{IndexedDomainRotation, PreparedDomainRotation};
use crate::store::EncryptedStore;
use crate::{
    CryptoReady, DomainRotationIntent, DomainRotationStatus, IntentError, PrivateKeyBinding,
};

impl<R: Repository> ResourceSession<R> {
    /// Persist the original device-signed request, not a management signature.
    /// No plaintext phase secret is retained: after issuance the host opens
    /// its own envelope through the ordinary confirmed-material path.
    pub fn prepare_domain_rotation(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: DomainRotationIntent,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainRotationStatus, IntentError> {
        self.prepare_domain_rotation_with(caller, id, intent, entropy, |_, body| {
            Ok(SignedRequest::sign(body, signer)?)
        })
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
        self.prepare_domain_rotation_with(caller, id, intent, entropy, |store, body| {
            let subject = body.requester.subject;
            let signer = PrivateKeyBinding {
                subject,
                key: LocalPrivateKeyId::DeviceSigning(subject.device),
            }
            .load::<DeviceSigningKey>(store)?
            .ok_or(IntentError::UnknownPrivateKey)?;
            Ok(SignedRequest::sign(body, &signer)?)
        })
    }

    fn prepare_domain_rotation_with(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: DomainRotationIntent,
        entropy: &mut impl EntropySource,
        sign: impl FnOnce(
            &EncryptedStore<R>,
            Request<DomainProposal>,
        ) -> Result<SignedRequest<DomainProposal>, IntentError>,
    ) -> Result<DomainRotationStatus, IntentError> {
        let (kernel, store) = self.parts()?;
        let subject = kernel.caller_subject(caller)?;
        if let Some(indexed) = self.rotations.get(subject, id) {
            let prepared = &indexed.preparation;
            kernel
                .authority(prepared.intent.domain)?
                .can_read(subject.user)?;
            if prepared.intent != intent {
                return Err(IntentError::OperationConflict);
            }
            return Ok(indexed.status);
        }
        kernel.check_key_distribution_authority(caller, intent.domain)?;
        let authority = kernel.authority(intent.domain)?;
        if authority.current_control()? != intent.base {
            return Err(RuleError::StaleGeneration.into());
        }
        let term = authority.manager()?.term;
        let requester = kernel
            .identity(subject.user)?
            .current_device(subject.device)?
            .reference();
        let distribution = self.prepare_key_distribution_with_stored_index(
            caller,
            intent.domain,
            intent.profile,
            intent.nonce,
            entropy,
        )?;
        let request = sign(
            store,
            Request {
                scope: ControlScope::Domain(intent.domain),
                predecessor: intent.base,
                term,
                requester,
                nonce: intent.nonce,
                action: DomainProposal {
                    change: DomainChange::RotateSecret {
                        distribution: Box::new(distribution.distribution().clone()),
                    },
                    seal: intent.seal.clone(),
                },
            },
        )?;
        let preparation = Arc::new(PreparedDomainRotation {
            id,
            intent,
            request,
        });
        let status = self.rotations.record(&preparation, &self.kernel)?;
        self.persist_event(
            SessionEvent::PrepareDomainRotation(preparation),
            Vec::new(),
            entropy,
        )?;
        Ok(status)
    }

    /// Observe fixed work, not its current signability or completion. Later
    /// signing and output recheck their own current authority and identity cuts.
    pub fn domain_rotation_status(
        &self,
        caller: &Caller,
        id: OperationId,
    ) -> Result<DomainRotationStatus, IntentError> {
        Ok(self.prepared_domain_rotation(caller, id)?.status)
    }

    pub fn issue_prepared_domain_rotation(
        &mut self,
        caller: &Caller,
        id: OperationId,
        signer: &impl ManagementSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        let request = self
            .prepared_domain_rotation(caller, id)?
            .preparation
            .request
            .clone();
        self.issue_domain_control(caller, request, signer, entropy)
    }

    pub fn issue_prepared_domain_rotation_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        let request = self
            .prepared_domain_rotation(caller, id)?
            .preparation
            .request
            .clone();
        self.issue_domain_control_with_stored_key(caller, request, entropy)
    }

    /// Resume original issuance, seal validation and material receipt. Every
    /// step uses the sole existing transaction path; uncertain steps require
    /// its original recovery. A later policy is never completed as this intent.
    pub fn advance_domain_rotation_with_stored_keys(
        &mut self,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<CryptoReady, IntentError> {
        let domain = self
            .prepared_domain_rotation(caller, id)?
            .preparation
            .intent
            .domain;
        let record = self.issue_prepared_domain_rotation_with_stored_key(caller, id, entropy)?;
        let control = DomainControlId::from_object_id(record.object_id());
        self.finish_domain(domain, control, entropy)?;
        if self.kernel()?.authority(domain)?.current_control()? != control {
            return Err(RuleError::StaleGeneration.into());
        }
        self.cache_current_phase_secret_with_stored_key(caller, domain, entropy)?;
        self.cache_current_domain_index_key_with_stored_key(caller, domain, entropy)?;
        self.open_crypto_ready(caller, domain)
    }

    fn prepared_domain_rotation(
        &self,
        caller: &Caller,
        id: OperationId,
    ) -> Result<&IndexedDomainRotation, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let prepared = self
            .rotations
            .get(subject, id)
            .ok_or(IntentError::UnknownOperation)?;
        kernel
            .authority(prepared.preparation.intent.domain)?
            .can_read(subject.user)?;
        Ok(prepared)
    }
}
