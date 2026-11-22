use std::sync::Arc;

use protocol_crypto::{DeviceSigner, DeviceSigningKey, EntropySource, ManagementSigner};
use protocol_types::control::ControlScope;
use protocol_types::local::LocalPrivateKeyId;
use protocol_types::{AccessDomainId, DomainControlId, OperationId};
use replica_kernel::authority::{DomainChange, DomainProposal};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlRecord, Request, RuleError, SignedRequest};

use super::ResourceSession;
use crate::control_work::{
    DomainControlWorkIntent, DomainControlWorkKind, DomainControlWorkStatus, IndexedDomainControl,
    PreparedDomainControl,
};
use crate::journal::SessionEvent;
use crate::store::EncryptedStore;
use crate::{IntentError, PrivateKeyBinding};

impl<R: Repository> ResourceSession<R> {
    pub(super) fn prepare_domain_control_work(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: DomainControlWorkIntent,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainControlWorkStatus, IntentError> {
        self.prepare_domain_control_work_with(caller, id, intent, entropy, |_, body| {
            Ok(SignedRequest::sign(body, signer)?)
        })
    }

    pub(super) fn prepare_domain_control_work_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: DomainControlWorkIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainControlWorkStatus, IntentError> {
        self.prepare_domain_control_work_with(caller, id, intent, entropy, |store, body| {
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

    fn prepare_domain_control_work_with(
        &mut self,
        caller: &Caller,
        id: OperationId,
        intent: DomainControlWorkIntent,
        entropy: &mut impl EntropySource,
        sign: impl FnOnce(
            &EncryptedStore<R>,
            Request<DomainProposal>,
        ) -> Result<SignedRequest<DomainProposal>, IntentError>,
    ) -> Result<DomainControlWorkStatus, IntentError> {
        let (kernel, store) = self.parts()?;
        let subject = kernel.caller_subject(caller)?;
        if let Some(indexed) = self.control_work.get(subject, id) {
            kernel
                .authority(indexed.preparation.intent.domain())?
                .can_read(subject.user)?;
            if indexed.preparation.intent != intent {
                return Err(IntentError::OperationConflict);
            }
            return Ok(indexed.status);
        }
        kernel.check_key_distribution_authority(caller, intent.domain())?;
        if intent.seal().domain() != intent.domain() {
            return Err(RuleError::WrongScope.into());
        }
        let authority = kernel.authority(intent.domain())?;
        if authority.current_control()? != intent.base() {
            return Err(RuleError::StaleGeneration.into());
        }
        let term = authority.manager()?.term;
        let requester = kernel
            .identity(subject.user)?
            .current_device(subject.device)?
            .reference();
        let mut extra_writes = Vec::new();
        let change = match &intent {
            DomainControlWorkIntent::Rotation(intent) => {
                let prepared = self.prepare_key_distribution_with_stored_index(
                    caller,
                    intent.domain,
                    intent.profile,
                    intent.nonce,
                    entropy,
                )?;
                if prepared.distribution().is_external() {
                    let Some(tree) = prepared.shards() else {
                        return Err(RuleError::RecipientsMismatch.into());
                    };
                    extra_writes.extend(crate::key_shards::prepare_tree_writes(
                        store,
                        prepared.distribution().id(),
                        tree,
                        entropy,
                    )?);
                }
                DomainChange::RotateSecret {
                    distribution: Box::new(prepared.distribution().clone()),
                }
            }
            DomainControlWorkIntent::HistoryGrant(intent) => DomainChange::GrantHistory {
                grant: Box::new(self.prepare_history_key_grant_with_stored_secret(
                    caller,
                    &intent.plan,
                    entropy,
                )?),
            },
        };
        let request = sign(
            store,
            Request {
                scope: ControlScope::Domain(intent.domain()),
                predecessor: intent.base(),
                term,
                requester,
                nonce: intent.nonce(),
                action: DomainProposal {
                    change,
                    seal: intent.seal().commitment(),
                },
            },
        )?;
        let preparation = Arc::new(PreparedDomainControl {
            id,
            intent,
            request,
        });
        let status = self.control_work.record(&preparation, &self.kernel)?;
        self.persist_event(
            SessionEvent::PrepareDomainControl(preparation),
            extra_writes,
            entropy,
        )?;
        Ok(status)
    }

    pub(super) fn prepared_domain_control(
        &self,
        caller: &Caller,
        id: OperationId,
        kind: DomainControlWorkKind,
    ) -> Result<&IndexedDomainControl, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let indexed = self
            .control_work
            .get(subject, id)
            .ok_or(IntentError::UnknownOperation)?;
        kernel
            .authority(indexed.preparation.intent.domain())?
            .can_read(subject.user)?;
        if indexed.preparation.intent.kind() != kind {
            return Err(IntentError::OperationConflict);
        }
        Ok(indexed)
    }

    pub(super) fn issue_prepared_domain_control(
        &mut self,
        caller: &Caller,
        id: OperationId,
        kind: DomainControlWorkKind,
        signer: &impl ManagementSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        let request = self
            .prepared_domain_control(caller, id, kind)?
            .preparation
            .request
            .clone();
        self.issue_domain_control(caller, request, signer, entropy)
    }

    pub(super) fn issue_prepared_domain_control_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        kind: DomainControlWorkKind,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        let request = self
            .prepared_domain_control(caller, id, kind)?
            .preparation
            .request
            .clone();
        self.issue_domain_control_with_stored_key(caller, request, entropy)
    }

    pub(super) fn complete_prepared_domain_control_with_stored_key(
        &mut self,
        caller: &Caller,
        id: OperationId,
        kind: DomainControlWorkKind,
        entropy: &mut impl EntropySource,
    ) -> Result<(AccessDomainId, DomainControlId), IntentError> {
        let domain = self
            .prepared_domain_control(caller, id, kind)?
            .preparation
            .intent
            .domain();
        let seal = self
            .prepared_domain_control(caller, id, kind)?
            .preparation
            .intent
            .seal()
            .clone();
        let record =
            self.issue_prepared_domain_control_with_stored_key(caller, id, kind, entropy)?;
        let control = DomainControlId::from_object_id(record.object_id());
        self.finish_domain(domain, control, &seal, entropy)?;
        if self.kernel()?.authority(domain)?.current_control()? != control {
            return Err(RuleError::StaleGeneration.into());
        }
        Ok((domain, control))
    }
}
