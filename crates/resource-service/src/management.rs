use resource_core::authority::DomainProposal;
use resource_core::identity::DeviceChanges;
use resource_core::repository::{RecordWrite, Repository};
use resource_core::{
    Caller, ControlAction, ControlRecord, ControlTransition, Kernel, RuleError, SignedRequest,
};
use resource_crypto::{EntropySource, ManagementSigner};
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::local::LocalRecordPurpose;

use crate::store::EncryptedStore;
use crate::{IntentError, ResourceSession};

const PURPOSE: LocalRecordPurpose = LocalRecordPurpose::ManagementResult;

/// A private retry result, not authority or a second management history.
struct ManagementResult<A: ManagedAction> {
    record: ControlRecord<A>,
}

impl<A: ManagedAction> WireValue for ManagementResult<A> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        self.record.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let record = ControlRecord::<A>::decode(decoder)?;
        if !A::supports(record.request.body.scope) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { record })
    }
}

impl<R: Repository> ResourceSession<R> {
    /// Return the exact original signed result only after its evidence and
    /// retry record are durable together. A handoff closes the old local term
    /// before output; a retry neither signs again nor changes the request.
    /// This does not persist the management private key or prevent rollback of
    /// the entire installation to an otherwise valid old image.
    pub fn issue_user_control(
        &mut self,
        caller: &Caller,
        request: SignedRequest<DeviceChanges>,
        signer: &impl ManagementSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DeviceChanges>, IntentError> {
        self.issue_management_control(caller, request, signer, entropy)
    }

    /// Durably observe the control, not its seal or CryptoReady. A narrowing
    /// denies service before waiting for missing seal data; granting access
    /// still requires the ordinary explicit domain-completion path.
    pub fn issue_domain_control(
        &mut self,
        caller: &Caller,
        request: SignedRequest<DomainProposal>,
        signer: &impl ManagementSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<DomainProposal>, IntentError> {
        self.issue_management_control(caller, request, signer, entropy)
    }

    fn issue_management_control<A: ManagedAction>(
        &mut self,
        caller: &Caller,
        request: SignedRequest<A>,
        signer: &impl ManagementSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<ControlRecord<A>, IntentError> {
        let (kernel, store) = self.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let scope = request.body.scope;
        if !A::supports(scope) {
            return Err(RuleError::WrongScope.into());
        }
        match scope {
            ControlScope::User(user) if user != subject.user => {
                return Err(RuleError::WrongSubject.into());
            }
            ControlScope::Domain(domain) => kernel.authority(domain)?.can_read(subject.user)?,
            _ => {}
        }
        // A slot belongs to the scope/term/predecessor, never to a supplied
        // key or request digest that could allocate a second local successor.
        let key = store.record_key(PURPOSE, &locator(&request))?;
        if let Some((result, _)) = store.read::<ManagementResult<A>>(key, PURPOSE)? {
            let record = result.record;
            if record.request != request {
                return Err(IntentError::ManagementConflict);
            }
            if record.host.subject != subject {
                return Err(RuleError::WrongSubject.into());
            }
            if !A::is_known(kernel, &record)? {
                return Err(IntentError::InvalidManagementResult);
            }
            return Ok(record);
        }
        let record = A::sign_candidate(kernel, caller, request, signer)?;
        self.apply_issued_control(A::transition(record.clone()), entropy)?;
        Ok(record)
    }
}

pub(crate) fn prepare_result_write(
    store: &EncryptedStore<impl Repository>,
    transition: &ControlTransition,
    entropy: &mut impl EntropySource,
) -> Result<RecordWrite, IntentError> {
    fn prepare<A: ManagedAction>(
        store: &EncryptedStore<impl Repository>,
        record: &ControlRecord<A>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordWrite, IntentError> {
        let key = store.record_key(PURPOSE, &locator(&record.request))?;
        store.prepare_write(
            key,
            PURPOSE,
            None,
            &ManagementResult {
                record: record.clone(),
            },
            entropy,
        )
    }

    match transition {
        ControlTransition::ObserveUser(record) => prepare(store, record, entropy),
        ControlTransition::ObserveDomain(record) => prepare(store, record, entropy),
        _ => Err(IntentError::InvalidManagementResult),
    }
}

fn locator<A: ControlAction>(request: &SignedRequest<A>) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(4);
    SchemaVersion.encode(&mut encoder);
    request.body.scope.encode(&mut encoder);
    encoder.unsigned(request.body.term);
    request.body.predecessor.encode(&mut encoder);
    encoder.into_bytes()
}

trait ManagedAction: ControlAction + Clone + Eq {
    fn supports(scope: ControlScope) -> bool;
    fn sign_candidate(
        kernel: &Kernel,
        caller: &Caller,
        request: SignedRequest<Self>,
        signer: &impl ManagementSigner,
    ) -> Result<ControlRecord<Self>, RuleError>;
    fn transition(record: ControlRecord<Self>) -> ControlTransition;
    fn is_known(kernel: &Kernel, record: &ControlRecord<Self>) -> Result<bool, RuleError>;
}

impl ManagedAction for DeviceChanges {
    fn supports(scope: ControlScope) -> bool {
        matches!(scope, ControlScope::User(_))
    }

    fn sign_candidate(
        kernel: &Kernel,
        caller: &Caller,
        request: SignedRequest<Self>,
        signer: &impl ManagementSigner,
    ) -> Result<ControlRecord<Self>, RuleError> {
        kernel.sign_user_control_candidate(caller, request, signer)
    }

    fn transition(record: ControlRecord<Self>) -> ControlTransition {
        ControlTransition::ObserveUser(Box::new(record))
    }

    fn is_known(kernel: &Kernel, record: &ControlRecord<Self>) -> Result<bool, RuleError> {
        let ControlScope::User(user) = record.request.body.scope else {
            return Err(RuleError::WrongScope);
        };
        Ok(kernel
            .identity(user)?
            .has_control(resource_types::UserControlId::from_object_id(
                record.object_id(),
            )))
    }
}

impl ManagedAction for DomainProposal {
    fn supports(scope: ControlScope) -> bool {
        matches!(scope, ControlScope::Domain(_))
    }

    fn sign_candidate(
        kernel: &Kernel,
        caller: &Caller,
        request: SignedRequest<Self>,
        signer: &impl ManagementSigner,
    ) -> Result<ControlRecord<Self>, RuleError> {
        kernel.sign_domain_control_candidate(caller, request, signer)
    }

    fn transition(record: ControlRecord<Self>) -> ControlTransition {
        ControlTransition::ObserveDomain(Box::new(record))
    }

    fn is_known(kernel: &Kernel, record: &ControlRecord<Self>) -> Result<bool, RuleError> {
        let ControlScope::Domain(domain) = record.request.body.scope else {
            return Err(RuleError::WrongScope);
        };
        Ok(kernel
            .authority(domain)?
            .has_control(resource_types::DomainControlId::from_object_id(
                record.object_id(),
            )))
    }
}

#[cfg(test)]
mod tests;
