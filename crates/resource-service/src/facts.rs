use resource_core::files::{OpenedResourceFact, SignedResourceFact};
use resource_core::repository::Repository;
use resource_core::{ControlTransition, Kernel};
use resource_crypto::PhaseSecret;
use resource_types::fact::FactContextV1;

use crate::IntentError;
use crate::secrets::StoredPhaseSecret;
use crate::store::EncryptedStore;

/// Internal validation only. Public output and preparation must establish their
/// own current qualification before using historical material.
pub(crate) fn load_fact_secret(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    context: &FactContextV1,
) -> Result<PhaseSecret, IntentError> {
    let evidence = kernel.historical_fact_evidence(context)?;
    Ok(StoredPhaseSecret::load(store, evidence.source())?
        .ok_or(IntentError::UnknownPhaseSecret)?
        .secret)
}

pub(crate) fn open_original(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    original: &SignedResourceFact,
) -> Result<OpenedResourceFact, IntentError> {
    let context = &original.encrypted.header.context;
    let evidence = kernel.historical_fact_evidence(context)?;
    let source = evidence.source();
    let secret = StoredPhaseSecret::load(store, source)?
        .ok_or(IntentError::UnknownPhaseSecret)?
        .secret;
    Ok(OpenedResourceFact::open(original.clone(), source, &secret)?)
}

pub(crate) fn apply_control(
    kernel: &mut Kernel,
    store: &EncryptedStore<impl Repository>,
    transition: &ControlTransition,
) -> Result<(), IntentError> {
    if let ControlTransition::FinishDomain {
        domain,
        control,
        facts,
    } = transition
    {
        kernel.check_domain_completion_evidence(*domain, *control, facts)?;
        // The durable closure contains originals, never decoded validation
        // credentials. Reopen in its causal order before validating the seal.
        for original in facts {
            kernel.retain_history_candidate(&open_original(kernel, store, original)?)?;
        }
    }
    Ok(kernel.apply_control(transition)?)
}
