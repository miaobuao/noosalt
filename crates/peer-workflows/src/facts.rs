use protocol_crypto::PhaseSecret;
use protocol_types::fact::FactContextV1;
use replica_kernel::files::{OpenedResourceFact, SignedResourceFact};
use replica_kernel::repository::Repository;
use replica_kernel::{ControlTransition, Kernel};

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
    open_original_with_guard(kernel, store, original, &mut |_| Ok(()))
}

pub(crate) fn open_original_with_guard(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    original: &SignedResourceFact,
    guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
) -> Result<OpenedResourceFact, IntentError> {
    guard(kernel)?;
    let context = &original.encrypted.header.context;
    let evidence = kernel.historical_fact_evidence(context)?;
    let source = evidence.source();
    let secret = StoredPhaseSecret::load_with_guard(store, source, &mut || guard(kernel))?
        .ok_or(IntentError::UnknownPhaseSecret)?
        .secret;
    guard(kernel)?;
    Ok(OpenedResourceFact::open(original.clone(), source, &secret)?)
}

pub(crate) fn apply_control(
    kernel: &mut Kernel,
    store: &EncryptedStore<impl Repository>,
    transition: &ControlTransition,
) -> Result<(), IntentError> {
    apply_control_with_guard(kernel, store, transition, &mut |_| Ok(()))
}

pub(crate) fn apply_control_with_guard(
    kernel: &mut Kernel,
    store: &EncryptedStore<impl Repository>,
    transition: &ControlTransition,
    guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
) -> Result<(), IntentError> {
    guard(kernel)?;
    if let ControlTransition::FinishDomain {
        domain,
        control,
        facts,
    } = transition
    {
        kernel.check_domain_completion_evidence(*domain, *control, facts)?;
        // Replay may need to reopen originals not retained separately. Already
        // retained candidates are revalidated by Kernel::apply_control.
        for original in facts {
            let context = &original.encrypted.header.context;
            if !kernel.has_resource_fact(context.domain, context.resource, original.id())? {
                let opened = open_original_with_guard(kernel, store, original, guard)?;
                guard(kernel)?;
                kernel.retain_history_candidate(&opened)?;
            }
        }
    }
    guard(kernel)?;
    let mut preloaded_shards = Vec::new();
    match transition {
        ControlTransition::ObserveDomain(record) => {
            if let replica_kernel::authority::DomainChange::RotateSecret { distribution } =
                &record.request.body.action.change
                && distribution.is_external()
            {
                let dist_id = distribution.id();
                let mut users = [
                    record.host.subject.user,
                    record.request.body.requester.subject.user,
                ];
                users.sort();
                let mut prev = None;
                for user in users {
                    if prev == Some(user) {
                        continue;
                    }
                    prev = Some(user);
                    if let Some(proof) =
                        crate::key_shards::load_proof_for_user(store, dist_id, user, &mut || {
                            guard(kernel)
                        })?
                    {
                        preloaded_shards.push((distribution.domain, dist_id, proof));
                    }
                }
            }
        }
        ControlTransition::ObserveUser(record) => {
            let user = record.host.subject.user;
            let domains = kernel.domain_ids();
            for domain in domains {
                let candidate = kernel.authority(domain).ok().and_then(|authority| {
                    let (dist_id, dist) = authority.qualified_key_distribution()?;
                    if dist.is_external()
                        && authority
                            .installed_shard_index_for_user(dist_id, user)
                            .is_none()
                    {
                        Some(dist_id)
                    } else {
                        None
                    }
                });
                if let Some(dist_id) = candidate
                    && let Some(proof) =
                        crate::key_shards::load_proof_for_user(store, dist_id, user, &mut || {
                            guard(kernel)
                        })?
                {
                    preloaded_shards.push((domain, dist_id, proof));
                }
            }
        }
        _ => {}
    }
    guard(kernel)?;
    kernel.apply_control(transition)?;
    for (domain, dist_id, proof) in preloaded_shards {
        let _ = kernel.install_key_shard_proof(domain, dist_id, &proof)?;
    }
    Ok(())
}
