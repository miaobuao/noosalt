use std::sync::Arc;

use protocol_crypto::PhaseSecret;
use protocol_types::fact::FactContextV1;
use replica_kernel::files::{OpenedResourceFact, SignedResourceFact};
use replica_kernel::keys::PhaseSecretBinding;
use replica_kernel::repository::Repository;
use replica_kernel::{ControlTransition, Kernel};

use crate::IntentError;
use crate::secrets::StoredPhaseSecret;
use crate::store::EncryptedStore;

/// Per-replay cache of already verified/loaded phase secrets so cold-start
/// journal replay decodes each phase secret once instead of once per admitted fact.
pub(crate) struct PhaseSecretCache {
    entries: Vec<(PhaseSecretBinding, PhaseSecret)>,
}

impl PhaseSecretCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn get_or_load<'a>(
        &'a mut self,
        store: &EncryptedStore<impl Repository>,
        source: &PhaseSecretBinding,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<&'a PhaseSecret, IntentError> {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(binding, _)| binding == source)
        {
            return Ok(&self.entries[pos].1);
        }
        let secret = StoredPhaseSecret::load_with_guard(store, source, guard)?
            .ok_or(IntentError::UnknownPhaseSecret)?
            .secret;
        if !secret.verify_commitment(&source.context, source.commitment) {
            return Err(replica_kernel::RuleError::from(
                protocol_crypto::CryptoError::SecretCommitmentMismatch,
            )
            .into());
        }
        self.entries.push((source.clone(), secret));
        self.entries
            .last()
            .map(|(_, secret)| secret)
            .ok_or(IntentError::UnknownPhaseSecret)
    }
}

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

pub(crate) fn open_original_arc_cached(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    original: &Arc<SignedResourceFact>,
    cache: &mut PhaseSecretCache,
) -> Result<OpenedResourceFact, IntentError> {
    open_original_with_guard_inner(
        kernel,
        store,
        Arc::clone(original),
        Some(cache),
        true,
        &mut |_| Ok(()),
    )
}

pub(crate) fn open_original_from_snapshot_cached(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    original: &Arc<SignedResourceFact>,
    cache: &mut PhaseSecretCache,
) -> Result<OpenedResourceFact, IntentError> {
    open_original_with_guard_inner(
        kernel,
        store,
        Arc::clone(original),
        Some(cache),
        false,
        &mut |_| Ok(()),
    )
}

pub(crate) fn open_original_with_guard(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    original: &SignedResourceFact,
    guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
) -> Result<OpenedResourceFact, IntentError> {
    open_original_with_guard_inner(kernel, store, Arc::new(original.clone()), None, true, guard)
}

pub(crate) fn open_original_cached_with_guard(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    original: &SignedResourceFact,
    cache: &mut PhaseSecretCache,
    guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
) -> Result<OpenedResourceFact, IntentError> {
    open_original_with_guard_inner(
        kernel,
        store,
        Arc::new(original.clone()),
        Some(cache),
        true,
        guard,
    )
}

fn open_original_with_guard_inner(
    kernel: &Kernel,
    store: &EncryptedStore<impl Repository>,
    original: Arc<SignedResourceFact>,
    cache: Option<&mut PhaseSecretCache>,
    verify_signature: bool,
    guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
) -> Result<OpenedResourceFact, IntentError> {
    guard(kernel)?;
    let context = &original.encrypted.header.context;
    let evidence = kernel.historical_fact_evidence(context)?;
    let source = evidence.source();
    let open_fact = |secret: &PhaseSecret, commitment_prechecked: bool| {
        if verify_signature {
            OpenedResourceFact::open_arc(original, source, secret)
        } else if commitment_prechecked {
            OpenedResourceFact::open_from_authenticated_snapshot_arc_verified(
                original, source, secret,
            )
        } else {
            OpenedResourceFact::open_from_authenticated_snapshot_arc(original, source, secret)
        }
    };
    match cache {
        Some(cache) => {
            let secret = cache.get_or_load(store, source, &mut || guard(kernel))?;
            guard(kernel)?;
            Ok(open_fact(secret, true)?)
        }
        None => {
            let secret = StoredPhaseSecret::load_with_guard(store, source, &mut || guard(kernel))?
                .ok_or(IntentError::UnknownPhaseSecret)?
                .secret;
            guard(kernel)?;
            Ok(open_fact(&secret, false)?)
        }
    }
}

pub(crate) fn apply_control_cached(
    kernel: &mut Kernel,
    store: &EncryptedStore<impl Repository>,
    transition: &ControlTransition,
    cache: &mut PhaseSecretCache,
) -> Result<(), IntentError> {
    apply_control_with_guard_inner(kernel, store, transition, Some(cache), &mut |_| Ok(()))
}

pub(crate) fn apply_control_with_guard(
    kernel: &mut Kernel,
    store: &EncryptedStore<impl Repository>,
    transition: &ControlTransition,
    guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
) -> Result<(), IntentError> {
    apply_control_with_guard_inner(kernel, store, transition, None, guard)
}

fn apply_control_with_guard_inner(
    kernel: &mut Kernel,
    store: &EncryptedStore<impl Repository>,
    transition: &ControlTransition,
    mut cache: Option<&mut PhaseSecretCache>,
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
                let opened = open_original_with_guard_inner(
                    kernel,
                    store,
                    Arc::new(original.clone()),
                    cache.as_deref_mut(),
                    true,
                    guard,
                )?;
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
