use std::collections::{BTreeMap, BTreeSet};

use resource_core::files::SignedResourceFact;
use resource_core::keys::{DomainIndexBinding, PhaseSecretBinding};
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::{
    Caller, HistoricalFileRecoveryInput, HistoricalPhaseMaterial, OpenedFileRecoveryBundle,
    RuleError, VerifiedHistoricalFileRecovery, open_file_recovery_bundle,
    seal_file_recovery_bundle, verify_historical_file_recovery,
};
use resource_crypto::{DomainIndexKey, EntropySource, PhaseSecret, RecoveryMaterialBinding};
use resource_identity::{IdentityError, RecoveryPhrase};
use resource_types::recovery::{EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1};
use resource_types::seal::ResourceSealProof;
use resource_types::{
    BackupId, CanonicalSet, DomainControlId, FactId, IdentityProfileId, ProtocolProfileId,
    UserControlId, UserId,
};

use super::{FileBodyCheck, ValidatedFileContentClosure};
use crate::secrets::StoredPhaseSecret;
use crate::{ControlEvidence, ControlEvidenceKey, IntentError, ResourceSession};

/// Original material for one exact signed distribution, shared by all content
/// facts that used it. This is secret data, not a continuing output capability.
pub struct FilePhaseRecoveryMaterial {
    binding: PhaseSecretBinding,
    secret: PhaseSecret,
}

impl FilePhaseRecoveryMaterial {
    pub fn binding(&self) -> &PhaseSecretBinding {
        &self.binding
    }

    pub fn secret(&self) -> &PhaseSecret {
        &self.secret
    }
}

/// Fresh checked content with the original keys needed to open its metadata
/// and selected body. Does not include control/identity evidence, older bodies,
/// device private keys, an installation key, or custodian authorization.
/// The host must protect these secrets and discard them at its lock boundary.
///
/// ```compile_fail
/// use resource_service::ValidatedFileRecoveryMaterial;
/// use resource_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> ValidatedFileRecoveryMaterial {
///     ValidatedFileRecoveryMaterial::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct ValidatedFileRecoveryMaterial {
    content: ValidatedFileContentClosure,
    index_binding: DomainIndexBinding,
    index: DomainIndexKey,
    phases: Vec<FilePhaseRecoveryMaterial>,
}

impl ValidatedFileRecoveryMaterial {
    pub fn content(&self) -> &ValidatedFileContentClosure {
        &self.content
    }

    pub fn index_binding(&self) -> &DomainIndexBinding {
        &self.index_binding
    }

    pub fn index(&self) -> &DomainIndexKey {
        &self.index
    }

    /// One entry per exact distribution, in canonical distribution-ID order.
    pub fn phases(&self) -> &[FilePhaseRecoveryMaterial] {
        &self.phases
    }
}

/// Fresh checked content, exact recovery key material, resource seal proofs,
/// co-sealed resource facts, and the deduplicated signed control and identity
/// originals needed to cold-verify authorship, phase bindings, seal lineage,
/// and the selected body without a live kernel.
///
/// Ordered by original local observation sequence and scoped to the minimal
/// `(settled_policy, reader_policy)` basis so unused later domain rotations
/// never leak. Excludes older version bodies, device private keys, installation
/// keys, and custodian upload authorization.
///
/// ```compile_fail
/// use resource_service::ValidatedFileRecoveryClosure;
/// use resource_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> ValidatedFileRecoveryClosure {
///     ValidatedFileRecoveryClosure::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct ValidatedFileRecoveryClosure {
    reader: UserId,
    settled_policy: DomainControlId,
    reader_policy: DomainControlId,
    material: ValidatedFileRecoveryMaterial,
    controls: Vec<ControlEvidence>,
    seal_proofs: Vec<(DomainControlId, ResourceSealProof)>,
    seal_facts: Vec<SignedResourceFact>,
}

impl ValidatedFileRecoveryClosure {
    pub fn reader(&self) -> UserId {
        self.reader
    }

    pub fn settled_policy(&self) -> DomainControlId {
        self.settled_policy
    }

    pub fn reader_policy(&self) -> DomainControlId {
        self.reader_policy
    }

    pub fn protocol_profile(&self) -> ProtocolProfileId {
        self.content().facts()[0].encrypted.header.context.profile
    }

    pub fn material(&self) -> &ValidatedFileRecoveryMaterial {
        &self.material
    }

    pub fn content(&self) -> &ValidatedFileContentClosure {
        self.material.content()
    }

    /// Exact causal and identity-frontier originals in local observation order.
    pub fn controls(&self) -> &[ControlEvidence] {
        &self.controls
    }

    /// Consecutive non-empty settled resource seal proofs followed by any
    /// pending seal proofs required to qualify `reader_policy`.
    pub fn seal_proofs(&self) -> &[(DomainControlId, ResourceSealProof)] {
        &self.seal_proofs
    }

    /// Resource facts claimed by `seal_proofs` outside `content().facts()`,
    /// once each in canonical fact-ID order.
    pub fn seal_facts(&self) -> &[SignedResourceFact] {
        &self.seal_facts
    }

    /// Cold-verify this exact historical recovery closure from scratch without
    /// consulting any live `Kernel` or session state.
    pub fn verify_historical(
        &self,
        binding: RecoveryMaterialBinding,
    ) -> Result<VerifiedHistoricalFileRecovery, RuleError> {
        if binding.user != self.reader {
            return Err(RuleError::WrongSubject);
        }
        let phases = self.historical_phases();
        verify_historical_file_recovery(self.historical_input(binding, &phases))
    }

    fn historical_phases(&self) -> Vec<HistoricalPhaseMaterial<'_>> {
        self.material
            .phases()
            .iter()
            .map(|phase| HistoricalPhaseMaterial {
                binding: phase.binding(),
                secret: phase.secret(),
            })
            .collect()
    }

    fn historical_input<'a>(
        &'a self,
        binding: RecoveryMaterialBinding,
        phases: &'a [HistoricalPhaseMaterial<'a>],
    ) -> HistoricalFileRecoveryInput<'a> {
        HistoricalFileRecoveryInput {
            binding,
            target: self.content().target(),
            version: self.content().version(),
            settled_policy: self.settled_policy,
            reader_policy: self.reader_policy,
            index_binding: self.material.index_binding(),
            index: self.material.index(),
            phases,
            controls: &self.controls,
            seal_proofs: &self.seal_proofs,
            content_facts: self.content().facts(),
            seal_facts: &self.seal_facts,
        }
    }
}

/// Cold-open and verify an `EncryptedRecoveryBundleV1` using an explicitly
/// imported `RecoveryPhrase` during a recovery ceremony, without persisting
/// root keys or requiring any `ResourceSession`.
pub fn open_file_recovery_bundle_with_phrase(
    phrase: &RecoveryPhrase,
    identity_profile: IdentityProfileId,
    expected: &RecoveryEnvelopeContextV1,
    bundle: &EncryptedRecoveryBundleV1,
) -> Result<OpenedFileRecoveryBundle, IntentError> {
    phrase
        .verify_user(expected.user)
        .map_err(|error| match error {
            IdentityError::UserMismatch => IntentError::Rule(RuleError::WrongSubject),
            IdentityError::Crypto(crypto) => IntentError::Crypto(crypto),
            _ => IntentError::InvalidRecoveryMaterial,
        })?;
    let key = phrase.recovery_receiving_key();
    let binding = RecoveryMaterialBinding {
        user: expected.user,
        profile: identity_profile,
        public_key: key.public_key(),
    };
    Ok(open_file_recovery_bundle(binding, expected, &key, bundle)?)
}

impl<R: Repository> ResourceSession<R> {
    /// Seal a fresh validated file recovery closure into an immutable
    /// `EncryptedRecoveryBundleV1` wrapped to the caller's verified genesis
    /// `RecoveryPublicKey`, without needing or persisting any root recovery
    /// phrase or `RecoveryReceivingKey`.
    ///
    /// Live caller qualification, store readiness, identity binding, and cold
    /// historical recoverability are all checked before consuming randomness.
    pub fn seal_file_recovery_bundle(
        &self,
        caller: &Caller,
        backup: BackupId,
        closure: &ValidatedFileRecoveryClosure,
        entropy: &mut impl EntropySource,
    ) -> Result<EncryptedRecoveryBundleV1, IntentError> {
        let (kernel, store) = self.parts()?;
        store.check_ready()?;
        let subject = kernel.caller_subject(caller)?;
        if subject.user != closure.reader() {
            return Err(RuleError::WrongSubject.into());
        }
        let identity = kernel.identity(subject.user)?;
        let binding = RecoveryMaterialBinding {
            user: identity.user(),
            profile: identity.profile(),
            public_key: identity.recovery_public_key(),
        };
        let phases = closure.historical_phases();
        Ok(seal_file_recovery_bundle(
            backup,
            closure.content().body(),
            closure.historical_input(binding, &phases),
            entropy,
        )?)
    }
    /// Consume a fresh body check and collect only its exact content sources.
    /// All ancestry disclosure is checked before protected-material IO. Missing
    /// material fails atomically; nothing is generated, received or persisted.
    /// Consumes the original check and releases or queues its lease cleanup.
    /// Protected-store failure closes output until ordinary recovery.
    pub fn finish_file_recovery_material_check(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: FileBodyCheck<'_>,
    ) -> Result<ValidatedFileRecoveryMaterial, IntentError> {
        self.finish_file_body_check_with(objects, caller, check, |session, version, _, body| {
            let content = session.file_content_closure(version, body)?;
            session.file_recovery_material_from_content(caller, content, &[])
        })
    }

    /// Consume a fresh body check and collect its exact content ancestry,
    /// recovery key material, resource seal proofs, co-sealed resource facts,
    /// and signed control/identity evidence closure.
    /// Qualification, full body authentication, and all source disclosure gates
    /// run before any protected-key or journal IO, and the runtime lease is
    /// always released.
    pub fn finish_file_recovery_closure_check(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: FileBodyCheck<'_>,
    ) -> Result<ValidatedFileRecoveryClosure, IntentError> {
        self.finish_file_body_check_with(
            objects,
            caller,
            check,
            |session, version, proofs, body| {
                let target = version.target();
                let reader = caller.subject().user;
                let plan = session
                    .kernel()?
                    .plan_file_recovery_basis(caller, version, proofs)?;
                let content = session.file_content_closure(version, body)?;

                let mut seal_proofs = Vec::with_capacity(
                    plan.settled_seal_controls.len() + plan.pending_seal_proofs.len(),
                );
                for &control in &plan.settled_seal_controls {
                    let index = match session.local_history_seal_index(target.domain, control) {
                        Ok(Some(index)) => index,
                        Ok(None) | Err(IntentError::InvalidSessionState) => {
                            let (_, store) = session.parts()?;
                            return Err(store.fail_session_state());
                        }
                        Err(error) => return Err(error),
                    };
                    seal_proofs.push((control, index.prove(target.resource)));
                }
                seal_proofs.extend(plan.pending_seal_proofs);

                let content_ids: BTreeSet<FactId> =
                    content.facts().iter().map(SignedResourceFact::id).collect();
                let mut claimed_seal_ids = BTreeSet::new();
                for (_, proof) in &seal_proofs {
                    claimed_seal_ids.extend(proof.facts.as_slice().iter().copied());
                }
                let extra_seal_ids =
                    CanonicalSet::new(claimed_seal_ids.difference(&content_ids).copied().collect());
                let seal_facts = if extra_seal_ids.as_slice().is_empty() {
                    Vec::new()
                } else {
                    session.kernel()?.read_disclosable_resource_facts(
                        caller,
                        target,
                        plan.settled_policy,
                        plan.reader_policy,
                        &extra_seal_ids,
                    )?
                };

                let material =
                    session.file_recovery_material_from_content(caller, content, &seal_facts)?;

                let mut seeds = Vec::with_capacity(
                    3 + (material.content().facts().len() + seal_facts.len()) * 2,
                );
                seeds.push(ControlEvidenceKey::Domain(
                    material.index_binding().domain,
                    material.index_binding().genesis,
                ));
                seeds.push(ControlEvidenceKey::Domain(
                    target.domain,
                    plan.settled_policy,
                ));
                seeds.push(ControlEvidenceKey::Domain(
                    target.domain,
                    plan.reader_policy,
                ));
                for fact in material.content().facts().iter().chain(seal_facts.iter()) {
                    let context = &fact.encrypted.header.context;
                    seeds.push(ControlEvidenceKey::Domain(context.domain, context.policy));
                    seeds.push(ControlEvidenceKey::User(
                        context.author.subject.user,
                        context.author.control,
                    ));
                }
                let Some(mut controls) =
                    session.local_control_evidence_closure(seeds.iter().copied())?
                else {
                    let (_, store) = session.parts()?;
                    return Err(store.fail_session_state());
                };

                let mut extra_user_seeds = Vec::new();
                for fact in material.content().facts() {
                    if !claimed_seal_ids.contains(&fact.id()) {
                        let user = fact.encrypted.header.context.author.subject.user;
                        if user_controls_forked(&controls, user) {
                            let resolved = session.kernel()?.identity(user)?.current_control()?;
                            extra_user_seeds.push(ControlEvidenceKey::User(user, resolved));
                        }
                    }
                }
                if !extra_user_seeds.is_empty() {
                    seeds.extend(extra_user_seeds);
                    let Some(resolved_controls) = session.local_control_evidence_closure(seeds)?
                    else {
                        let (_, store) = session.parts()?;
                        return Err(store.fail_session_state());
                    };
                    controls = resolved_controls;
                }

                Ok(ValidatedFileRecoveryClosure {
                    reader,
                    settled_policy: plan.settled_policy,
                    reader_policy: plan.reader_policy,
                    material,
                    controls,
                    seal_proofs,
                    seal_facts,
                })
            },
        )
    }

    fn file_recovery_material_from_content(
        &self,
        caller: &Caller,
        content: ValidatedFileContentClosure,
        extra_facts: &[SignedResourceFact],
    ) -> Result<ValidatedFileRecoveryMaterial, IntentError> {
        let (kernel, store) = self.parts()?;
        let handle = kernel.open_domain_index_handle(caller, content.target().domain)?;
        let index_binding = kernel.domain_index_binding(&handle)?.clone();
        let mut sources = BTreeMap::new();
        for fact in content.facts().iter().chain(extra_facts.iter()) {
            let context = &fact.encrypted.header.context;
            let source = kernel.historical_phase_secret_source(context.domain, context.policy)?;
            sources.entry(source.distribution).or_insert(source);
        }
        let index = self.load_domain_index_key(caller, &handle)?;
        let mut phases = Vec::with_capacity(sources.len());
        for source in sources.into_values() {
            let stored =
                StoredPhaseSecret::load(store, source)?.ok_or(IntentError::UnknownPhaseSecret)?;
            phases.push(FilePhaseRecoveryMaterial {
                binding: stored.binding,
                secret: stored.secret,
            });
        }
        Ok(ValidatedFileRecoveryMaterial {
            content,
            index_binding,
            index,
            phases,
        })
    }
}

fn user_controls_forked(controls: &[ControlEvidence], user: UserId) -> bool {
    let mut nodes = BTreeSet::new();
    let mut non_heads = BTreeSet::new();
    for item in controls {
        match item {
            ControlEvidence::UserGenesis(genesis) if genesis.user == user => {
                nodes.insert(genesis.id());
            }
            ControlEvidence::UserControl(record)
                if record.request.body.requester.subject.user == user =>
            {
                nodes.insert(UserControlId::from_object_id(record.object_id()));
                non_heads.insert(record.request.body.predecessor);
            }
            ControlEvidence::UserRecovery(recovery) if recovery.user == user => {
                nodes.insert(recovery.id());
                for parent in recovery.parents.as_slice() {
                    non_heads.insert(*parent);
                }
            }
            _ => {}
        }
    }
    nodes.difference(&non_heads).take(2).count() > 1
}
