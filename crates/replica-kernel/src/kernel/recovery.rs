use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use protocol_crypto::{DomainIndexKey, PhaseSecret, RecoveryMaterialBinding};
use protocol_types::control::ControlScope;
use protocol_types::envelope::{DomainIndexCommitment, EnvelopeRecipientV1};
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, FactId, ObjectId, ResourceRef, UserControlId,
    UserId,
};

use super::keys::recipient;
use super::{Caller, FileReadHandle, Kernel};
use crate::authority::{Authority, DomainChange, DomainProposal, WriterAuthorization};
use crate::control_evidence::{ControlEvidence, ControlEvidenceKey};
use crate::files::{
    FileVersion, OpenedResourceFact, ResourceHistory, ResourceHistoryBasis, ResourceMetadata,
    SignedResourceFact, ValidatedResourceFact,
};
use crate::identity::{Identity, VerifiedDevice};
use crate::keys::{DomainIndexBinding, HistoryKeyGrant, KeyDistribution, PhaseSecretBinding};
use crate::lifetime::Lifetime;
use crate::objects::{FileBodyClosureValidation, ObjectError};
use crate::{ControlRecord, ControlTransition, DeviceRef, RuleError, Subject};

mod bundle;
pub use bundle::{
    OpenedFileRecoveryBundle, RecoveryBundleBodyCheck, RecoveryBundleError,
    RecoveryBundleRangeReader, RecoveryBundleReadStep, VerifiedRecoveryBundleBody,
    open_file_recovery_bundle, seal_file_recovery_bundle,
};

/// Borrowed phase secret and its signed commitment binding for cold verification.
#[derive(Clone, Copy)]
pub struct HistoricalPhaseMaterial<'a> {
    pub binding: &'a PhaseSecretBinding,
    pub secret: &'a PhaseSecret,
}

impl fmt::Debug for HistoricalPhaseMaterial<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoricalPhaseMaterial")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

/// Untrusted inputs for cold single-file historical recovery verification.
pub struct HistoricalFileRecoveryInput<'a> {
    pub binding: RecoveryMaterialBinding,
    pub target: ResourceRef,
    pub version: FactId,
    pub settled_policy: DomainControlId,
    pub reader_policy: DomainControlId,
    pub index_binding: &'a DomainIndexBinding,
    pub index: &'a DomainIndexKey,
    pub phases: &'a [HistoricalPhaseMaterial<'a>],
    pub controls: &'a [ControlEvidence],
    pub seal_proofs: &'a [(DomainControlId, ResourceSealProof)],
    pub content_facts: &'a [SignedResourceFact],
    pub seal_facts: &'a [SignedResourceFact],
}

/// Read-only receipt from cold historical file recovery verification.
///
/// This verifies historical authorship, phase commitments, resource seal
/// lineage, and disclosure for `binding.user` at `reader_policy`, without
/// mutating any live `Kernel` or granting live write, management, or current
/// membership authority.
///
/// ```compile_fail
/// use replica_kernel::VerifiedHistoricalFileRecovery;
/// fn forge() -> VerifiedHistoricalFileRecovery {
///     VerifiedHistoricalFileRecovery {
///         binding: todo!(),
///         target: todo!(),
///         version: todo!(),
///         settled_policy: todo!(),
///         reader_policy: todo!(),
///         index_commitment: todo!(),
///         file_version: todo!(),
///     }
/// }
/// ```
///
/// ```compile_fail
/// use replica_kernel::VerifiedHistoricalFileRecovery;
/// use protocol_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> VerifiedHistoricalFileRecovery {
///     VerifiedHistoricalFileRecovery::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedHistoricalFileRecovery {
    binding: RecoveryMaterialBinding,
    target: ResourceRef,
    version: FactId,
    settled_policy: DomainControlId,
    reader_policy: DomainControlId,
    index_commitment: DomainIndexCommitment,
    file_version: FileVersion,
}

impl VerifiedHistoricalFileRecovery {
    pub fn binding(&self) -> RecoveryMaterialBinding {
        self.binding
    }

    pub fn target(&self) -> ResourceRef {
        self.target
    }

    pub fn version(&self) -> FactId {
        self.version
    }

    pub fn settled_policy(&self) -> DomainControlId {
        self.settled_policy
    }

    pub fn reader_policy(&self) -> DomainControlId {
        self.reader_policy
    }

    pub fn file_version(&self) -> &FileVersion {
        &self.file_version
    }

    /// Open a streaming body-object closure validator bound to the verified
    /// domain index commitment and verified historical file root.
    pub fn open_body_validation<'a>(
        &self,
        index: &'a DomainIndexKey,
    ) -> Result<FileBodyClosureValidation<'a>, ObjectError> {
        if index.domain() != self.target.domain {
            return Err(protocol_crypto::CryptoError::DomainMismatch.into());
        }
        if !index.verify_commitment(self.index_commitment) {
            return Err(protocol_crypto::CryptoError::IndexCommitmentMismatch.into());
        }
        FileBodyClosureValidation::new(self.file_version.content.clone().into_root(), index)
    }
}

/// Minimal live basis planned in-memory before recovery closure IO.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedFileRecoveryBasis {
    pub settled_policy: DomainControlId,
    pub reader_policy: DomainControlId,
    pub settled_seal_controls: Vec<DomainControlId>,
    pub pending_seal_proofs: Vec<(DomainControlId, ResourceSealProof)>,
}

/// Cold-verify one historical file version's identity, domain control, seal,
/// phase-key, and metadata ancestry closure from scratch without a live `Kernel`.
pub fn verify_historical_file_recovery(
    input: HistoricalFileRecoveryInput<'_>,
) -> Result<VerifiedHistoricalFileRecovery, RuleError> {
    let domain = input.target.domain;
    let resource = input.target.resource;
    if input.index_binding.domain != domain {
        return Err(RuleError::WrongScope);
    }
    if input.index.domain() != domain {
        return Err(protocol_crypto::CryptoError::DomainMismatch.into());
    }
    if !input
        .index
        .verify_commitment(input.index_binding.commitment)
    {
        return Err(protocol_crypto::CryptoError::IndexCommitmentMismatch.into());
    }

    let mut phase_map: BTreeMap<ObjectId, (&PhaseSecretBinding, &PhaseSecret)> = BTreeMap::new();
    let mut last_distribution = None;
    for item in input.phases {
        if item.binding.context.domain != domain {
            return Err(RuleError::WrongScope);
        }
        if last_distribution.is_some_and(|prev| prev >= item.binding.distribution) {
            return Err(RuleError::InvalidChange);
        }
        if !item
            .secret
            .verify_commitment(&item.binding.context, item.binding.commitment)
        {
            return Err(protocol_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        last_distribution = Some(item.binding.distribution);
        phase_map.insert(item.binding.distribution, (item.binding, item.secret));
    }

    if input.content_facts.is_empty() {
        return Err(RuleError::MissingFact(input.version));
    }
    let mut content_ids = BTreeSet::new();
    let mut last_content_id = None;
    for original in input.content_facts {
        let context = &original.encrypted.header.context;
        if context.domain != domain || context.resource != resource {
            return Err(RuleError::WrongScope);
        }
        let id = original.id();
        if last_content_id.is_some_and(|prev| prev >= id) {
            return Err(RuleError::InvalidResourceMetadata);
        }
        last_content_id = Some(id);
        content_ids.insert(id);
    }
    if !content_ids.contains(&input.version) {
        return Err(RuleError::MissingFact(input.version));
    }

    let mut seal_fact_ids = BTreeSet::new();
    let mut last_seal_id = None;
    for original in input.seal_facts {
        let context = &original.encrypted.header.context;
        if context.domain != domain || context.resource != resource {
            return Err(RuleError::WrongScope);
        }
        let id = original.id();
        if last_seal_id.is_some_and(|prev| prev >= id) || content_ids.contains(&id) {
            return Err(RuleError::NonClosedSeal);
        }
        last_seal_id = Some(id);
        seal_fact_ids.insert(id);
    }

    let mut seen_keys = BTreeSet::new();
    let mut evidence_by_key: BTreeMap<ControlEvidenceKey, &ControlEvidence> = BTreeMap::new();
    let mut domain_controls: BTreeMap<DomainControlId, &ControlRecord<DomainProposal>> =
        BTreeMap::new();
    let mut identities: BTreeMap<UserId, Identity> = BTreeMap::new();
    let mut authority: Option<Authority> = None;

    for evidence in input.controls {
        let key = evidence.key().ok_or(RuleError::WrongScope)?;
        if let ControlEvidenceKey::Domain(evidence_domain, _) = key
            && evidence_domain != domain
        {
            return Err(RuleError::WrongScope);
        }
        let dependencies = evidence.dependencies().ok_or(RuleError::WrongScope)?;
        for dependency in dependencies {
            if !seen_keys.contains(&dependency) {
                return Err(missing_control_error(dependency));
            }
        }
        if !seen_keys.insert(key) {
            return Err(RuleError::InvalidChange);
        }
        evidence_by_key.insert(key, evidence);

        match evidence {
            ControlEvidence::UserGenesis(genesis) => {
                if identities.contains_key(&genesis.user) {
                    return Err(RuleError::InvalidChange);
                }
                if genesis.user == input.binding.user {
                    Identity::precheck_genesis(
                        genesis,
                        input.binding.user,
                        input.binding.profile,
                        input.binding.public_key,
                    )?;
                } else {
                    Identity::precheck_foreign_genesis(
                        genesis,
                        genesis.user,
                        input.binding.profile,
                    )?;
                }
                let identity = Identity::initialize(genesis, genesis.user, input.binding.profile)?;
                identities.insert(genesis.user, identity);
            }
            ControlEvidence::UserControl(record) => {
                let ControlScope::User(user) = record.request.body.scope else {
                    return Err(RuleError::WrongScope);
                };
                identities
                    .get_mut(&user)
                    .ok_or(RuleError::NotAuthorized)?
                    .observe(record)?;
            }
            ControlEvidence::UserRecovery(recovery) => {
                identities
                    .get_mut(&recovery.user)
                    .ok_or(RuleError::NotAuthorized)?
                    .recover(recovery)?;
            }
            ControlEvidence::DomainGenesis(genesis) => {
                if authority.is_some()
                    || genesis.domain != domain
                    || genesis.id() != input.index_binding.genesis
                {
                    return Err(RuleError::WrongScope);
                }
                let owner = historical_device_in(&identities, genesis.owner)?;
                let host = historical_device_in(&identities, genesis.host)?;
                authority = Some(Authority::initialize(genesis, &owner, &host)?);
            }
            ControlEvidence::DomainControl(record) => {
                let auth = authority.as_mut().ok_or_else(|| {
                    RuleError::MissingControl(record.request.body.predecessor_id())
                })?;
                let devices = historical_domain_devices(
                    &identities,
                    auth,
                    &record.request.body,
                    record.host,
                )?;
                let control_id =
                    auth.observe(record, &devices.0, &devices.1, devices.2.as_ref())?;
                domain_controls.insert(control_id, record);
            }
            ControlEvidence::DomainRecovery(recovery) => {
                let auth = authority
                    .as_mut()
                    .ok_or_else(|| RuleError::MissingControl(recovery.selected.object_id()))?;
                let host = historical_device_in(&identities, recovery.host)?;
                let boundary = auth.seal_boundary_plan(recovery.selected)?;
                for &control_id in boundary.controls() {
                    auth.settle_historical_control_for_recovery(control_id)?;
                }
                auth.recover(recovery, &host)?;
            }
        }
    }

    let mut authority = authority
        .ok_or_else(|| RuleError::MissingControl(input.index_binding.genesis.object_id()))?;
    if authority.domain_index_binding() != input.index_binding {
        return Err(RuleError::WrongScope);
    }
    if !identities.contains_key(&input.binding.user) {
        return Err(RuleError::NotAuthorized);
    }
    if authority.heads() != CanonicalSet::new(vec![input.reader_policy]) {
        return Err(RuleError::InvalidChange);
    }

    let mut used_phases = BTreeSet::new();
    let mut opened_facts: BTreeMap<FactId, (OpenedResourceFact, WriterAuthorization)> =
        BTreeMap::new();
    for original in input.content_facts.iter().chain(input.seal_facts.iter()) {
        let context = &original.encrypted.header.context;
        let device = historical_device_in(&identities, context.author)?;
        let writer = authority.historical_writer(context.policy, &device)?;
        let source = authority.control_phase_secret_source(context.policy)?;
        if source.context.profile != context.profile {
            return Err(RuleError::WrongScope);
        }
        let &(phase_binding, phase_secret) = phase_map
            .get(&source.distribution)
            .ok_or(RuleError::WaitingKeys)?;
        if phase_binding != source {
            return Err(RuleError::WrongScope);
        }
        used_phases.insert(source.distribution);
        let opened = OpenedResourceFact::open(original.clone(), phase_binding, phase_secret)?;
        if let Some(grant) = opened.body().write_grant.as_deref() {
            historical_device_in(&identities, grant.issuer)?;
        }
        opened_facts.insert(opened.id(), (opened, writer));
    }
    if used_phases.len() != phase_map.len() {
        return Err(RuleError::InvalidChange);
    }

    let mut files = ResourceHistory::default();
    retain_topologically(&mut files, opened_facts)?;
    if files.causal_past(&CanonicalSet::new(vec![input.version]))? != content_ids {
        return Err(RuleError::InvalidResourceMetadata);
    }

    let chain = authority.selected_chain(input.reader_policy)?;
    let settled_idx = chain
        .iter()
        .position(|&control| control == input.settled_policy)
        .ok_or(RuleError::WrongScope)?;

    let mut proofs_iter = input.seal_proofs.iter();
    let mut claimed_seal_facts = BTreeSet::new();
    let mut confirmed_on_chain = BTreeSet::new();

    for idx in 0..=settled_idx {
        let control = chain[idx];
        if let Some(&record) = domain_controls.get(&control) {
            let base = record.request.body.predecessor;
            if idx == 0 || base != chain[idx - 1] {
                return Err(RuleError::NonClosedSeal);
            }
            let scope = authority.validation_scope_at(base, resource)?;
            if !record.request.body.action.seal.is_empty(domain) {
                let &(proof_control, ref proof) =
                    proofs_iter.next().ok_or(RuleError::NonClosedSeal)?;
                if proof_control != control {
                    return Err(RuleError::NonClosedSeal);
                }
                if proof.resource != resource {
                    return Err(RuleError::WrongScope);
                }
                proof
                    .verify(domain, record.request.body.action.seal)
                    .map_err(|_| RuleError::NonClosedSeal)?;
                files.validate_leaf(&scope, &proof.facts, |id| confirmed_on_chain.contains(id))?;
                claimed_seal_facts.extend(proof.facts.as_slice().iter().copied());
                confirmed_on_chain.extend(proof.facts.as_slice().iter().copied());
                authority.record_historical_resource_seal(control, resource, &proof.facts)?;
            }
            authority.settle_historical_control_for_recovery(control)?;
        } else if !authority.is_control_ready(control)? {
            return Err(RuleError::WaitingSeal);
        }
    }

    let pending_controls = &chain[settled_idx + 1..];
    let pending_proofs = proofs_iter.as_slice();
    if pending_controls.is_empty() {
        if !pending_proofs.is_empty() {
            return Err(RuleError::NonClosedSeal);
        }
    } else {
        if pending_proofs.len() != pending_controls.len()
            || !pending_proofs
                .iter()
                .map(|(control, _)| *control)
                .eq(pending_controls.iter().copied())
        {
            return Err(RuleError::NonClosedSeal);
        }
        for &control in pending_controls {
            if authority.is_control_ready(control)? {
                return Err(RuleError::InvalidChange);
            }
        }
        for (_, proof) in pending_proofs {
            claimed_seal_facts.extend(proof.facts.as_slice().iter().copied());
        }
    }

    let expected_seal_facts: BTreeSet<FactId> = claimed_seal_facts
        .difference(&content_ids)
        .copied()
        .collect();
    if expected_seal_facts != seal_fact_ids {
        return Err(RuleError::NonClosedSeal);
    }

    if !authority.is_admitted_member_at(input.settled_policy, input.binding.user)?
        || !authority.has_member_at(input.reader_policy, input.binding.user)?
    {
        return Err(RuleError::NotAuthorized);
    }
    for fact_id in content_ids.iter().chain(seal_fact_ids.iter()) {
        let fact = files
            .fact(*fact_id)
            .ok_or(RuleError::MissingFact(*fact_id))?;
        authority.can_disclose_source_at(
            input.settled_policy,
            input.reader_policy,
            input.binding.user,
            fact.body().policy,
        )?;
    }

    let current_author = |subject: Subject| {
        identities
            .get(&subject.user)
            .is_some_and(|identity| identity.current_device(subject.device).is_ok())
    };
    let (qualified, verified_ids) = if pending_controls.is_empty() {
        let anchor = authority.seal_basis(input.settled_policy, resource)?;
        let basis = ResourceHistoryBasis::settled(anchor, &current_author);
        let qualified = files.qualify_resource_fact(input.version, &basis)?;
        (qualified, confirmed_on_chain)
    } else {
        let path = authority.resource_seal_validation_path(resource, pending_proofs)?;
        let validated_path = files.validate_resource_path(&path)?;
        let mut all_verified = confirmed_on_chain;
        for (_, proof) in pending_proofs {
            all_verified.extend(proof.facts.as_slice().iter().copied());
        }
        let anchor = authority.seal_basis(input.settled_policy, resource)?;
        let tip_scope = authority.validation_scope_at(input.reader_policy, resource)?;
        let basis =
            ResourceHistoryBasis::with_path(anchor, tip_scope, &validated_path, &current_author)?;
        let qualified = files.qualify_resource_fact(input.version, &basis)?;
        (qualified, all_verified)
    };

    let ResourceMetadata::File(file_version) = &qualified.body().metadata else {
        return Err(RuleError::WrongResourceKind);
    };
    let file_version = file_version.clone();

    let mut seeds = vec![
        ControlEvidenceKey::Domain(domain, input.index_binding.genesis),
        ControlEvidenceKey::Domain(domain, input.settled_policy),
        ControlEvidenceKey::Domain(domain, input.reader_policy),
    ];
    for original in input.content_facts.iter().chain(input.seal_facts.iter()) {
        let context = &original.encrypted.header.context;
        seeds.push(ControlEvidenceKey::Domain(context.domain, context.policy));
        seeds.push(ControlEvidenceKey::User(
            context.author.subject.user,
            context.author.control,
        ));
    }
    let mut reachable = reachable_evidence_keys(&evidence_by_key, seeds.iter().copied())?;
    for original in input.content_facts {
        let id = original.id();
        if !verified_ids.contains(&id) {
            let user = original.encrypted.header.context.author.subject.user;
            if user_subgraph_is_forked(&evidence_by_key, &reachable, user) {
                let resolved = identities
                    .get(&user)
                    .ok_or(RuleError::NotAuthorized)?
                    .current_control()?;
                seeds.push(ControlEvidenceKey::User(user, resolved));
            }
        }
    }
    reachable = reachable_evidence_keys(&evidence_by_key, seeds)?;
    if reachable.len() != evidence_by_key.len() {
        return Err(RuleError::InvalidChange);
    }

    Ok(VerifiedHistoricalFileRecovery {
        binding: input.binding,
        target: input.target,
        version: input.version,
        settled_policy: input.settled_policy,
        reader_policy: input.reader_policy,
        index_commitment: input.index_binding.commitment,
        file_version,
    })
}

impl Kernel {
    /// Plan the minimal settled/pending control basis for exporting a file
    /// recovery closure without leaking newer unused domain rotations, checking
    /// all content and co-sealed fact disclosures before any repository IO.
    pub fn plan_file_recovery_basis(
        &self,
        caller: &Caller,
        handle: &FileReadHandle,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<PlannedFileRecoveryBasis, RuleError> {
        self.check_caller_local(caller)?;
        if caller.subject != handle.subject() {
            return Err(RuleError::WrongSubject);
        }
        let content_facts = self.read_file_version_facts(handle)?;
        let target = handle.target();
        let user = caller.subject.user;
        let authority = self.authority(target.domain)?;

        let anchor_policy = if let Some(&(last_control, _)) = proofs.last() {
            if last_control != authority.qualified_head()?.control() {
                return Err(RuleError::StaleGeneration);
            }
            let path = authority.resource_seal_validation_path(target.resource, proofs)?;
            self.files.validate_resource_path(&path)?;
            path.anchor().policy
        } else {
            authority.current_control()?
        };
        let read_tip = proofs.last().map(|(c, _)| *c).unwrap_or(anchor_policy);

        // Check disclosure for all confirmed and pending-proof facts on this resource
        // at `(anchor_policy, read_tip)` first, so missing disclosure fails with
        // `NotAuthorized` before any candidate prefix minimization.
        for fact_id in authority.confirmed_resource_facts_on(anchor_policy, target.resource) {
            let fact = self
                .files
                .fact(fact_id)
                .ok_or(RuleError::MissingFact(fact_id))?;
            authority.can_disclose_source_at(anchor_policy, read_tip, user, fact.body().policy)?;
        }
        for (_, proof) in proofs {
            for &fact_id in proof.facts.as_slice() {
                let fact = self
                    .files
                    .fact(fact_id)
                    .ok_or(RuleError::MissingFact(fact_id))?;
                authority.can_disclose_source_at(
                    anchor_policy,
                    read_tip,
                    user,
                    fact.body().policy,
                )?;
            }
        }

        let chain = authority.selected_chain(read_tip)?;
        let anchor_idx = chain
            .iter()
            .position(|&control| control == anchor_policy)
            .ok_or(RuleError::WrongScope)?;
        let current_author = |subject: Subject| self.current_subject(subject).is_ok();

        for idx in 0..chain.len() {
            let settled_candidate = chain[idx.min(anchor_idx)];
            let reader_candidate = chain[idx];
            if !authority.is_admitted_member_at(settled_candidate, user)?
                || !authority.has_member_at(reader_candidate, user)?
            {
                continue;
            }
            if content_facts.iter().any(|fact| {
                authority
                    .can_disclose_source_at(
                        settled_candidate,
                        reader_candidate,
                        user,
                        fact.body().policy,
                    )
                    .is_err()
            }) {
                continue;
            }
            let confirmed_ids =
                authority.confirmed_resource_facts_on(settled_candidate, target.resource);
            if confirmed_ids.iter().any(|&fact_id| {
                self.files.fact(fact_id).is_none_or(|fact| {
                    authority
                        .can_disclose_source_at(
                            settled_candidate,
                            reader_candidate,
                            user,
                            fact.body().policy,
                        )
                        .is_err()
                })
            }) {
                continue;
            }
            let pending_count = idx.saturating_sub(anchor_idx);
            let pending_slice = &proofs[..pending_count];
            if pending_slice
                .iter()
                .flat_map(|(_, proof)| proof.facts.as_slice())
                .any(|&fact_id| {
                    self.files.fact(fact_id).is_none_or(|fact| {
                        authority
                            .can_disclose_source_at(
                                settled_candidate,
                                reader_candidate,
                                user,
                                fact.body().policy,
                            )
                            .is_err()
                    })
                })
            {
                continue;
            }

            let qualified = if pending_slice.is_empty() {
                let basis = ResourceHistoryBasis::settled(
                    authority.seal_basis(settled_candidate, target.resource)?,
                    &current_author,
                );
                self.files
                    .qualify_resource_fact(handle.version(), &basis)
                    .is_ok()
            } else {
                let path =
                    authority.resource_seal_validation_path(target.resource, pending_slice)?;
                let validated_path = self.files.validate_resource_path(&path)?;
                let basis = ResourceHistoryBasis::with_path(
                    authority.seal_basis(settled_candidate, target.resource)?,
                    authority.validation_scope_at(reader_candidate, target.resource)?,
                    &validated_path,
                    &current_author,
                )?;
                self.files
                    .qualify_resource_fact(handle.version(), &basis)
                    .is_ok()
            };
            if !qualified {
                continue;
            }

            let settled_seal_controls = chain[..=idx.min(anchor_idx)]
                .iter()
                .copied()
                .filter(|&control| authority.has_non_empty_seal(control))
                .collect();
            return Ok(PlannedFileRecoveryBasis {
                settled_policy: settled_candidate,
                reader_policy: reader_candidate,
                settled_seal_controls,
                pending_seal_proofs: pending_slice.to_vec(),
            });
        }

        Err(RuleError::ClosedPhase)
    }

    /// Read exact retained resource facts on `target` whose sources are
    /// disclosable to `caller` at `(settled_policy, reader_policy)`, in
    /// canonical fact-ID order.
    pub fn read_disclosable_resource_facts(
        &self,
        caller: &Caller,
        target: ResourceRef,
        settled_policy: DomainControlId,
        reader_policy: DomainControlId,
        ids: &CanonicalSet<FactId>,
    ) -> Result<Vec<SignedResourceFact>, RuleError> {
        self.check_caller_local(caller)?;
        let authority = self.authority(target.domain)?;
        if !authority.is_admitted_member_at(settled_policy, caller.subject.user)?
            || !authority.has_member_at(reader_policy, caller.subject.user)?
        {
            return Err(RuleError::NotAuthorized);
        }
        let mut originals = Vec::with_capacity(ids.as_slice().len());
        for &id in ids.as_slice() {
            let fact = self.files.fact(id).ok_or(RuleError::MissingFact(id))?;
            if fact.body().domain != target.domain || fact.body().resource != target.resource {
                return Err(RuleError::WrongScope);
            }
            authority.can_disclose_source_at(
                settled_policy,
                reader_policy,
                caller.subject.user,
                fact.body().policy,
            )?;
            originals.push(fact.original().clone());
        }
        Ok(originals)
    }

    /// Import a historical domain control chain anchored by explicit approved
    /// genesis and head hashes, verifying historical device signatures at their
    /// signed `DeviceRef` cuts while enforcing live management-host retirement
    /// barriers on the resulting state.
    ///
    /// Unanchored `apply_control` / `observe_domain` / `recover_domain` remain
    /// bound to currently non-retired devices; only transitions in the causal
    /// past of `anchored_heads` are accepted here, and failure leaves `self`
    /// completely unchanged.
    pub fn import_anchored_domain_controls(
        &mut self,
        domain: AccessDomainId,
        expected_genesis: DomainControlId,
        anchored_heads: &CanonicalSet<DomainControlId>,
        transitions: &[ControlTransition],
        opened_seal_facts: &[OpenedResourceFact],
    ) -> Result<(), RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        if anchored_heads.as_slice().is_empty() {
            return Err(RuleError::InvalidChange);
        }
        check_anchored_causal_containment(
            domain,
            self.domains.get(&domain),
            anchored_heads,
            transitions,
        )?;

        let was_uninitialized = !self.domains.contains_key(&domain);
        let mut preview = if let Some(existing) = self.domains.get(&domain) {
            if existing.domain_index_binding().genesis != expected_genesis {
                return Err(RuleError::WrongScope);
            }
            let mut snapshot = existing.clone_snapshot();
            snapshot.clear_management_suspension_for_anchored_import();
            Some(snapshot)
        } else {
            None
        };

        let mut remaining_opened: BTreeMap<FactId, OpenedResourceFact> = BTreeMap::new();
        for fact in opened_seal_facts {
            if fact.body().domain != domain {
                return Err(RuleError::WrongScope);
            }
            if remaining_opened.insert(fact.id(), fact.clone()).is_some() {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }

        // Stage affected resources from `self.files` so `FinishDomain` seal validation
        // never mutates `self.files` if a later step in the batch fails.
        let mut staged_files = clone_domain_resource_history(&self.files, domain);
        let mut newly_validated_facts: Vec<ValidatedResourceFact> = Vec::new();

        for transition in transitions {
            match transition {
                ControlTransition::CreateDomain(genesis) => {
                    if let Some(existing) = &preview {
                        if existing.domain_index_binding().genesis != genesis.id()
                            || genesis.domain != domain
                        {
                            return Err(RuleError::WrongScope);
                        }
                    } else {
                        Authority::precheck_genesis(genesis, domain, expected_genesis)?;
                        let owner = historical_device_in(&self.identities, genesis.owner)?;
                        let host = historical_device_in(&self.identities, genesis.host)?;
                        preview = Some(Authority::initialize(genesis, &owner, &host)?);
                    }
                }
                ControlTransition::ObserveDomain(record) => {
                    if record.request.body.scope != ControlScope::Domain(domain) {
                        return Err(RuleError::WrongScope);
                    }
                    let auth = preview.as_mut().ok_or_else(|| {
                        RuleError::MissingControl(record.request.body.predecessor_id())
                    })?;
                    let id = DomainControlId::from_object_id(record.object_id());
                    if !auth.has_control(id) {
                        let devices = historical_domain_devices(
                            &self.identities,
                            auth,
                            &record.request.body,
                            record.host,
                        )?;
                        auth.observe(record, &devices.0, &devices.1, devices.2.as_ref())?;
                    }
                }
                ControlTransition::RecoverDomain(recovery) => {
                    if recovery.domain != domain {
                        return Err(RuleError::WrongScope);
                    }
                    let auth = preview
                        .as_mut()
                        .ok_or_else(|| RuleError::MissingControl(recovery.selected.object_id()))?;
                    if !auth.has_control(recovery.id()) {
                        let host = historical_device_in(&self.identities, recovery.host)?;
                        auth.recover(recovery, &host)?;
                    }
                }
                ControlTransition::FinishDomain {
                    domain: finish_domain,
                    control,
                    facts,
                } => {
                    if *finish_domain != domain {
                        return Err(RuleError::WrongScope);
                    }
                    let auth = preview
                        .as_mut()
                        .ok_or_else(|| RuleError::MissingControl(control.object_id()))?;
                    stage_opened_facts_for_seal(
                        &self.identities,
                        auth,
                        &mut staged_files,
                        &mut remaining_opened,
                        &mut newly_validated_facts,
                        facts,
                    )?;
                    let seal = check_completion_evidence_on(auth, domain, *control, facts)?;
                    for original in facts {
                        let retained = staged_files
                            .fact(original.id())
                            .ok_or(RuleError::MissingFact(original.id()))?;
                        if retained.original() != original {
                            return Err(RuleError::InvalidResourceMetadata);
                        }
                        validate_historical_on(&self.identities, auth, &staged_files, retained)?;
                    }
                    if let Some(record) = auth.pending(*control) {
                        let base = record.request.body.predecessor;
                        let validated =
                            staged_files.validate_seal(auth.domain_seal_basis(base)?, &seal)?;
                        auth.finish(*control, &validated)?;
                    } else if !auth.is_control_ready(*control)? {
                        return Err(RuleError::ClosedPhase);
                    }
                }
                ControlTransition::InitializeUser { .. }
                | ControlTransition::ObserveUser(_)
                | ControlTransition::RecoverUser(_) => {
                    return Err(RuleError::WrongScope);
                }
            }
        }

        if !remaining_opened.is_empty() {
            return Err(RuleError::InvalidResourceMetadata);
        }

        let mut authority =
            preview.ok_or_else(|| RuleError::MissingControl(expected_genesis.object_id()))?;
        if authority.domain_index_binding().genesis != expected_genesis
            || authority.heads() != *anchored_heads
        {
            return Err(RuleError::WrongScope);
        }

        for host in authority.management_hosts() {
            if self
                .identities
                .get(&host.user)
                .is_none_or(|identity| identity.current_device(host.device).is_err())
            {
                authority.suspend_management()?;
                break;
            }
        }

        for validated in newly_validated_facts {
            self.files.retain(validated);
        }
        self.domains.insert(domain, authority);
        self.invalidate_control_checkpoint_digest();
        if was_uninitialized {
            self.domain_bootstrap = Lifetime::default();
        }
        self.refresh_scope_dependencies(domain);
        Ok(())
    }
}

fn missing_control_error(key: ControlEvidenceKey) -> RuleError {
    match key {
        ControlEvidenceKey::User(_, control) => RuleError::MissingControl(control.object_id()),
        ControlEvidenceKey::Domain(_, control) => RuleError::MissingControl(control.object_id()),
    }
}

fn historical_device_in(
    identities: &BTreeMap<UserId, Identity>,
    reference: DeviceRef,
) -> Result<VerifiedDevice, RuleError> {
    identities
        .get(&reference.subject.user)
        .ok_or(RuleError::NotAuthorized)?
        .historical_device(reference)
}

fn recipients_at_in(
    identities: &BTreeMap<UserId, Identity>,
    plan_identities: &BTreeMap<UserId, UserControlId>,
) -> Result<Vec<EnvelopeRecipientV1>, RuleError> {
    let mut recipients = Vec::new();
    for (user, frontier) in plan_identities {
        let identity = identities.get(user).ok_or(RuleError::NotAuthorized)?;
        for device in identity.devices_at(*frontier)? {
            recipients.push(recipient(&device));
        }
    }
    recipients.sort();
    Ok(recipients)
}

fn validate_key_distribution_in(
    identities: &BTreeMap<UserId, Identity>,
    authority: &Authority,
    distribution: &KeyDistribution,
) -> Result<(), RuleError> {
    let domain = authority.domain();
    if distribution.domain != domain {
        return Err(RuleError::RecipientsMismatch);
    }
    match &distribution.payload {
        crate::keys::KeyDistributionPayload::Inline(shard) => {
            if authority.visibility() != protocol_types::DomainVisibility::PrivateEncrypted {
                return Err(RuleError::InvalidChange);
            }
            if distribution.member_count == 0
                || distribution.shard_count == 0
                || distribution.member_count < distribution.shard_count
            {
                return Err(RuleError::RecipientsMismatch);
            }
            let members = authority.control_members_at(distribution.base)?;
            if distribution.shard_count != 1
                || shard.shard_index != 0
                || members.len() != distribution.member_count as usize
                || members != shard.identities.keys().copied().collect::<Vec<_>>()
                || recipients_at_in(identities, &shard.identities)? != shard.recipients
                || shard.recipients.len() != distribution.recipient_count as usize
                || shard.plan_leaf_id() != distribution.plan_root
                || shard.shard_leaf_id() != distribution.shards_root
                || !shard
                    .recipients
                    .iter()
                    .eq(shard.envelopes.iter().map(|e| &e.recipient))
                || !shard
                    .recipients
                    .iter()
                    .eq(shard.index_envelopes.iter().map(|e| &e.recipient))
            {
                return Err(RuleError::RecipientsMismatch);
            }
        }
        crate::keys::KeyDistributionPayload::External => {
            if authority.visibility() != protocol_types::DomainVisibility::PrivateEncrypted {
                return Err(RuleError::InvalidChange);
            }
            if distribution.member_count == 0
                || distribution.shard_count < 2
                || distribution.member_count < distribution.shard_count
                || distribution.member_count as usize
                    != authority.control_member_count_at(distribution.base)?
            {
                return Err(RuleError::RecipientsMismatch);
            }
        }
        crate::keys::KeyDistributionPayload::PublicRead(material) => {
            if authority.visibility() != protocol_types::DomainVisibility::PublicRead {
                return Err(RuleError::InvalidChange);
            }
            if distribution.member_count != 0
                || distribution.recipient_count != 0
                || distribution.shard_count != 0
                || distribution.plan_root != ObjectId::from_bytes([0; 32])
                || distribution.shards_root != ObjectId::from_bytes([0; 32])
            {
                return Err(RuleError::RecipientsMismatch);
            }
            distribution.verify_public_read_material(
                material,
                authority.domain_index_binding().commitment,
            )?;
        }
    }
    Ok(())
}

fn validate_history_key_grant_in(
    identities: &BTreeMap<UserId, Identity>,
    domain: AccessDomainId,
    grant: &HistoryKeyGrant,
) -> Result<(), RuleError> {
    let plan = &grant.plan.recipients;
    if plan.domain != domain
        || recipients_at_in(identities, &plan.identities)? != plan.recipients
        || !plan
            .recipients
            .iter()
            .eq(grant.envelopes.iter().map(|envelope| &envelope.recipient))
    {
        return Err(RuleError::RecipientsMismatch);
    }
    Ok(())
}

fn historical_domain_devices(
    identities: &BTreeMap<UserId, Identity>,
    authority: &Authority,
    request: &crate::Request<DomainProposal>,
    host: DeviceRef,
) -> Result<(VerifiedDevice, VerifiedDevice, Option<VerifiedDevice>), RuleError> {
    let requester = historical_device_in(identities, request.requester)?;
    let verified_host =
        historical_device_in(identities, host).map_err(|_| RuleError::ManagementHostUnavailable)?;
    let next_host = request
        .action
        .change
        .next_host()
        .map(|reference| historical_device_in(identities, reference))
        .transpose()?;
    if let DomainChange::RotateSecret { distribution } = &request.action.change {
        validate_key_distribution_in(identities, authority, distribution)?;
    }
    if let DomainChange::GrantHistory { grant } = &request.action.change {
        validate_history_key_grant_in(identities, authority.domain(), grant)?;
    }
    if let DomainChange::AdmitMemberWithGrant {
        grant,
        user,
        phase_grant,
    } = &request.action.change
    {
        historical_device_in(identities, grant.issuer)?;
        grant.verify_signature()?;
        if let Some(pg) = phase_grant {
            let plan = &pg.plan;
            if plan.domain != authority.domain()
                || plan.identities.len() != 1
                || !plan.identities.contains_key(user)
                || recipients_at_in(identities, &plan.identities)? != plan.recipients
                || !plan
                    .recipients
                    .iter()
                    .eq(pg.envelopes.iter().map(|e| &e.recipient))
                || !plan
                    .recipients
                    .iter()
                    .eq(pg.index_envelopes.iter().map(|e| &e.recipient))
            {
                return Err(RuleError::RecipientsMismatch);
            }
        }
    }
    if let DomainChange::GrantPhaseAccess { grant } = &request.action.change {
        let plan = &grant.plan;
        let (&target_user, _) = plan
            .identities
            .iter()
            .next()
            .ok_or(RuleError::RecipientsMismatch)?;
        if !authority.has_member_at(plan.base, target_user)? {
            return Err(RuleError::NotAuthorized);
        }
        if plan.domain != authority.domain()
            || plan.identities.len() != 1
            || recipients_at_in(identities, &plan.identities)? != plan.recipients
            || !plan
                .recipients
                .iter()
                .eq(grant.envelopes.iter().map(|e| &e.recipient))
            || !plan
                .recipients
                .iter()
                .eq(grant.index_envelopes.iter().map(|e| &e.recipient))
        {
            return Err(RuleError::RecipientsMismatch);
        }
    }
    Ok((requester, verified_host, next_host))
}

fn retain_topologically(
    files: &mut ResourceHistory,
    mut opened_facts: BTreeMap<FactId, (OpenedResourceFact, WriterAuthorization)>,
) -> Result<(), RuleError> {
    let mut children: BTreeMap<FactId, Vec<FactId>> = BTreeMap::new();
    let mut unmet_parents: BTreeMap<FactId, usize> = BTreeMap::new();
    let mut ready = VecDeque::new();

    for (&id, (opened, _)) in &opened_facts {
        let mut missing = 0usize;
        for &parent in opened.body().parents.as_slice() {
            if files.fact(parent).is_some() {
                continue;
            }
            if !opened_facts.contains_key(&parent) {
                return Err(RuleError::MissingFact(parent));
            }
            children.entry(parent).or_default().push(id);
            missing += 1;
        }
        if missing == 0 {
            ready.push_back(id);
        } else {
            unmet_parents.insert(id, missing);
        }
    }

    while let Some(id) = ready.pop_front() {
        let Some((opened, writer)) = opened_facts.remove(&id) else {
            return Err(RuleError::MissingFact(id));
        };
        let validated = files.validate(&opened, &writer)?;
        files.retain(validated);
        if let Some(dependents) = children.remove(&id) {
            for child in dependents {
                if let Some(count) = unmet_parents.get_mut(&child) {
                    *count -= 1;
                    if *count == 0 {
                        unmet_parents.remove(&child);
                        ready.push_back(child);
                    }
                }
            }
        }
    }

    if !opened_facts.is_empty() {
        return Err(RuleError::InvalidResourceMetadata);
    }
    Ok(())
}

fn reachable_evidence_keys(
    evidence_by_key: &BTreeMap<ControlEvidenceKey, &ControlEvidence>,
    seeds: impl IntoIterator<Item = ControlEvidenceKey>,
) -> Result<BTreeSet<ControlEvidenceKey>, RuleError> {
    let mut visited = BTreeSet::new();
    let mut pending = Vec::new();
    for key in seeds {
        if !evidence_by_key.contains_key(&key) {
            return Err(missing_control_error(key));
        }
        if visited.insert(key) {
            pending.push(key);
        }
    }
    while let Some(key) = pending.pop() {
        let evidence = evidence_by_key[&key];
        for dependency in evidence.dependencies().ok_or(RuleError::WrongScope)? {
            if !evidence_by_key.contains_key(&dependency) {
                return Err(missing_control_error(dependency));
            }
            if visited.insert(dependency) {
                pending.push(dependency);
            }
        }
    }
    Ok(visited)
}

fn user_subgraph_is_forked(
    evidence_by_key: &BTreeMap<ControlEvidenceKey, &ControlEvidence>,
    subset: &BTreeSet<ControlEvidenceKey>,
    user: UserId,
) -> bool {
    let mut heads = BTreeSet::new();
    let mut referenced_parents = BTreeSet::new();
    for &key in subset {
        let ControlEvidenceKey::User(key_user, control) = key else {
            continue;
        };
        if key_user != user {
            continue;
        }
        heads.insert(control);
        match evidence_by_key[&key] {
            ControlEvidence::UserControl(record) => {
                referenced_parents.insert(record.request.body.predecessor);
            }
            ControlEvidence::UserRecovery(recovery) => {
                referenced_parents.extend(recovery.parents.as_slice().iter().copied());
            }
            _ => {}
        }
    }
    for parent in referenced_parents {
        heads.remove(&parent);
    }
    heads.len() > 1
}

fn check_anchored_causal_containment(
    domain: AccessDomainId,
    existing: Option<&Authority>,
    anchored_heads: &CanonicalSet<DomainControlId>,
    transitions: &[ControlTransition],
) -> Result<(), RuleError> {
    let mut parents_map: BTreeMap<DomainControlId, Vec<DomainControlId>> = BTreeMap::new();
    let mut target_controls = Vec::with_capacity(transitions.len());

    for transition in transitions {
        match transition {
            ControlTransition::CreateDomain(genesis) => {
                if genesis.domain != domain {
                    return Err(RuleError::WrongScope);
                }
                let id = genesis.id();
                parents_map.entry(id).or_default();
                target_controls.push(id);
            }
            ControlTransition::ObserveDomain(record) => {
                if record.request.body.scope != ControlScope::Domain(domain) {
                    return Err(RuleError::WrongScope);
                }
                let id = DomainControlId::from_object_id(record.object_id());
                let mut deps = vec![record.request.body.predecessor];
                if let DomainChange::GrantHistory { grant } = &record.request.body.action.change {
                    deps.push(grant.plan.policy);
                }
                parents_map.insert(id, deps);
                target_controls.push(id);
            }
            ControlTransition::RecoverDomain(recovery) => {
                if recovery.domain != domain {
                    return Err(RuleError::WrongScope);
                }
                let id = recovery.id();
                let mut deps: Vec<_> = recovery.parents.as_slice().to_vec();
                if !deps.contains(&recovery.selected) {
                    deps.push(recovery.selected);
                }
                parents_map.insert(id, deps);
                target_controls.push(id);
            }
            ControlTransition::FinishDomain {
                domain: finish_domain,
                control,
                ..
            } => {
                if *finish_domain != domain {
                    return Err(RuleError::WrongScope);
                }
                target_controls.push(*control);
            }
            ControlTransition::InitializeUser { .. }
            | ControlTransition::ObserveUser(_)
            | ControlTransition::RecoverUser(_) => {
                return Err(RuleError::WrongScope);
            }
        }
    }

    let mut allowed = BTreeSet::new();
    let mut stack: Vec<_> = anchored_heads.as_slice().to_vec();
    while let Some(id) = stack.pop() {
        if !allowed.insert(id) {
            continue;
        }
        if let Some(deps) = parents_map.get(&id) {
            stack.extend(deps.iter().copied());
        } else if let Some(auth) = existing
            && let Ok(chain) = auth.selected_chain(id)
        {
            allowed.extend(chain);
        }
    }

    for id in target_controls {
        if !allowed.contains(&id)
            && !existing.is_some_and(|auth| {
                anchored_heads
                    .as_slice()
                    .iter()
                    .any(|&head| auth.has_control(head) && auth.has_control(id))
            })
        {
            return Err(RuleError::NotAuthorized);
        }
    }
    Ok(())
}

fn clone_domain_resource_history(
    source: &ResourceHistory,
    domain: AccessDomainId,
) -> ResourceHistory {
    let mut cloned = ResourceHistory::default();
    for validated in source.domain_validated_facts(domain) {
        cloned.retain(validated);
    }
    cloned
}

fn validate_historical_on(
    identities: &BTreeMap<UserId, Identity>,
    authority: &Authority,
    files: &ResourceHistory,
    fact: &OpenedResourceFact,
) -> Result<ValidatedResourceFact, RuleError> {
    let context = &fact.original().encrypted.header.context;
    if context.domain != authority.domain() {
        return Err(RuleError::WrongScope);
    }
    let device = historical_device_in(identities, context.author)?;
    let writer = authority.historical_writer(context.policy, &device)?;
    let source = authority.control_phase_secret_source(context.policy)?;
    if source.context.profile != context.profile || fact.source() != source {
        return Err(RuleError::WrongScope);
    }
    if let Some(grant) = fact.body().write_grant.as_deref() {
        historical_device_in(identities, grant.issuer)?;
    }
    files.validate(fact, &writer)
}

fn stage_opened_facts_for_seal(
    identities: &BTreeMap<UserId, Identity>,
    authority: &Authority,
    staged_files: &mut ResourceHistory,
    remaining_opened: &mut BTreeMap<FactId, OpenedResourceFact>,
    newly_validated: &mut Vec<ValidatedResourceFact>,
    seal_originals: &[SignedResourceFact],
) -> Result<(), RuleError> {
    let mut needed = Vec::new();
    for original in seal_originals {
        let id = original.id();
        if staged_files.fact(id).is_none() {
            needed.push(id);
        }
    }
    if needed.is_empty() {
        return Ok(());
    }
    let mut batch: BTreeMap<FactId, OpenedResourceFact> = BTreeMap::new();
    let mut stack = needed;
    while let Some(id) = stack.pop() {
        if staged_files.fact(id).is_some() || batch.contains_key(&id) {
            continue;
        }
        let opened = remaining_opened
            .remove(&id)
            .ok_or(RuleError::MissingFact(id))?;
        for &parent in opened.body().parents.as_slice() {
            if staged_files.fact(parent).is_none() && !batch.contains_key(&parent) {
                stack.push(parent);
            }
        }
        batch.insert(id, opened);
    }

    let mut with_writers = BTreeMap::new();
    for (id, opened) in batch {
        let context = &opened.original().encrypted.header.context;
        if context.domain != authority.domain() {
            return Err(RuleError::WrongScope);
        }
        let device = historical_device_in(identities, context.author)?;
        let writer = authority.historical_writer(context.policy, &device)?;
        let source = authority.control_phase_secret_source(context.policy)?;
        if source.context.profile != context.profile || opened.source() != source {
            return Err(RuleError::WrongScope);
        }
        with_writers.insert(id, (opened, writer));
    }

    let mut children: BTreeMap<FactId, Vec<FactId>> = BTreeMap::new();
    let mut unmet: BTreeMap<FactId, usize> = BTreeMap::new();
    let mut ready = VecDeque::new();
    for (&id, (opened, _)) in &with_writers {
        let mut missing = 0usize;
        for &parent in opened.body().parents.as_slice() {
            if staged_files.fact(parent).is_some() {
                continue;
            }
            if !with_writers.contains_key(&parent) {
                return Err(RuleError::MissingFact(parent));
            }
            children.entry(parent).or_default().push(id);
            missing += 1;
        }
        if missing == 0 {
            ready.push_back(id);
        } else {
            unmet.insert(id, missing);
        }
    }

    while let Some(id) = ready.pop_front() {
        let Some((opened, writer)) = with_writers.remove(&id) else {
            return Err(RuleError::MissingFact(id));
        };
        let validated = staged_files.validate(&opened, &writer)?;
        newly_validated.push(validated.clone());
        staged_files.retain(validated);
        if let Some(dependents) = children.remove(&id) {
            for child in dependents {
                if let Some(count) = unmet.get_mut(&child) {
                    *count -= 1;
                    if *count == 0 {
                        unmet.remove(&child);
                        ready.push_back(child);
                    }
                }
            }
        }
    }
    if !with_writers.is_empty() {
        return Err(RuleError::InvalidResourceMetadata);
    }
    Ok(())
}

fn check_completion_evidence_on(
    authority: &Authority,
    domain: AccessDomainId,
    control: DomainControlId,
    facts: &[SignedResourceFact],
) -> Result<HistorySealIndex, RuleError> {
    let Some(record) = authority.pending(control) else {
        return if facts.is_empty() && authority.is_control_ready(control)? {
            Ok(HistorySealIndex::empty(domain))
        } else {
            Err(RuleError::InvalidChange)
        };
    };
    let mut seen = BTreeSet::new();
    let mut claims: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for fact in facts {
        let context = &fact.encrypted.header.context;
        if context.domain != domain {
            return Err(RuleError::WrongScope);
        }
        let id = fact.id();
        if !seen.insert(id) {
            return Err(RuleError::NonClosedSeal);
        }
        claims.entry(context.resource).or_default().push(id);
    }
    let seal = HistorySealIndex::new(
        domain,
        claims
            .into_iter()
            .map(|(resource, ids)| (resource, CanonicalSet::new(ids)))
            .collect(),
    )
    .map_err(|_| RuleError::NonClosedSeal)?;
    if seal.commitment() != record.request.body.action.seal {
        return Err(RuleError::NonClosedSeal);
    }
    Ok(seal)
}
