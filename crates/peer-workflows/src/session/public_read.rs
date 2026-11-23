use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::EntropySource;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::replication::{
    PublicReadAnchorV1, PublicReadRequest, ReplicaDomainControlRequest, ReplicaDomainSealRequest,
    ReplicaDomainUserControlRequest,
};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, DomainControlId, DomainVisibility, EndpointId, FactId, ObjectId, ResourceKind,
    ResourceRef, UserId,
};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::objects::FileBodyClosureValidation;
use replica_kernel::replication::{
    PublicReadResponse, ReplicaDomainControlResponse, ReplicaDomainSealResponse,
    ReplicaDomainUserControlResponse,
};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::retention::ObjectState;
use replica_kernel::{
    Caller, ControlEvidence, ControlEvidenceKey, ControlStatus, ControlTransition, RuleError,
};

use super::ResourceSession;
use super::secrets::PhaseMaterialSource;
use crate::IntentError;
use crate::public_read::{PublicReadMirrorBundleV1, PublicReadMirrorManifestV1};

fn map_public_domain_control(evidence: ControlEvidence) -> Result<PublicReadResponse, IntentError> {
    Ok(PublicReadResponse::DomainControl(match evidence {
        ControlEvidence::DomainGenesis(g) => ReplicaDomainControlResponse::Genesis(g),
        ControlEvidence::DomainControl(c) => ReplicaDomainControlResponse::Control(c),
        ControlEvidence::DomainRecovery(r) => ReplicaDomainControlResponse::Recovery(r),
        _ => return Err(IntentError::InvalidSessionState),
    }))
}

fn map_public_user_control(evidence: ControlEvidence) -> Result<PublicReadResponse, IntentError> {
    Ok(PublicReadResponse::DomainUserControl(match evidence {
        ControlEvidence::UserGenesis(g) => ReplicaDomainUserControlResponse::Genesis(g),
        ControlEvidence::UserControl(c) => ReplicaDomainUserControlResponse::Control(c),
        ControlEvidence::UserRecovery(r) => ReplicaDomainUserControlResponse::Recovery(r),
        _ => return Err(IntentError::InvalidSessionState),
    }))
}

fn domain_evidence_id(evidence: &ControlEvidence) -> Option<(AccessDomainId, DomainControlId)> {
    match evidence.key()? {
        ControlEvidenceKey::Domain(domain, id) => Some((domain, id)),
        ControlEvidenceKey::User(_, _) => None,
    }
}

fn domain_evidence_transition(
    evidence: &ControlEvidence,
) -> Result<(AccessDomainId, DomainControlId, ControlTransition), IntentError> {
    match evidence {
        ControlEvidence::DomainGenesis(g) => {
            Ok((g.domain, g.id(), ControlTransition::CreateDomain(g.clone())))
        }
        ControlEvidence::DomainControl(record) => {
            let Some((domain, id)) = domain_evidence_id(evidence) else {
                return Err(RuleError::WrongScope.into());
            };
            Ok((domain, id, ControlTransition::ObserveDomain(record.clone())))
        }
        ControlEvidence::DomainRecovery(r) => Ok((
            r.domain,
            r.id(),
            ControlTransition::RecoverDomain(r.clone()),
        )),
        _ => Err(RuleError::InvalidChange.into()),
    }
}

fn is_unavailable_rule(error: &IntentError) -> bool {
    matches!(
        error,
        IntentError::Rule(
            RuleError::NotAuthorized
                | RuleError::MissingControl(_)
                | RuleError::MissingResource(_)
                | RuleError::MissingFact(_)
        )
    )
}

impl<R: Repository> ResourceSession<R> {
    pub fn public_read_anchor(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        publisher: EndpointId,
    ) -> Result<PublicReadAnchorV1, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let kernel = self.kernel()?;
        let authority = kernel.check_public_read_domain(domain)?;
        let domain_genesis = authority.domain_index_binding().genesis;
        let profile = kernel.public_read_profile(domain)?;
        let space = if let Some(root) = kernel.space_root(caller, domain)? {
            let proofs = self.cached_resource_seal_proofs(root)?;
            let handle = kernel.open_read(caller, root.domain, root.resource, &proofs)?;
            kernel.directory_view(&handle)?.space().map(|s| s.space())
        } else {
            None
        };
        Ok(PublicReadAnchorV1 {
            domain,
            domain_genesis,
            space,
            publisher,
            profile,
        })
    }

    pub fn public_read_response(
        &self,
        objects: &impl ObjectRepository,
        request: &PublicReadRequest,
    ) -> Result<PublicReadResponse, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        match self.public_read_response_inner(objects, request) {
            Ok(response) => Ok(response),
            Err(error) if is_unavailable_rule(&error) => Ok(PublicReadResponse::Unavailable),
            Err(error) => Err(error),
        }
    }

    fn public_read_response_inner(
        &self,
        objects: &impl ObjectRepository,
        request: &PublicReadRequest,
    ) -> Result<PublicReadResponse, IntentError> {
        let kernel = self.kernel()?;
        match *request {
            PublicReadRequest::DomainControl { domain, request } => {
                kernel.check_public_read_domain(domain)?;
                match request {
                    ReplicaDomainControlRequest::Head => Ok(PublicReadResponse::DomainControl(
                        ReplicaDomainControlResponse::Head(
                            kernel.public_read_domain_control_head(domain)?,
                        ),
                    )),
                    ReplicaDomainControlRequest::Original(id) => {
                        match kernel.check_public_read_domain_control(domain, id) {
                            Ok(()) => {}
                            Err(RuleError::NotAuthorized) => {
                                return Ok(PublicReadResponse::DomainControl(
                                    ReplicaDomainControlResponse::Unavailable,
                                ));
                            }
                            Err(err) => return Err(err.into()),
                        }
                        let Some(evidence) = self.local_control_evidence_with_guard(
                            ControlEvidenceKey::Domain(domain, id),
                            &mut || {
                                Ok(self
                                    .kernel()?
                                    .check_public_read_domain_control(domain, id)?)
                            },
                        )?
                        else {
                            return Ok(PublicReadResponse::DomainControl(
                                ReplicaDomainControlResponse::Unavailable,
                            ));
                        };
                        map_public_domain_control(evidence)
                    }
                }
            }
            PublicReadRequest::DomainUserControl {
                domain,
                user,
                request,
            } => {
                kernel.check_public_read_domain(domain)?;
                match request {
                    ReplicaDomainUserControlRequest::Heads => {
                        match kernel.public_read_domain_user_heads(domain, user) {
                            Ok(heads) => Ok(PublicReadResponse::DomainUserControl(
                                ReplicaDomainUserControlResponse::Heads(heads),
                            )),
                            Err(RuleError::NotAuthorized) => {
                                Ok(PublicReadResponse::DomainUserControl(
                                    ReplicaDomainUserControlResponse::Unavailable,
                                ))
                            }
                            Err(err) => Err(err.into()),
                        }
                    }
                    ReplicaDomainUserControlRequest::Original(id) => {
                        match kernel.check_public_read_domain_user_control(domain, user, id) {
                            Ok(()) => {}
                            Err(RuleError::NotAuthorized) => {
                                return Ok(PublicReadResponse::DomainUserControl(
                                    ReplicaDomainUserControlResponse::Unavailable,
                                ));
                            }
                            Err(err) => return Err(err.into()),
                        }
                        let Some(evidence) = self.local_control_evidence_with_guard(
                            ControlEvidenceKey::User(user, id),
                            &mut || {
                                Ok(self
                                    .kernel()?
                                    .check_public_read_domain_user_control(domain, user, id)?)
                            },
                        )?
                        else {
                            return Ok(PublicReadResponse::DomainUserControl(
                                ReplicaDomainUserControlResponse::Unavailable,
                            ));
                        };
                        map_public_user_control(evidence)
                    }
                }
            }
            PublicReadRequest::DomainSeal { domain, request } => {
                kernel.check_public_read_domain(domain)?;
                let control = request.control();
                match kernel.check_public_read_domain_seal_control(domain, control) {
                    Ok(()) => {}
                    Err(RuleError::NotAuthorized) => {
                        return Ok(PublicReadResponse::DomainSeal(
                            ReplicaDomainSealResponse::Unavailable,
                        ));
                    }
                    Err(err) => return Err(err.into()),
                }
                let Some(index) =
                    self.local_history_seal_index_with_guard(domain, control, &mut || {
                        Ok(self
                            .kernel()?
                            .check_public_read_domain_seal_control(domain, control)?)
                    })?
                else {
                    return Ok(PublicReadResponse::DomainSeal(
                        ReplicaDomainSealResponse::Unavailable,
                    ));
                };
                match kernel.check_public_read_domain_seal_index(domain, control, &index) {
                    Ok(()) => {}
                    Err(RuleError::NotAuthorized) => {
                        return Ok(PublicReadResponse::DomainSeal(
                            ReplicaDomainSealResponse::Unavailable,
                        ));
                    }
                    Err(err) => return Err(err.into()),
                }
                match request {
                    ReplicaDomainSealRequest::Index(_) => Ok(PublicReadResponse::DomainSeal(
                        ReplicaDomainSealResponse::Index(Box::new(index)),
                    )),
                    ReplicaDomainSealRequest::Fact { fact, .. } => {
                        match kernel.public_read_domain_seal_fact(domain, control, &index, fact) {
                            Ok(original) => Ok(PublicReadResponse::DomainSeal(
                                ReplicaDomainSealResponse::Fact(Box::new(original.clone())),
                            )),
                            Err(RuleError::NotAuthorized) => Ok(PublicReadResponse::DomainSeal(
                                ReplicaDomainSealResponse::Unavailable,
                            )),
                            Err(err) => Err(err.into()),
                        }
                    }
                }
            }
            PublicReadRequest::DomainCatalog { domain, after } => {
                let ctx = self.seal_cache.for_domain(domain, kernel);
                let page =
                    kernel.public_read_domain_catalog_page(domain, after, 128, &|resource| {
                        ctx.as_ref()
                            .map(|c| c.cached_for_resource(resource))
                            .unwrap_or_default()
                    })?;
                Ok(PublicReadResponse::DomainCatalog(page))
            }
            PublicReadRequest::ResourceInventory { target, kind } => {
                let proofs = self.cached_resource_seal_proofs(target)?;
                let facts = kernel.public_read_resource_inventory(target, kind, &proofs)?;
                Ok(PublicReadResponse::ResourceInventory(facts))
            }
            PublicReadRequest::ResourceFact { target, fact } => {
                let proofs = self.cached_resource_seal_proofs(target)?;
                let signed = kernel.public_read_resource_fact(target, fact, &proofs)?;
                Ok(PublicReadResponse::ResourceFact(Box::new(signed.clone())))
            }
            PublicReadRequest::ResourceSealProofs { target } => {
                kernel.check_public_read_domain(target.domain)?;
                let proofs = self.cached_resource_seal_proofs(target)?;
                if proofs.is_empty()
                    && kernel
                        .public_read_resource_inventory(target, ResourceKind::File, &proofs)
                        .is_err()
                    && kernel
                        .public_read_resource_inventory(target, ResourceKind::Directory, &proofs)
                        .is_err()
                {
                    return Ok(PublicReadResponse::Unavailable);
                }
                Ok(PublicReadResponse::ResourceSealProofs(proofs))
            }
            PublicReadRequest::BodyObject {
                target,
                version,
                object,
            } => {
                let proofs = self.cached_resource_seal_proofs(target)?;
                let content = kernel.public_read_file_content(target, version, &proofs)?;
                let index = kernel.public_read_domain_index_key(target.domain)?;
                let mut validator =
                    FileBodyClosureValidation::new(content.clone().into_root(), &index)?;
                while let Some(binding) = validator.next_object() {
                    let obj = objects
                        .read(binding.object_id)?
                        .ok_or(IntentError::MissingFileObject(binding.object_id))?;
                    if binding.object_id == object {
                        return Ok(PublicReadResponse::BodyObject(Box::new(obj)));
                    }
                    validator.supply(&obj)?;
                }
                let _ = validator.finish()?;
                Ok(PublicReadResponse::Unavailable)
            }
        }
    }

    pub fn apply_public_read_user_controls(
        &mut self,
        controls: &[ControlEvidence],
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        for evidence in controls {
            let transition = match evidence {
                ControlEvidence::UserGenesis(genesis) => {
                    if self.kernel()?.identity(genesis.user).is_ok() {
                        None
                    } else {
                        Some(ControlTransition::InitializeUser {
                            genesis: genesis.clone(),
                            expected_user: genesis.user,
                            expected_profile: genesis.profile,
                        })
                    }
                }
                ControlEvidence::UserControl(record) => {
                    let Some(ControlEvidenceKey::User(user, id)) = evidence.key() else {
                        return Err(RuleError::WrongScope.into());
                    };
                    if self
                        .kernel()?
                        .identity(user)
                        .is_ok_and(|id_state| id_state.has_control(id))
                    {
                        None
                    } else {
                        Some(ControlTransition::ObserveUser(record.clone()))
                    }
                }
                ControlEvidence::UserRecovery(recovery) => {
                    if self
                        .kernel()?
                        .identity(recovery.user)
                        .is_ok_and(|id_state| id_state.has_control(recovery.id()))
                    {
                        None
                    } else {
                        Some(ControlTransition::RecoverUser(recovery.clone()))
                    }
                }
                _ => return Err(RuleError::InvalidChange.into()),
            };
            if let Some(transition) = transition {
                self.apply_control(transition, entropy)?;
            }
        }
        Ok(())
    }

    pub fn cache_public_read_materials(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let (policies, status, phase_ready) = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            if authority.visibility() != DomainVisibility::PublicRead {
                return Err(RuleError::NotAuthorized.into());
            }
            (
                authority.selected_phase_key_policies()?,
                authority.status(),
                authority.qualified_phase().is_ok_and(|p| p > 0),
            )
        };
        for policy in policies {
            if let Ok(ev) = self
                .kernel()?
                .phase_material_evidence_at(caller, domain, policy)
                && let Some(secret) = ev.open_public_read().transpose()?
                && crate::secrets::StoredPhaseSecret::load(&self.store, ev.binding)?.is_none()
            {
                self.cache_received_phase_secret(
                    subject,
                    ev.binding.clone(),
                    secret,
                    PhaseMaterialSource::Policy(policy),
                    entropy,
                )?;
            }
        }
        if let Ok(ev) = self.kernel()?.phase_material_evidence(caller, domain)
            && let Some(secret) = ev.open_public_read().transpose()?
            && crate::secrets::StoredPhaseSecret::load(&self.store, ev.binding)?.is_none()
        {
            self.cache_received_phase_secret(
                subject,
                ev.binding.clone(),
                secret,
                PhaseMaterialSource::Current,
                entropy,
            )?;
        }
        if status == ControlStatus::Ready && phase_ready {
            self.reconcile_domain_materials(caller, domain, entropy)?;
        }
        Ok(())
    }

    pub fn apply_public_read_domain_controls(
        &mut self,
        caller: &Caller,
        expected_anchor: &PublicReadAnchorV1,
        domain_controls: &[ControlEvidence],
        seal_indexes: &BTreeMap<DomainControlId, HistorySealIndex>,
        seal_facts: &BTreeMap<FactId, SignedResourceFact>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        for evidence in domain_controls {
            let (domain, ctrl_id, transition) = domain_evidence_transition(evidence)?;
            if domain != expected_anchor.domain {
                return Err(RuleError::WrongScope.into());
            }
            if let ControlEvidence::DomainGenesis(genesis) = evidence
                && (genesis.visibility != DomainVisibility::PublicRead
                    || genesis.id() != expected_anchor.domain_genesis)
            {
                return Err(RuleError::WrongScope.into());
            }
            let already_has = self
                .kernel()?
                .authority(domain)
                .is_ok_and(|auth| auth.has_control(ctrl_id));
            if !already_has {
                self.apply_control(transition, entropy)?;
            }
            if self
                .kernel()?
                .authority(domain)
                .is_ok_and(|auth| auth.visibility() != DomainVisibility::PublicRead)
            {
                return Err(RuleError::NotAuthorized.into());
            }
            if self.kernel()?.authority(domain)?.status() == ControlStatus::WaitingSeal
                && self.kernel()?.authority(domain)?.heads().as_slice() == [ctrl_id]
            {
                let mut facts = Vec::new();
                if let Some(index) = seal_indexes.get(&ctrl_id) {
                    for fact_id in index.facts() {
                        let fact = seal_facts
                            .get(&fact_id)
                            .ok_or(RuleError::MissingFact(fact_id))?;
                        facts.push(fact.clone());
                    }
                    if !facts.is_empty() {
                        self.cache_public_read_materials(caller, domain, entropy)?;
                    }
                }
                self.apply_control(
                    ControlTransition::FinishDomain {
                        domain,
                        control: ctrl_id,
                        facts,
                    },
                    entropy,
                )?;
            }
            if self
                .kernel()?
                .authority(domain)
                .is_ok_and(|auth| auth.qualified_phase().is_ok_and(|p| p > 0))
            {
                self.cache_public_read_materials(caller, domain, entropy)?;
            }
        }
        Ok(())
    }

    pub fn verify_public_read_fact(&self, fact: &SignedResourceFact) -> Result<(), IntentError> {
        self.check_ready()?;
        let context = &fact.encrypted.header.context;
        let kernel = self.kernel()?;
        let _ = kernel.check_public_read_domain(context.domain)?;
        if kernel.has_resource_fact(context.domain, context.resource, fact.id())? {
            return Ok(());
        }
        let _ = crate::facts::open_original(kernel, &self.store, fact)?;
        Ok(())
    }

    pub fn retain_public_read_fact(
        &mut self,
        fact: &SignedResourceFact,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, IntentError> {
        self.check_ready()?;
        let context = &fact.encrypted.header.context;
        if self
            .kernel()?
            .has_resource_fact(context.domain, context.resource, fact.id())?
        {
            return Ok(fact.id());
        }
        self.retain_history_candidate(fact, entropy)
    }

    pub fn cache_public_read_body_object(
        &mut self,
        objects: &mut impl ObjectRepository,
        object: &CipherObjectV1,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectId, IntentError> {
        self.check_ready()?;
        object
            .validate()
            .map_err(|_| IntentError::InvalidOperation)?;
        let id = ObjectId::for_stored_object(&object.to_canonical_bytes());
        if self.retention.object_state(id) == ObjectState::Present {
            objects.recover()?;
            if objects.read(id)?.as_ref() == Some(object) {
                return Ok(id);
            }
        }
        self.cache_object(objects, object, entropy)
    }

    pub fn export_public_read_mirror(
        &self,
        objects: &impl ObjectRepository,
        domain: AccessDomainId,
    ) -> Result<PublicReadMirrorBundleV1, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let (domain_genesis, domain_control_head, participant_users) = {
            let kernel = self.kernel()?;
            let authority = kernel.check_public_read_domain(domain)?;
            let members: Vec<UserId> = authority.member_roles()?.keys().copied().collect();
            (
                authority.domain_index_binding().genesis,
                kernel.public_read_domain_control_head(domain)?,
                members,
            )
        };
        let mut seeds = vec![ControlEvidenceKey::Domain(domain, domain_control_head)];
        for user in participant_users {
            if let Ok(heads) = self.kernel()?.public_read_domain_user_heads(domain, user) {
                for head in heads.as_slice() {
                    seeds.push(ControlEvidenceKey::User(user, *head));
                }
            }
        }
        let closure = self
            .local_control_evidence_closure(seeds)?
            .ok_or(IntentError::InvalidSessionState)?;

        let mut domain_controls = Vec::new();
        let mut user_controls = Vec::new();
        for ev in closure {
            match ev.key() {
                Some(ControlEvidenceKey::Domain(d, _)) if d == domain => {
                    domain_controls.push(ev);
                }
                Some(ControlEvidenceKey::User(_, _)) => {
                    user_controls.push(ev);
                }
                _ => return Err(IntentError::InvalidSessionState),
            }
        }

        let mut seals = Vec::new();
        for ev in &domain_controls {
            let Some((_, ctrl_id)) = domain_evidence_id(ev) else {
                continue;
            };
            if self
                .kernel()?
                .check_public_read_domain_seal_control(domain, ctrl_id)
                .is_ok()
                && let Some(index) = self.local_history_seal_index(domain, ctrl_id)?
            {
                self.kernel()?
                    .check_public_read_domain_seal_index(domain, ctrl_id, &index)?;
                if !index.claims().is_empty() {
                    seals.push((ctrl_id, index));
                }
            }
        }
        let mut seal_facts = Vec::new();
        for (ctrl_id, index) in &seals {
            for fact_id in index.facts() {
                let fact = self
                    .kernel()?
                    .public_read_domain_seal_fact(domain, *ctrl_id, index, fact_id)?;
                seal_facts.push((*ctrl_id, fact.clone()));
            }
        }
        let (seal_control, seal_index, extra_seal_indexes) = match seals.pop() {
            Some((ctrl_id, latest)) => (Some(ctrl_id), Some(latest), seals),
            None => (None, None, Vec::new()),
        };
        let seal_root_hash = seal_index
            .as_ref()
            .map(|idx| *idx.commitment().root.as_bytes());

        let kernel = self.kernel()?;
        let ctx = self.seal_cache.for_domain(domain, kernel);
        let facts = kernel.public_read_all_disclosed_facts(domain, &|resource| {
            ctx.as_ref()
                .map(|c| c.cached_for_resource(resource))
                .unwrap_or_default()
        })?;
        let mut resources = BTreeSet::new();
        let mut seal_proofs = Vec::new();
        for fact in &facts {
            resources.insert(fact.encrypted.header.context.resource);
        }
        for resource in &resources {
            if let Some(ref cache) = ctx {
                for (control, proof) in cache.cached_for_resource(*resource) {
                    seal_proofs.push((*resource, control, proof));
                }
            }
        }

        let index = kernel.public_read_domain_index_key(domain)?;
        let mut objects_by_id: BTreeMap<ObjectId, CipherObjectV1> = BTreeMap::new();
        for fact in &facts {
            let ctx_ref = &fact.encrypted.header.context;
            if ctx_ref.kind != ResourceKind::File {
                continue;
            }
            let target = ResourceRef {
                domain: ctx_ref.domain,
                resource: ctx_ref.resource,
            };
            let proofs = ctx
                .as_ref()
                .map(|c| c.cached_for_resource(ctx_ref.resource))
                .unwrap_or_default();
            let content = kernel.public_read_file_content(target, fact.id(), &proofs)?;
            let mut validator =
                FileBodyClosureValidation::new(content.clone().into_root(), &index)?;
            while let Some(binding) = validator.next_object() {
                let obj = objects
                    .read(binding.object_id)?
                    .ok_or(IntentError::MissingFileObject(binding.object_id))?;
                validator.supply(&obj)?;
                objects_by_id.entry(binding.object_id).or_insert(obj);
            }
            let _ = validator.finish()?;
        }

        let body_object_ids: Vec<ObjectId> = objects_by_id.keys().copied().collect();
        let body_objects: Vec<CipherObjectV1> = objects_by_id.into_values().collect();
        let manifest = PublicReadMirrorManifestV1 {
            domain,
            domain_genesis,
            domain_control_head,
            seal_control,
            seal_root_hash,
            resource_count: resources.len() as u64,
            fact_count: facts.len() as u64,
            body_object_ids,
        };
        let bundle = PublicReadMirrorBundleV1 {
            manifest,
            domain_controls,
            user_controls,
            seal_index,
            seal_facts,
            facts,
            seal_proofs,
            body_objects,
            extra_seal_indexes,
        };
        bundle.validate_objects()?;
        Ok(bundle)
    }

    pub fn import_public_read_mirror(
        &mut self,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        expected_anchor: &PublicReadAnchorV1,
        bundle: &PublicReadMirrorBundleV1,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        if bundle.manifest.domain != expected_anchor.domain
            || bundle.manifest.domain_genesis != expected_anchor.domain_genesis
        {
            return Err(RuleError::WrongScope.into());
        }
        bundle.validate_objects()?;
        if bundle.facts.len() as u64 != bundle.manifest.fact_count {
            return Err(IntentError::InvalidOperation);
        }

        let mut seal_indexes = BTreeMap::new();
        if let (Some(ctrl), Some(index)) = (bundle.manifest.seal_control, &bundle.seal_index) {
            if bundle.manifest.seal_root_hash != Some(*index.commitment().root.as_bytes()) {
                return Err(IntentError::InvalidOperation);
            }
            seal_indexes.insert(ctrl, index.clone());
        } else if bundle.manifest.seal_control.is_some() || bundle.seal_index.is_some() {
            return Err(IntentError::InvalidOperation);
        }
        for (ctrl, index) in &bundle.extra_seal_indexes {
            seal_indexes.insert(*ctrl, index.clone());
        }
        let mut seal_facts = BTreeMap::new();
        for (_ctrl, fact) in &bundle.seal_facts {
            seal_facts.insert(fact.id(), fact.clone());
        }

        self.apply_public_read_user_controls(&bundle.user_controls, entropy)?;
        self.apply_public_read_domain_controls(
            caller,
            expected_anchor,
            &bundle.domain_controls,
            &seal_indexes,
            &seal_facts,
            entropy,
        )?;

        let (head, genesis) = {
            let kernel = self.kernel()?;
            let authority = kernel.check_public_read_domain(expected_anchor.domain)?;
            (
                kernel.public_read_domain_control_head(expected_anchor.domain)?,
                authority.domain_index_binding().genesis,
            )
        };
        if genesis != expected_anchor.domain_genesis || head != bundle.manifest.domain_control_head
        {
            return Err(IntentError::InvalidOperation);
        }

        self.cache_public_read_materials(caller, expected_anchor.domain, entropy)?;

        let mut proofs_to_cache = Vec::with_capacity(bundle.seal_proofs.len());
        for (_res, control, proof) in &bundle.seal_proofs {
            proofs_to_cache.push((*control, proof.clone()));
        }
        if !proofs_to_cache.is_empty() {
            self.cache_resource_seal_proofs(expected_anchor.domain, &proofs_to_cache, entropy)?;
        }

        for fact in &bundle.facts {
            if fact.encrypted.header.context.domain != expected_anchor.domain {
                return Err(RuleError::WrongScope.into());
            }
            self.retain_public_read_fact(fact, entropy)?;
        }

        let mut objects_by_id = BTreeMap::new();
        for (id, obj) in bundle
            .manifest
            .body_object_ids
            .iter()
            .zip(&bundle.body_objects)
        {
            objects_by_id.insert(*id, obj);
        }
        let index = self
            .kernel()?
            .public_read_domain_index_key(expected_anchor.domain)?;
        let ctx = self
            .seal_cache
            .for_domain(expected_anchor.domain, self.kernel()?);
        let mut validated_objects = BTreeSet::new();
        for fact in &bundle.facts {
            let ctx_ref = &fact.encrypted.header.context;
            if ctx_ref.kind != ResourceKind::File {
                continue;
            }
            let target = ResourceRef {
                domain: ctx_ref.domain,
                resource: ctx_ref.resource,
            };
            let proofs = ctx
                .as_ref()
                .map(|c| c.cached_for_resource(ctx_ref.resource))
                .unwrap_or_default();
            let content = self
                .kernel()?
                .public_read_file_content(target, fact.id(), &proofs)?;
            let mut validator =
                FileBodyClosureValidation::new(content.clone().into_root(), &index)?;
            while let Some(binding) = validator.next_object() {
                let obj = objects_by_id
                    .get(&binding.object_id)
                    .copied()
                    .ok_or(IntentError::MissingFileObject(binding.object_id))?;
                validator.supply(obj)?;
                validated_objects.insert(binding.object_id);
            }
            let _ = validator.finish()?;
        }
        for id in validated_objects {
            if let Some(obj) = objects_by_id.get(&id) {
                self.cache_public_read_body_object(objects, obj, entropy)?;
            }
        }
        Ok(())
    }
}
