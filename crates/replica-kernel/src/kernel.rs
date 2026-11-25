use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use protocol_crypto::{
    DeviceSigner, DeviceSigningPurpose, EntropySource, SigningDomain, verify_ed25519_signature,
};
use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, EndpointId, FactId, ObjectId, ResourceId,
    UserControlId, UserId,
};

use crate::authority::{Authority, DomainChange, DomainGenesis, DomainProposal, DomainRecovery};
use crate::control::next;
use crate::files::{
    OpenedResourceFact, ResourceHistory, ResourceHistoryBasis, ValidatedResourceFact,
};
use crate::identity::{DeviceChanges, Identity, UserRecovery, VerifiedDevice};
use crate::lifetime::Lifetime;
use crate::{ControlRecord, ControlStatus, DeviceRef, RuleError, Subject};

mod keys;
pub(crate) use keys::envelope_for as envelope_for_slice;
pub use keys::{DomainIndexHandle, KeyPublication, PhaseSecretHandle, PreparedKeyDistribution};
mod files;
pub use files::{DirectoryWritePlan, FileReadHandle, FileReadRequest, FileWritePlan};
mod logs;
pub use logs::LogWritePlan;
mod reading;
pub use reading::ReadHandle;
mod work;
pub use work::{LocalWorkHandle, WorkDisposition};
mod control;
pub use control::{ControlCheckpoint, ControlTransition};
mod history;
mod metadata;
pub use metadata::HistoricalFactEvidence;
mod management;
pub use history::{HistoricalPhaseSecretHandle, HistoryKeyPublication};
mod private_keys;
mod recovery;
mod replication;
mod scopes;
mod seals;
pub use recovery::{
    HistoricalFileRecoveryInput, HistoricalPhaseMaterial, OpenedFileRecoveryBundle,
    PlannedFileRecoveryBasis, RecoveryBundleBodyCheck, RecoveryBundleError,
    RecoveryBundleRangeReader, RecoveryBundleReadStep, VerifiedHistoricalFileRecovery,
    VerifiedRecoveryBundleBody, open_file_recovery_bundle, seal_file_recovery_bundle,
    verify_historical_file_recovery,
};
pub use replication::{
    DeviceSession, DeviceSessionInvalidated, DeviceSessionStart, DomainControlIntakeInvalidated,
    DomainControlPreviewStep, PendingDeviceSession, RecoverySession, RecoverySessionInvalidated,
    RecoverySessionStart, ReplicaCandidateStatus, ReplicaDomainControlIntake,
    ReplicaDomainControlView, ReplicaDomainSealIntake, ReplicaFileIntake, ReplicaFileView,
    ReplicaIntake, ReplicaInvalidated, ReplicaInventoryChanged, ReplicaInventoryCursor,
    ReplicaInventoryPage, ReplicaInventorySnapshot, ReplicaUserControlIntake, ReplicaView,
    UserControlIntakeInvalidated,
};
use scopes::{IdentityRevision, ScopeDependencies};

#[derive(Clone, Debug, Eq, PartialEq)]
struct Generations {
    identities: IdentityRevision,
    authority: u64,
    lock: u64,
}

/// Established by a trusted local signer, never by a self-reported role.
pub struct Caller {
    subject: Subject,
    instance: [u8; 32],
    lock: u64,
}

impl Caller {
    pub fn subject(&self) -> Subject {
        self.subject
    }
}

/// Preparation is isolated. Commit rechecks qualification and all generations.
pub struct PreparedAdmission {
    caller: Subject,
    instance: [u8; 32],
    validated: ValidatedResourceFact,
    generations: Generations,
}

impl PreparedAdmission {
    /// The signed metadata candidate, not a durable-save receipt.
    pub fn fact(&self) -> &OpenedResourceFact {
        self.validated.fact()
    }
}

/// The model has no persistence barrier and never reports a durable save,
/// CryptoReady, network publication, or completed protection.
pub struct Kernel {
    identities: BTreeMap<UserId, Identity>,
    endpoint_index: BTreeMap<EndpointId, BTreeSet<Subject>>,
    user_endpoints: BTreeMap<UserId, Vec<(EndpointId, Subject)>>,
    domains: BTreeMap<AccessDomainId, Authority>,
    scope_dependencies: ScopeDependencies,
    control_checkpoint_digest: OnceLock<ObjectId>,
    files: ResourceHistory,
    work: BTreeMap<FactId, OpenedResourceFact>,
    instance: [u8; 32],
    lock_generation: u64,
    identities_epoch: u64,
    locked: bool,
    lifetime: Lifetime,
    user_bootstrap: Lifetime,
    domain_bootstrap: Lifetime,
}

impl Kernel {
    pub fn new(entropy: &mut impl EntropySource) -> Result<Self, RuleError> {
        let mut instance = [0; 32];
        entropy
            .fill_256_bits(&mut instance)
            .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
        Ok(Self {
            identities: BTreeMap::new(),
            endpoint_index: BTreeMap::new(),
            user_endpoints: BTreeMap::new(),
            domains: BTreeMap::new(),
            scope_dependencies: ScopeDependencies::default(),
            control_checkpoint_digest: OnceLock::new(),
            files: ResourceHistory::default(),
            work: BTreeMap::new(),
            instance,
            lock_generation: 0,
            identities_epoch: 0,
            locked: false,
            lifetime: Lifetime::default(),
            user_bootstrap: Lifetime::default(),
            domain_bootstrap: Lifetime::default(),
        })
    }

    pub fn add_identity(&mut self, identity: Identity) -> Result<(), RuleError> {
        if self.identities.contains_key(&identity.user()) {
            return Err(RuleError::InvalidChange);
        }
        let user = identity.user();
        self.identities.insert(user, identity);
        self.identities_epoch = next(self.identities_epoch)?;
        self.invalidate_control_checkpoint_digest();
        self.refresh_endpoint_index(user);
        self.user_bootstrap = Lifetime::default();
        self.scope_dependencies.invalidate(user);
        self.refresh_management_barriers(user)?;
        Ok(())
    }

    pub fn identity(&self, user: UserId) -> Result<&Identity, RuleError> {
        self.identities.get(&user).ok_or(RuleError::NotAuthorized)
    }

    pub fn user_ids(&self) -> Vec<UserId> {
        self.identities.keys().copied().collect()
    }

    pub fn authority(&self, domain: AccessDomainId) -> Result<&Authority, RuleError> {
        self.domains.get(&domain).ok_or(RuleError::NotAuthorized)
    }

    pub fn domain_ids(&self) -> Vec<AccessDomainId> {
        self.domains.keys().copied().collect()
    }

    pub fn authenticate(
        &self,
        subject: Subject,
        signer: &impl DeviceSigner,
    ) -> Result<Caller, RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        self.prove_local_subject(subject, signer)?;
        Ok(Caller {
            subject,
            instance: self.instance,
            lock: self.lock_generation,
        })
    }

    /// Revalidate a host caller before a product service accesses its state.
    /// Resolve an active non-retired endpoint to its unique owning `Subject`.
    pub fn subject_for_endpoint(&self, endpoint: EndpointId) -> Result<Subject, RuleError> {
        let Some(subjects) = self.endpoint_index.get(&endpoint) else {
            return Err(RuleError::NotAuthorized);
        };
        let mut iter = subjects.iter().copied();
        let first = iter.next().ok_or(RuleError::NotAuthorized)?;
        if iter.next().is_some() {
            return Err(RuleError::DuplicateDevice);
        }
        Ok(first)
    }

    fn refresh_endpoint_index(&mut self, user: UserId) {
        if let Some(previous) = self.user_endpoints.remove(&user) {
            for (endpoint, subject) in previous {
                if let Some(subjects) = self.endpoint_index.get_mut(&endpoint) {
                    subjects.remove(&subject);
                    if subjects.is_empty() {
                        self.endpoint_index.remove(&endpoint);
                    }
                }
            }
        }
        let Some(identity) = self.identities.get(&user) else {
            return;
        };
        let Ok(devices) = identity.active_devices() else {
            return;
        };
        let mut current = Vec::with_capacity(devices.len());
        for device in devices {
            let endpoint = device.registration().endpoint;
            let subject = device.reference().subject;
            self.endpoint_index
                .entry(endpoint)
                .or_default()
                .insert(subject);
            current.push((endpoint, subject));
        }
        if !current.is_empty() {
            self.user_endpoints.insert(user, current);
        }
    }

    /// Enumerate deduplicated active remote peer `(Subject, EndpointId)` pairs
    /// across the caller's own user and all readable domains.
    pub fn known_peer_endpoints(
        &self,
        caller: &Caller,
    ) -> Result<Vec<(Subject, EndpointId)>, RuleError> {
        let local = self.caller_subject(caller)?;
        let mut users = BTreeSet::from([local.user]);
        for authority in self.domains.values() {
            if authority.can_read_content(local.user).is_ok()
                && let Ok(members) = authority.members()
            {
                users.extend(members);
            }
        }
        let mut peers = BTreeMap::new();
        for user in users {
            let Ok(identity) = self.identity(user) else {
                continue;
            };
            let Ok(devices) = identity.active_devices() else {
                continue;
            };
            for device in devices {
                let subject = device.reference().subject;
                if subject != local {
                    peers.insert(subject, device.registration().endpoint);
                }
            }
        }
        Ok(peers.into_iter().collect())
    }

    pub fn caller_subject(&self, caller: &Caller) -> Result<Subject, RuleError> {
        self.check_caller(caller)?;
        Ok(caller.subject)
    }

    pub fn lock(&mut self) -> Result<(), RuleError> {
        self.locked = true;
        self.lifetime.close();
        self.lock_generation = next(self.lock_generation)?;
        Ok(())
    }

    pub fn unlock(
        &mut self,
        subject: Subject,
        signer: &impl DeviceSigner,
    ) -> Result<Caller, RuleError> {
        self.prove_local_subject(subject, signer)?;
        self.lock_generation = next(self.lock_generation)?;
        self.locked = false;
        self.lifetime = Lifetime::default();
        Ok(Caller {
            subject,
            instance: self.instance,
            lock: self.lock_generation,
        })
    }

    pub fn create_domain(
        &mut self,
        caller: &Caller,
        genesis: &DomainGenesis,
    ) -> Result<(), RuleError> {
        self.check_caller(caller)?;
        if caller.subject != genesis.owner.subject || self.domains.contains_key(&genesis.domain) {
            return Err(RuleError::InvalidChange);
        }
        self.install_domain(genesis)
    }

    fn install_domain(&mut self, genesis: &DomainGenesis) -> Result<(), RuleError> {
        if self.domains.contains_key(&genesis.domain) {
            return Err(RuleError::InvalidChange);
        }
        let owner = self.current_bound(genesis.owner)?;
        let host = self.current_bound(genesis.host)?;
        let authority = Authority::initialize(genesis, &owner, &host)?;
        self.domains.insert(genesis.domain, authority);
        self.invalidate_control_checkpoint_digest();
        self.domain_bootstrap = Lifetime::default();
        self.refresh_scope_dependencies(genesis.domain);
        Ok(())
    }

    pub fn observe_user(
        &mut self,
        record: &ControlRecord<DeviceChanges>,
    ) -> Result<UserControlId, RuleError> {
        let user = record.request.body.requester.subject.user;
        let identity = self
            .identities
            .get_mut(&user)
            .ok_or(RuleError::NotAuthorized)?;
        let previous = identity.generation();
        let id = identity.observe(record)?;
        if previous != identity.generation() {
            self.identities_epoch = next(self.identities_epoch)?;
            self.invalidate_control_checkpoint_digest();
            self.refresh_endpoint_index(user);
            self.scope_dependencies.invalidate(user);
        }
        self.refresh_management_barriers(user)?;
        Ok(id)
    }

    pub fn recover_user(&mut self, recovery: &UserRecovery) -> Result<UserControlId, RuleError> {
        let identity = self
            .identities
            .get_mut(&recovery.user)
            .ok_or(RuleError::NotAuthorized)?;
        let previous = identity.generation();
        let id = identity.recover(recovery)?;
        if previous != identity.generation() {
            self.identities_epoch = next(self.identities_epoch)?;
            self.invalidate_control_checkpoint_digest();
            self.refresh_endpoint_index(recovery.user);
            self.scope_dependencies.invalidate(recovery.user);
        }
        self.refresh_management_barriers(recovery.user)?;
        Ok(id)
    }

    /// Admit a currently qualified control transition. Importing an unknown
    /// historical control chain is not part of this in-memory model's API.
    pub fn observe_domain(
        &mut self,
        domain: AccessDomainId,
        record: &ControlRecord<DomainProposal>,
    ) -> Result<DomainControlId, RuleError> {
        // Known records are idempotent even if their historical author retired.
        let id = DomainControlId::from_object_id(record.object_id());
        let authority = self.authority(domain)?;
        if authority.has_control(id) {
            return Ok(id);
        }
        let was_forked = authority.status() == ControlStatus::Fork;
        record.request.verify()?;
        let devices = self.domain_control_devices(domain, &record.request.body, record.host)?;
        let authority = self
            .domains
            .get_mut(&domain)
            .ok_or(RuleError::NotAuthorized)?;
        let id = authority.observe(
            record,
            &devices.requester,
            &devices.host,
            devices.next_host.as_ref(),
        )?;
        let is_forked = authority.status() == ControlStatus::Fork;
        self.invalidate_control_checkpoint_digest();
        if was_forked || is_forked {
            self.refresh_scope_dependencies(domain);
            self.scope_dependencies.invalidate_domain(domain);
        } else {
            match &record.request.body.action.change {
                DomainChange::SetMember {
                    user,
                    role: Some(_),
                } => {
                    self.scope_dependencies.add_user(domain, *user);
                }
                DomainChange::AdmitMemberWithGrant {
                    user, phase_grant, ..
                } => {
                    self.scope_dependencies.add_user(domain, *user);
                    if phase_grant.is_some() {
                        self.scope_dependencies.invalidate_domain(domain);
                    }
                }
                DomainChange::GrantPhaseAccess { .. } => {
                    self.scope_dependencies.invalidate_domain(domain);
                }
                DomainChange::SetMember { role: None, .. }
                | DomainChange::Seal
                | DomainChange::RotateSecret { .. }
                | DomainChange::GrantHistory { .. }
                | DomainChange::Handoff { .. }
                | DomainChange::TransferOwnership { .. }
                | DomainChange::RevokeGrant { .. }
                | DomainChange::SetGroupMember { .. }
                | DomainChange::RevokeWriteGrant { .. } => {}
            }
        }
        Ok(id)
    }

    pub fn finish_domain(
        &mut self,
        domain: AccessDomainId,
        id: DomainControlId,
        additions: &HistorySealIndex,
    ) -> Result<(), RuleError> {
        let authority = self.authority(domain)?;
        if !authority.has_control(id) {
            return Err(RuleError::MissingControl(id.object_id()));
        }
        let Some(record) = authority.pending(id) else {
            return if authority.is_control_ready(id)? {
                Ok(())
            } else {
                Err(RuleError::ClosedPhase)
            };
        };
        // This control's qualification was already verified at observation.
        // Completing its historical seal grants no current ability while the
        // independent management-retirement barrier remains in force.
        let base = record.request.body.predecessor;
        let removed_user = match &record.request.body.action.change {
            DomainChange::SetMember { user, role: None } => Some(*user),
            _ => None,
        };
        let invalidates_phase_grants = matches!(
            &record.request.body.action.change,
            DomainChange::GrantPhaseAccess { .. }
                | DomainChange::AdmitMemberWithGrant {
                    phase_grant: Some(_),
                    ..
                }
        );
        if additions.domain() != domain || additions.commitment() != record.request.body.action.seal
        {
            return Err(RuleError::NonClosedSeal);
        }
        let seal = self
            .files
            .validate_seal(authority.domain_seal_basis(base)?, additions)?;
        let authority = self.domains.get_mut(&domain).ok_or(RuleError::WrongScope)?;
        authority.finish(id, &seal)?;
        let is_forked = authority.status() == ControlStatus::Fork;
        let still_in_scope = removed_user.is_some_and(|user| authority.is_user_in_scope(user));
        self.invalidate_control_checkpoint_digest();
        if is_forked {
            self.refresh_scope_dependencies(domain);
            self.scope_dependencies.invalidate_domain(domain);
        } else {
            if let Some(user) = removed_user
                && !still_in_scope
            {
                self.scope_dependencies.remove_user(domain, user);
            }
            if invalidates_phase_grants {
                self.scope_dependencies.invalidate_domain(domain);
            }
        }
        Ok(())
    }

    /// Build candidate commitment evidence from retained metadata. This does
    /// not confirm its phase, close the set or grant output qualification.
    pub fn history_seal_index(
        &self,
        domain: AccessDomainId,
        additions: &protocol_types::CanonicalSet<FactId>,
    ) -> Result<HistorySealIndex, RuleError> {
        let mut claims: BTreeMap<ResourceId, Vec<FactId>> = BTreeMap::new();
        for id in additions.as_slice() {
            let fact = self.files.fact(*id).ok_or(RuleError::MissingFact(*id))?;
            if fact.body().domain != domain {
                return Err(RuleError::WrongScope);
            }
            claims.entry(fact.body().resource).or_default().push(*id);
        }
        HistorySealIndex::new(
            domain,
            claims
                .into_iter()
                .map(|(resource, ids)| (resource, protocol_types::CanonicalSet::new(ids)))
                .collect(),
        )
        .map_err(|_| RuleError::NonClosedSeal)
    }

    /// Build and validate the additions to the current completed seal.
    pub fn current_seal_index(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<HistorySealIndex, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        authority.can_read(caller.subject.user)?;
        let current = authority.current_control()?;
        self.build_seal_index(domain, current)
    }

    /// Build and validate the additions relative to a known completed control.
    pub fn seal_index_for(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        base: DomainControlId,
    ) -> Result<HistorySealIndex, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        authority.can_read(caller.subject.user)?;
        self.build_seal_index(domain, base)
    }

    fn build_seal_index(
        &self,
        domain: AccessDomainId,
        base: DomainControlId,
    ) -> Result<HistorySealIndex, RuleError> {
        let authority = self.authority(domain)?;
        let basis = authority.domain_seal_basis(base)?;
        let current_author = |subject| self.current_subject(subject).is_ok();
        let mut claims: BTreeMap<ResourceId, CanonicalSet<FactId>> = BTreeMap::new();
        for resource in self.files.domain_resources(domain) {
            let resource_basis =
                ResourceHistoryBasis::settled(basis.for_resource(resource), &current_author);
            let Some((_, kind)) = self
                .files
                .eligible_genesis_kind(resource, &resource_basis)?
            else {
                continue;
            };
            let additions: Vec<_> = self
                .files
                .ordered_history(resource, kind, resource_basis)?
                .into_iter()
                .filter(|id| !basis.for_resource(resource).is_confirmed(id))
                .collect();
            if !additions.is_empty() {
                claims.insert(resource, CanonicalSet::new(additions));
            }
        }
        let index = HistorySealIndex::new(domain, claims).map_err(|_| RuleError::NonClosedSeal)?;
        self.files.validate_seal(basis, &index)?;
        Ok(index)
    }

    pub fn recover_domain(
        &mut self,
        recovery: &DomainRecovery,
    ) -> Result<DomainControlId, RuleError> {
        let host = self.current_bound(recovery.host)?;
        let authority = self
            .domains
            .get_mut(&recovery.domain)
            .ok_or(RuleError::NotAuthorized)?;
        let previous = authority.generation();
        let id = authority.recover(recovery, &host)?;
        let changed = previous != authority.generation();
        if changed {
            self.invalidate_control_checkpoint_digest();
        }
        self.refresh_scope_dependencies(recovery.domain);
        if changed {
            self.scope_dependencies.invalidate_domain(recovery.domain);
        }
        Ok(id)
    }

    pub fn prepare_admission(
        &self,
        caller: &Caller,
        fact: &OpenedResourceFact,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_caller(caller)?;
        if fact.body().author.subject != caller.subject {
            return Err(RuleError::WrongSubject);
        }
        let validated = self.validate_current_admission(fact)?;
        Ok(PreparedAdmission {
            caller: caller.subject,
            instance: self.instance,
            validated,
            generations: self.generations(fact.body().domain)?,
        })
    }

    pub(super) fn verify_live_write_grant(
        &self,
        authority: &Authority,
        domain: AccessDomainId,
        resource: ResourceId,
        writer: UserId,
        grant: &crate::grants::SignedGrantV1,
    ) -> Result<(), RuleError> {
        grant.verify_signature()?;
        let Some(action) = grant.write_resource() else {
            return Err(RuleError::InvalidChange);
        };
        if action.domain != domain
            || action.domain_genesis != authority.domain_index_binding().genesis
            || action.resource != resource
        {
            return Err(RuleError::WrongScope);
        }
        if action.grantee != writer {
            return Err(RuleError::WrongSubject);
        }
        if authority.is_write_grant_revoked(grant.grant_id)? {
            return Err(RuleError::NotAuthorized);
        }
        self.identity(grant.issuer.subject.user)?
            .current_device(grant.issuer.subject.device)?;
        if !authority
            .current_role(grant.issuer.subject.user)?
            .is_manager_or_owner()
        {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    fn authorize_live_validated_fact(
        &self,
        authority: &Authority,
        validated: &ValidatedResourceFact,
        current_role: crate::authority::Role,
        has_live_write_grant: bool,
    ) -> Result<(), RuleError> {
        let genesis_policy = self.files.validated_genesis_policy(validated)?;
        if !has_live_write_grant
            && let protocol_types::ResourceWritePolicy::Group(group) = genesis_policy
        {
            authority.check_group_write_barrier(group, validated.fact().body().policy)?;
        }
        let writer_user = validated.fact().body().author.subject.user;
        let in_write_group = |policy: protocol_types::ResourceWritePolicy| match policy {
            protocol_types::ResourceWritePolicy::Group(group) => authority
                .is_group_member(group, writer_user)
                .unwrap_or(false),
            _ => false,
        };
        self.files.authorize_validated_role(
            validated,
            current_role,
            &in_write_group,
            has_live_write_grant,
        )
    }

    fn validate_current_admission(
        &self,
        fact: &OpenedResourceFact,
    ) -> Result<ValidatedResourceFact, RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        let authority = self.authority(fact.body().domain)?;
        if self.historical_phase_secret_source(fact.body().domain, fact.body().policy)?
            != fact.source()
        {
            return Err(RuleError::WrongScope);
        }
        self.current_phase_source(fact.body().author.subject, fact.body().domain)?;
        let current_role = authority.current_role(fact.body().author.subject.user)?;
        let has_live_write_grant = if let Some(grant) = fact.body().write_grant.as_deref() {
            self.verify_live_write_grant(
                authority,
                fact.body().domain,
                fact.body().resource,
                fact.body().author.subject.user,
                grant,
            )?;
            true
        } else {
            false
        };
        if !has_live_write_grant && !current_role.can_edit() {
            return Err(RuleError::NotAuthorized);
        }
        let authorization = authority
            .historical_writer(fact.body().policy, &self.current_bound(fact.body().author)?)?;
        if authorization.phase != authority.current_phase()? {
            return Err(RuleError::ClosedPhase);
        }
        let validated = self.files.validate(fact, &authorization)?;
        self.authorize_live_validated_fact(
            authority,
            &validated,
            current_role,
            has_live_write_grant,
        )?;
        let current_author = |subject| self.current_subject(subject).is_ok();
        let control = authority.current_control()?;
        self.files.validate_current_ancestry(
            fact,
            self.settled_basis(authority, control, fact.body().resource, &current_author)?,
        )?;
        Ok(validated)
    }

    /// Reverify a locally committed admission in its authenticated journal
    /// position, before subsequent control changes. This restores no caller or
    /// capability and is not an unknown-history network import shortcut.
    pub fn replay_admission(&mut self, fact: &OpenedResourceFact) -> Result<FactId, RuleError> {
        let validated = self.validate_current_admission(fact)?;
        let body = fact.body();
        let authority = self.authority(body.domain)?;
        let epoch = self.settled_epoch(authority, authority.current_control()?);
        self.files.retain(validated);
        self.files
            .mark_ancestry_verified(body.domain, body.resource, epoch, fact.id());
        Ok(fact.id())
    }

    /// An incremental recovery checkpoint, never proof of body availability.
    pub fn retained_fact_count(&self) -> u64 {
        self.files.fact_count()
    }

    /// Monotonic counter incremented whenever any user identity control state changes
    /// (device enrollment, retirement, or user recovery).
    pub fn identities_epoch(&self) -> u64 {
        self.identities_epoch
    }

    /// Recheck a fixed preparation between bounded host steps without admitting it.
    pub fn check_prepared_admission(&self, prepared: &PreparedAdmission) -> Result<(), RuleError> {
        self.check_generations(
            prepared.instance,
            prepared.fact().body().domain,
            &prepared.generations,
        )?;
        self.current_subject(prepared.caller)?;
        let authority = self.authority(prepared.fact().body().domain)?;
        let current_role = authority.current_role(prepared.caller.user)?;
        let has_live_write_grant =
            if let Some(grant) = prepared.fact().body().write_grant.as_deref() {
                self.verify_live_write_grant(
                    authority,
                    prepared.fact().body().domain,
                    prepared.fact().body().resource,
                    prepared.fact().body().author.subject.user,
                    grant,
                )?;
                true
            } else {
                false
            };
        self.authorize_live_validated_fact(
            authority,
            &prepared.validated,
            current_role,
            has_live_write_grant,
        )?;
        Ok(())
    }

    pub fn commit_admission(&mut self, prepared: PreparedAdmission) -> Result<FactId, RuleError> {
        self.check_prepared_admission(&prepared)?;
        let id = prepared.fact().id();
        let domain = prepared.fact().body().domain;
        let resource = prepared.fact().body().resource;
        let authority = self.authority(domain)?;
        let epoch = self.settled_epoch(authority, authority.current_control()?);
        self.files.retain(prepared.validated);
        self.files
            .mark_ancestry_verified(domain, resource, epoch, id);
        Ok(id)
    }

    pub(super) fn settled_epoch(
        &self,
        authority: &Authority,
        control: DomainControlId,
    ) -> crate::files::SettledEpoch {
        crate::files::SettledEpoch {
            control,
            authority_generation: authority.generation(),
            identities_epoch: self.identities_epoch,
        }
    }

    pub(super) fn settled_basis<'a>(
        &self,
        authority: &'a Authority,
        control: DomainControlId,
        resource: ResourceId,
        current_author: &'a dyn Fn(Subject) -> bool,
    ) -> Result<ResourceHistoryBasis<'a>, RuleError> {
        Ok(ResourceHistoryBasis::settled_with_epoch(
            authority.seal_basis(control, resource)?,
            self.settled_epoch(authority, control),
            current_author,
        ))
    }

    pub fn check_write_resource_grant(
        &self,
        caller: &Caller,
        target: protocol_types::ResourceRef,
        grant: &crate::grants::SignedGrantV1,
    ) -> Result<(), RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(target.domain)?;
        self.verify_live_write_grant(
            authority,
            target.domain,
            target.resource,
            caller.subject.user,
            grant,
        )
    }

    fn current_subject(&self, subject: Subject) -> Result<VerifiedDevice, RuleError> {
        self.identity(subject.user)?.current_device(subject.device)
    }

    pub(super) fn invalidate_control_checkpoint_digest(&mut self) {
        self.control_checkpoint_digest = OnceLock::new();
    }

    fn refresh_scope_dependencies(&mut self, domain: AccessDomainId) {
        // Pending parents and fork heads remain dependencies until the same
        // authority rules stop considering them part of the live scope.
        self.scope_dependencies
            .bind(domain, self.domains[&domain].scope_users());
    }

    fn refresh_management_barriers(&mut self, user: UserId) -> Result<(), RuleError> {
        let identity = self.identity(user)?;
        let affected: Vec<_> =
            self.scope_dependencies
                .affected(user)
                .filter(|domain| {
                    // Every management host belongs to its branch's members.
                    self.domains[domain].management_hosts().iter().any(|host| {
                        host.user == user && identity.current_device(host.device).is_err()
                    })
                })
                .collect();
        let mut suspended_any = false;
        for domain in affected {
            let authority = self.domains.get_mut(&domain).ok_or(RuleError::WrongScope)?;
            let was_suspended = authority.management_suspended();
            authority.suspend_management()?;
            if !was_suspended && authority.management_suspended() {
                suspended_any = true;
            }
        }
        if suspended_any {
            self.invalidate_control_checkpoint_digest();
        }
        Ok(())
    }

    fn current_bound(&self, reference: DeviceRef) -> Result<VerifiedDevice, RuleError> {
        self.current_subject(reference.subject)?;
        self.identity(reference.subject.user)?
            .historical_device(reference)
    }

    pub fn check_caller_local(&self, caller: &Caller) -> Result<(), RuleError> {
        self.check_local_session(caller.instance, caller.lock)
    }

    fn check_local_session(&self, instance: [u8; 32], lock: u64) -> Result<(), RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        if instance != self.instance || lock != self.lock_generation {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }

    fn check_caller(&self, caller: &Caller) -> Result<(), RuleError> {
        self.check_caller_local(caller)?;
        self.current_subject(caller.subject)?;
        Ok(())
    }

    fn generations(&self, domain: AccessDomainId) -> Result<Generations, RuleError> {
        let authority = self.authority(domain)?;
        let identities = self
            .scope_dependencies
            .revision(domain)
            .ok_or(RuleError::NotAuthorized)?
            .clone();
        Ok(Generations {
            identities,
            authority: authority.generation(),
            lock: self.lock_generation,
        })
    }

    fn check_generations(
        &self,
        instance: [u8; 32],
        domain: AccessDomainId,
        expected: &Generations,
    ) -> Result<(), RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        if instance != self.instance || self.generations(domain)? != *expected {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }

    fn prove_local_subject(
        &self,
        subject: Subject,
        signer: &impl DeviceSigner,
    ) -> Result<(), RuleError> {
        self.current_subject(subject)?;
        self.prove_signer(subject, signer)
    }

    fn prove_signer(&self, subject: Subject, signer: &impl DeviceSigner) -> Result<(), RuleError> {
        if signer.device_id() != subject.device {
            return Err(RuleError::WrongSubject);
        }
        let mut encoder = Encoder::default();
        encoder.array(4);
        SchemaVersion.encode(&mut encoder);
        encoder.bytes(&self.instance);
        encoder.unsigned(self.lock_generation);
        subject.encode(&mut encoder);
        let bytes = encoder.into_bytes();
        let signature = signer.sign_device(DeviceSigningPurpose::LocalAuthentication, &bytes)?;
        verify_ed25519_signature(
            subject.device.as_bytes(),
            SigningDomain::LocalAuthentication,
            &bytes,
            &signature,
        )?;
        Ok(())
    }
}
