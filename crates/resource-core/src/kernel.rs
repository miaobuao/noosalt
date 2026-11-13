use std::collections::BTreeMap;

use resource_crypto::{
    DeviceSigner, DeviceSigningPurpose, EntropySource, SigningDomain, verify_ed25519_signature,
};
use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::{AccessDomainId, DomainControlId, FactId, ResourceId, UserControlId, UserId};

use crate::authority::{Authority, DomainGenesis, DomainProposal, DomainRecovery};
use crate::control::next;
use crate::files::{
    DirectoryView, LinearFileHistory, ResourceHistory, SignedResourceFact, ValidatedResourceFact,
};
use crate::identity::{DeviceChanges, Identity, UserRecovery, VerifiedDevice};
use crate::{ControlRecord, DeviceRef, RuleError, Subject};

mod keys;
pub use keys::{KeyPublication, PreparedKeyDistribution};
mod files;
pub use files::FileWritePlan;
mod control;
pub use control::{ControlCheckpoint, ControlTransition};

#[derive(Clone, Debug, Eq, PartialEq)]
struct Generations {
    identities: BTreeMap<UserId, Option<u64>>,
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

pub struct ReadHandle {
    caller: Subject,
    instance: [u8; 32],
    domain: AccessDomainId,
    resource: ResourceId,
    generations: Generations,
}

/// Preparation is isolated. Commit rechecks qualification and all generations.
pub struct PreparedAdmission {
    caller: Subject,
    instance: [u8; 32],
    validated: ValidatedResourceFact,
    fact: SignedResourceFact,
    generations: Generations,
}

impl PreparedAdmission {
    /// The signed metadata candidate, not a durable-save receipt.
    pub fn fact(&self) -> &SignedResourceFact {
        &self.fact
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkDisposition {
    Confirmed,
    ConfirmedBranch,
    Unconfirmed,
    /// Publish new metadata with current qualification and legal parents.
    NeedsRepublication,
    LocalOnly,
    WaitingControl,
    NeedsDependencies,
    NeedsReview,
}

/// The model has no persistence barrier and never reports a durable save,
/// CryptoReady, network publication, or completed protection.
pub struct Kernel {
    identities: BTreeMap<UserId, Identity>,
    domains: BTreeMap<AccessDomainId, Authority>,
    files: ResourceHistory,
    work: BTreeMap<FactId, SignedResourceFact>,
    instance: [u8; 32],
    lock_generation: u64,
    locked: bool,
}

impl Kernel {
    pub fn new(entropy: &mut impl EntropySource) -> Result<Self, RuleError> {
        let mut instance = [0; 32];
        entropy
            .fill_256_bits(&mut instance)
            .map_err(|_| resource_crypto::CryptoError::EntropyUnavailable)?;
        Ok(Self {
            identities: BTreeMap::new(),
            domains: BTreeMap::new(),
            files: ResourceHistory::default(),
            work: BTreeMap::new(),
            instance,
            lock_generation: 0,
            locked: false,
        })
    }

    pub fn add_identity(&mut self, identity: Identity) -> Result<(), RuleError> {
        if self.identities.contains_key(&identity.user()) {
            return Err(RuleError::InvalidChange);
        }
        self.identities.insert(identity.user(), identity);
        Ok(())
    }

    pub fn identity(&self, user: UserId) -> Result<&Identity, RuleError> {
        self.identities.get(&user).ok_or(RuleError::NotAuthorized)
    }
    pub fn authority(&self, domain: AccessDomainId) -> Result<&Authority, RuleError> {
        self.domains.get(&domain).ok_or(RuleError::NotAuthorized)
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
    pub fn caller_subject(&self, caller: &Caller) -> Result<Subject, RuleError> {
        self.check_caller(caller)?;
        Ok(caller.subject)
    }

    pub fn lock(&mut self) -> Result<(), RuleError> {
        self.locked = true;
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
        Ok(())
    }

    pub fn observe_user(
        &mut self,
        record: &ControlRecord<DeviceChanges>,
    ) -> Result<UserControlId, RuleError> {
        let user = record.request.body.requester.subject.user;
        let id = self
            .identities
            .get_mut(&user)
            .ok_or(RuleError::NotAuthorized)?
            .observe(record)?;
        self.refresh_management_barriers(user)?;
        Ok(id)
    }

    pub fn recover_user(&mut self, recovery: &UserRecovery) -> Result<UserControlId, RuleError> {
        let id = self
            .identities
            .get_mut(&recovery.user)
            .ok_or(RuleError::NotAuthorized)?
            .recover(recovery)?;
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
        if self.authority(domain)?.has_control(id) {
            return Ok(id);
        }
        let requester = self.current_bound(record.request.body.requester)?;
        let host = self
            .current_bound(record.host)
            .map_err(|_| RuleError::ManagementHostUnavailable)?;
        let next_host = record
            .request
            .body
            .action
            .change
            .next_host()
            .map(|reference| self.current_bound(reference))
            .transpose()?;
        if let crate::authority::DomainChange::RotateSecret { distribution } =
            &record.request.body.action.change
        {
            self.validate_key_distribution(domain, distribution)?;
        }
        self.domains
            .get_mut(&domain)
            .ok_or(RuleError::NotAuthorized)?
            .observe(record, &requester, &host, next_host.as_ref())
    }

    pub fn finish_domain(
        &mut self,
        domain: AccessDomainId,
        id: DomainControlId,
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
        let seal = self.files.validate_seal(
            authority.seal_basis(base)?,
            &record.request.body.action.seal,
        )?;
        self.domains.get_mut(&domain).unwrap().finish(id, &seal)
    }

    pub fn recover_domain(
        &mut self,
        recovery: &DomainRecovery,
    ) -> Result<DomainControlId, RuleError> {
        let host = self.current_bound(recovery.host)?;
        self.domains
            .get_mut(&recovery.domain)
            .ok_or(RuleError::NotAuthorized)?
            .recover(recovery, &host)
    }

    /// Preserves verified historical metadata without promoting it to the
    /// current shared state or checking the old author's current membership.
    pub fn retain_history_candidate(
        &mut self,
        fact: &SignedResourceFact,
    ) -> Result<FactId, RuleError> {
        let validated = self.validate_historical(fact)?;
        let id = fact.id();
        self.files.retain(validated);
        Ok(id)
    }

    /// Retired/removed authors may still keep their own already-authored work.
    /// In-memory retention is intentionally not called "saved successfully".
    pub fn preserve_work(
        &mut self,
        caller: &Caller,
        fact: &SignedResourceFact,
    ) -> Result<FactId, RuleError> {
        self.check_caller_local(caller)?;
        if caller.subject.user != fact.body.author.subject.user {
            return Err(RuleError::WrongSubject);
        }
        if caller.subject.device != fact.body.author.subject.device {
            self.check_caller(caller)?;
            self.identity(caller.subject.user)?
                .historical_device(fact.body.author)?;
        }
        fact.verify_signature()?;
        self.work.entry(fact.id()).or_insert_with(|| fact.clone());
        Ok(fact.id())
    }

    pub fn work(&self, caller: &Caller, id: FactId) -> Result<&SignedResourceFact, RuleError> {
        self.check_caller_local(caller)?;
        let work = self.work.get(&id).ok_or(RuleError::MissingFact(id))?;
        if work.body.author.subject.user != caller.subject.user {
            return Err(RuleError::NotAuthorized);
        }
        if work.body.author.subject.device != caller.subject.device {
            self.check_caller(caller)?;
        }
        Ok(work)
    }

    pub fn work_disposition(
        &self,
        caller: &Caller,
        id: FactId,
    ) -> Result<WorkDisposition, RuleError> {
        let work = self.work(caller, id)?;
        let authority = self.authority(work.body.domain)?;
        let policy = match authority.current_control() {
            Ok(policy) => policy,
            Err(RuleError::ControlFork | RuleError::WaitingSeal) => {
                return Ok(WorkDisposition::WaitingControl);
            }
            Err(error) => return Err(error),
        };
        let basis = authority.seal_basis(policy)?;
        if basis.sealed.contains(&id) {
            return Ok(WorkDisposition::Confirmed);
        }
        if authority.is_confirmed(id) {
            return Ok(WorkDisposition::ConfirmedBranch);
        }
        match self
            .identity(caller.subject.user)?
            .current_device(caller.subject.device)
        {
            Ok(_) => {}
            Err(RuleError::ControlFork) => return Ok(WorkDisposition::WaitingControl),
            Err(RuleError::DeviceRetired | RuleError::NotAuthorized) => {
                return Ok(WorkDisposition::LocalOnly);
            }
            Err(error) => return Err(error),
        }
        match authority.can_edit(caller.subject.user) {
            Ok(()) => {}
            Err(
                RuleError::ManagementHostUnavailable
                | RuleError::ControlFork
                | RuleError::WaitingSeal,
            ) => return Ok(WorkDisposition::WaitingControl),
            Err(RuleError::NotAuthorized) => return Ok(WorkDisposition::LocalOnly),
            Err(error) => return Err(error),
        }
        if work.body.author.subject.device != caller.subject.device {
            return Ok(WorkDisposition::NeedsRepublication);
        }
        match self.files.validate_current_ancestry(work, basis) {
            Ok(()) => {}
            Err(RuleError::ClosedPhase) => return Ok(WorkDisposition::NeedsRepublication),
            Err(RuleError::MissingFact(_)) => return Ok(WorkDisposition::NeedsDependencies),
            Err(error) => return Err(error),
        }
        match self.validate_historical(work) {
            Ok(_) => {}
            Err(RuleError::MissingFact(_)) => return Ok(WorkDisposition::NeedsDependencies),
            Err(_) => return Ok(WorkDisposition::NeedsReview),
        }
        Ok(WorkDisposition::Unconfirmed)
    }

    pub fn prepare_admission(
        &self,
        caller: &Caller,
        fact: &SignedResourceFact,
    ) -> Result<PreparedAdmission, RuleError> {
        self.check_caller(caller)?;
        if fact.body.author.subject != caller.subject {
            return Err(RuleError::WrongSubject);
        }
        let validated = self.validate_current_admission(fact)?;
        Ok(PreparedAdmission {
            caller: caller.subject,
            instance: self.instance,
            validated,
            fact: fact.clone(),
            generations: self.generations(fact.body.domain)?,
        })
    }

    fn validate_current_admission(
        &self,
        fact: &SignedResourceFact,
    ) -> Result<ValidatedResourceFact, RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        let authority = self.authority(fact.body.domain)?;
        authority.can_edit(fact.body.author.subject.user)?;
        let authorization = authority
            .historical_writer(fact.body.policy, &self.current_bound(fact.body.author)?)?;
        if authorization.phase != authority.current_phase()? {
            return Err(RuleError::ClosedPhase);
        }
        let validated = self.files.validate(fact, &authorization)?;
        self.files
            .validate_current_ancestry(fact, authority.seal_basis(authority.current_control()?)?)?;
        Ok(validated)
    }

    /// Reverify a locally committed admission in its authenticated journal
    /// position, before subsequent control changes. This restores no caller or
    /// capability and is not an unknown-history network import shortcut.
    pub fn replay_admission(&mut self, fact: &SignedResourceFact) -> Result<FactId, RuleError> {
        let validated = self.validate_current_admission(fact)?;
        self.files.retain(validated);
        Ok(fact.id())
    }

    /// An incremental recovery checkpoint, never proof of body availability.
    pub fn retained_fact_count(&self) -> u64 {
        self.files.fact_count()
    }

    pub fn commit_admission(&mut self, prepared: PreparedAdmission) -> Result<FactId, RuleError> {
        self.check_generations(
            prepared.instance,
            prepared.fact.body.domain,
            &prepared.generations,
        )?;
        self.current_subject(prepared.caller)?;
        self.authority(prepared.fact.body.domain)?
            .can_edit(prepared.caller.user)?;
        let id = prepared.fact.id();
        self.files.retain(prepared.validated);
        Ok(id)
    }

    pub fn open_read(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        resource: ResourceId,
    ) -> Result<ReadHandle, RuleError> {
        self.check_caller(caller)?;
        self.authority(domain)?.can_read(caller.subject.user)?;
        Ok(ReadHandle {
            caller: caller.subject,
            instance: self.instance,
            domain,
            resource,
            generations: self.generations(domain)?,
        })
    }

    /// Each controlled output fragment must revalidate this handle.
    pub fn read_fact(
        &self,
        handle: &ReadHandle,
        id: FactId,
    ) -> Result<&SignedResourceFact, RuleError> {
        self.check_read_handle(handle)?;
        let fact = self.files.fact(id).ok_or(RuleError::MissingFact(id))?;
        if fact.body.domain != handle.domain || fact.body.resource != handle.resource {
            return Err(RuleError::WrongScope);
        }
        Ok(fact)
    }

    /// Returns a resource-scoped ordering under settled control. Read each
    /// selected fact through the handle again; the snapshot is not a capability.
    pub fn file_history(&self, handle: &ReadHandle) -> Result<LinearFileHistory, RuleError> {
        let authority = self.check_read_handle(handle)?;
        self.files.linear_history(
            handle.resource,
            authority.seal_basis(authority.current_control()?)?,
        )
    }

    /// Lists one directory without following references or granting access to
    /// its targets. Removed entries remain represented for explicit recovery.
    pub fn directory_view(&self, handle: &ReadHandle) -> Result<DirectoryView, RuleError> {
        let authority = self.check_read_handle(handle)?;
        self.files.directory_view(
            handle.resource,
            authority.seal_basis(authority.current_control()?)?,
        )
    }

    fn check_read_handle(&self, handle: &ReadHandle) -> Result<&Authority, RuleError> {
        self.check_generations(handle.instance, handle.domain, &handle.generations)?;
        self.current_subject(handle.caller)?;
        let authority = self.authority(handle.domain)?;
        authority.can_read(handle.caller.user)?;
        Ok(authority)
    }

    fn validate_historical(
        &self,
        fact: &SignedResourceFact,
    ) -> Result<ValidatedResourceFact, RuleError> {
        let device = self
            .identity(fact.body.author.subject.user)?
            .historical_device(fact.body.author)?;
        let authorization = self
            .authority(fact.body.domain)?
            .historical_writer(fact.body.policy, &device)?;
        self.files.validate(fact, &authorization)
    }

    fn current_subject(&self, subject: Subject) -> Result<VerifiedDevice, RuleError> {
        self.identity(subject.user)?.current_device(subject.device)
    }

    fn refresh_management_barriers(&mut self, user: UserId) -> Result<(), RuleError> {
        let identity = self.identity(user)?;
        let affected: Vec<_> = self
            .domains
            .iter()
            .filter_map(|(domain, authority)| {
                authority
                    .management_hosts()
                    .iter()
                    .any(|host| host.user == user && identity.current_device(host.device).is_err())
                    .then_some(*domain)
            })
            .collect();
        for domain in affected {
            self.domains
                .get_mut(&domain)
                .unwrap()
                .suspend_management()?;
        }
        Ok(())
    }

    fn current_bound(&self, reference: DeviceRef) -> Result<VerifiedDevice, RuleError> {
        self.current_subject(reference.subject)?;
        self.identity(reference.subject.user)?
            .historical_device(reference)
    }

    fn check_caller_local(&self, caller: &Caller) -> Result<(), RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        if caller.instance != self.instance || caller.lock != self.lock_generation {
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
        // Pending barriers also invalidate existing handles, without requiring
        // the missing seal to be resolved first.
        let identities = authority
            .scope_users()
            .into_iter()
            .map(|user| (user, self.identities.get(&user).map(Identity::generation)))
            .collect();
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
