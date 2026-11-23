#![allow(
    dead_code,
    reason = "shared integration-test harness module; not every test binary uses every helper"
)]

#[cfg(target_os = "linux")]
pub mod durable;
pub mod imports;
pub mod objects;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use identity_root::RecoveryPhrase;
use peer_workflows::{FileIntentService, ResourceSession};
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, HpkeReceivingKey,
    LocalStoreKey, ManagementSigningKey, ObjectBinding, ObjectKey,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::files::{
    FileContentRef, FileVersion, OpenedResourceFact, ResourceFact, ResourceMetadata,
};
use replica_kernel::identity::{DeviceRegistration, UserGenesis};
use replica_kernel::objects::ManifestDescriptor;
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::*;

pub const STORE: LocalStoreId = LocalStoreId::from_bytes([0x41; 32]);

pub fn store_key() -> LocalStoreKey {
    LocalStoreKey::from_bytes([0x42; 32])
}

/// Deterministic transaction model, never exported as a durable adapter.
#[derive(Clone, Default)]
pub struct TestRepository {
    pub records: Rc<RefCell<BTreeMap<LocalRecordId, StoredRecord>>>,
}

impl Repository for TestRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        Ok(())
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        Ok(self.records.borrow().get(&key).cloned())
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        transaction.validate()?;
        let mut records = self.records.borrow_mut();
        if transaction.require_empty && !records.is_empty() {
            return Err(RepositoryError::Conflict);
        }
        for write in &transaction.writes {
            if records.get(&write.key).map(|record| record.revision) != write.expected {
                return Err(RepositoryError::Conflict);
            }
        }
        for write in &transaction.writes {
            records.insert(
                write.key,
                StoredRecord {
                    revision: write.revision()?,
                    value: write.value.clone(),
                },
            );
        }
        Ok(())
    }

    fn prune_obsolete(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        let mut records = self.records.borrow_mut();
        for key in keys {
            records.remove(key);
        }
        Ok(())
    }
}

pub fn service() -> FileIntentService {
    FileIntentService::new()
}

pub const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xa0; 32]);
pub const RESOURCE: ResourceId = ResourceId::from_bytes([0xb0; 32]);
pub const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc0; 32]);
pub const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd0; 32]);

pub struct Entropy(pub u8);

impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

pub struct Actor {
    pub subject: Subject,
    pub device: DeviceSigningKey,
    pub receiving: HpkeReceivingKey,
    pub genesis: UserGenesis,
    pub root: RecoveryPhrase,
    pub manager: ManagementSigningKey,
}

impl Actor {
    pub fn new(seed: u8) -> Self {
        let mut entropy = Entropy(seed);
        let root = RecoveryPhrase::generate(&mut entropy).unwrap();
        let device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(root.user_id()), &mut entropy)
                .unwrap();
        let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let registration = DeviceRegistration::sign(
            root.user_id(),
            EndpointId::from_bytes([seed; 32]),
            receiving.public_key(),
            &device,
        )
        .unwrap();
        let subject = Subject {
            user: root.user_id(),
            device: device.device_id(),
        };
        let genesis = UserGenesis::sign(
            IDENTITY_PROFILE,
            registration,
            Appointment::new(0, subject, &manager).unwrap(),
            root.recovery_public_key(),
            &root,
        )
        .unwrap();
        Self {
            subject,
            device,
            receiving,
            genesis,
            root,
            manager,
        }
    }

    pub fn caller(&self, kernel: &Kernel) -> Caller {
        kernel.authenticate(self.subject, &self.device).unwrap()
    }

    pub fn reference(&self, kernel: &Kernel) -> DeviceRef {
        kernel
            .identity(self.subject.user)
            .unwrap()
            .current_device(self.subject.device)
            .unwrap()
            .reference()
    }
}

pub fn setup(actors: &[&Actor]) -> (ResourceSession<TestRepository>, ManagementSigningKey) {
    setup_with_entropy(actors, 0xf0)
}

pub fn setup_ready(actors: &[&Actor]) -> (ResourceSession<TestRepository>, ManagementSigningKey) {
    setup_repository_ready(TestRepository::default(), actors, 0xf0)
}

pub fn setup_ready_with_entropy(
    actors: &[&Actor],
    seed: u8,
) -> (ResourceSession<TestRepository>, ManagementSigningKey) {
    setup_repository_ready(TestRepository::default(), actors, seed)
}

pub fn setup_repository_ready<R: Repository>(
    repository: R,
    actors: &[&Actor],
    seed: u8,
) -> (ResourceSession<R>, ManagementSigningKey) {
    let (mut session, manager) = setup_repository(repository, actors, seed);
    make_ready(&mut session, actors[0], &manager, vec![]);
    (session, manager)
}

pub fn make_ready(
    session: &mut ResourceSession<impl Repository>,
    host: &Actor,
    manager: &ManagementSigningKey,
    seal: Vec<FactId>,
) {
    let kernel = session.kernel().unwrap();
    let evidence = seal_index(kernel, seal.clone());
    let seed = kernel
        .authority(DOMAIN)
        .unwrap()
        .current_phase()
        .unwrap()
        .to_le_bytes()[0];
    let mut entropy = Entropy(seed);
    let prepared = kernel
        .prepare_key_distribution(
            &host.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut entropy,
        )
        .unwrap();
    let record = domain_record(
        kernel,
        host,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        seal,
        seed,
    );
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut entropy,
        )
        .unwrap();
    session
        .finish_domain(DOMAIN, id, &evidence, &mut entropy)
        .unwrap();
    let caller = host.caller(session.kernel().unwrap());
    session
        .cache_current_phase_secret(&caller, DOMAIN, &host.receiving, &mut entropy)
        .unwrap();
}

pub fn phase_secret(kernel: &Kernel, actor: &Actor) -> protocol_crypto::PhaseSecret {
    kernel
        .open_current_phase_secret(&actor.caller(kernel), DOMAIN, &actor.receiving)
        .unwrap()
}

pub fn seal_fact(kernel: &Kernel, actor: &Actor, body: ResourceFact) -> OpenedResourceFact {
    struct FactEntropy([u8; 32]);
    impl EntropySource for FactEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            self.0 = *blake3::hash(&self.0).as_bytes();
            *output = self.0;
            Ok(())
        }
    }
    let source = kernel
        .historical_phase_secret_source(body.domain, body.policy)
        .unwrap();
    let mut entropy = FactEntropy(*blake3::hash(&body.to_canonical_bytes()).as_bytes());
    OpenedResourceFact::seal(
        body,
        source,
        &phase_secret(kernel, actor),
        &actor.device,
        &mut entropy,
    )
    .unwrap()
}

pub fn setup_with_entropy(
    actors: &[&Actor],
    seed: u8,
) -> (ResourceSession<TestRepository>, ManagementSigningKey) {
    setup_repository(TestRepository::default(), actors, seed)
}

pub fn setup_repository<R: Repository>(
    repository: R,
    actors: &[&Actor],
    seed: u8,
) -> (ResourceSession<R>, ManagementSigningKey) {
    let mut entropy = Entropy(seed);
    let mut session =
        ResourceSession::create(repository, STORE, store_key(), &mut entropy).unwrap();
    let manager = bootstrap(&mut session, actors, &mut entropy);
    (session, manager)
}

pub fn bootstrap<R: Repository>(
    session: &mut ResourceSession<R>,
    actors: &[&Actor],
    entropy: &mut Entropy,
) -> ManagementSigningKey {
    for actor in actors {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                entropy,
            )
            .unwrap();
    }
    let owner = actors[0];
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let kernel = session.kernel().unwrap();
    let genesis = DomainGenesis::sign(
        DOMAIN,
        owner.reference(kernel),
        Appointment::new(0, owner.subject, &manager).unwrap(),
        owner.reference(kernel),
        protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    session
        .apply_control(ControlTransition::CreateDomain(Box::new(genesis)), entropy)
        .unwrap();
    manager
}

pub fn bootstrap_ready<R: Repository>(
    session: &mut ResourceSession<R>,
    actors: &[&Actor],
    entropy: &mut Entropy,
) -> ManagementSigningKey {
    let manager = bootstrap(session, actors, entropy);
    make_ready(session, actors[0], &manager, vec![]);
    manager
}

pub fn set_member(
    session: &mut ResourceSession<impl Repository>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    user: UserId,
    role: Option<Role>,
    seal: Vec<FactId>,
    nonce: u8,
) {
    let kernel = session.kernel().unwrap();
    let evidence = seal_index(kernel, seal.clone());
    let record = domain_record(
        kernel,
        owner,
        manager,
        DomainChange::SetMember { user, role },
        seal,
        nonce,
    );
    let id = DomainControlId::from_object_id(record.object_id());
    let mut entropy = Entropy(nonce);
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut entropy,
        )
        .unwrap();
    session
        .finish_domain(DOMAIN, id, &evidence, &mut entropy)
        .unwrap();
}

pub fn set_member_ready(
    session: &mut ResourceSession<impl Repository>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    user: UserId,
    role: Option<Role>,
    seal: Vec<FactId>,
    nonce: u8,
) {
    set_member(session, owner, manager, user, role, seal, nonce);
    make_ready(session, owner, manager, vec![]);
}

pub fn domain_record(
    kernel: &Kernel,
    owner: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: Vec<FactId>,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let authority = kernel.authority(DOMAIN).unwrap();
    let request = Request {
        scope: ControlScope::Domain(DOMAIN),
        predecessor: authority.current_control().unwrap(),
        term: authority.manager().unwrap().term,
        requester: owner.reference(kernel),
        nonce: IntentNonce::from_bytes([nonce; 32]),
        action: DomainProposal {
            change,
            seal: seal_index(kernel, seal).commitment(),
        },
    };
    ControlRecord::sign(
        SignedRequest::sign(request, &owner.device).unwrap(),
        owner.reference(kernel),
        manager,
    )
    .unwrap()
}

pub fn seal_index(kernel: &Kernel, ids: Vec<FactId>) -> protocol_types::seal::HistorySealIndex {
    let mut claims: std::collections::BTreeMap<ResourceId, Vec<FactId>> =
        std::collections::BTreeMap::new();
    for id in ids {
        let resource = match kernel.history_seal_index(DOMAIN, &CanonicalSet::new(vec![id])) {
            Ok(index) => *index.claims().keys().next().unwrap(),
            // Missing-ID fixtures refer to the default file resource. Other
            // resources must supply their original explicit partition.
            Err(RuleError::MissingFact(missing)) if missing == id => RESOURCE,
            Err(error) => panic!("unexpected seal fixture: {error}"),
        };
        claims.entry(resource).or_default().push(id);
    }
    protocol_types::seal::HistorySealIndex::new(
        DOMAIN,
        claims
            .into_iter()
            .map(|(resource, facts)| (resource, CanonicalSet::new(facts)))
            .collect(),
    )
    .unwrap()
}

pub fn user_record(
    actor: &Actor,
    predecessor: UserControlId,
    changes: replica_kernel::identity::DeviceChanges,
    nonce: u8,
) -> ControlRecord<replica_kernel::identity::DeviceChanges> {
    let reference = DeviceRef {
        subject: actor.subject,
        control: predecessor,
    };
    ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(actor.subject.user),
                predecessor,
                term: 0,
                requester: reference,
                nonce: IntentNonce::from_bytes([nonce; 32]),
                action: changes,
            },
            &actor.device,
        )
        .unwrap(),
        reference,
        &actor.manager,
    )
    .unwrap()
}

pub fn file(kernel: &Kernel, actor: &Actor, parents: Vec<FactId>, root: u8) -> OpenedResourceFact {
    let is_genesis = parents.is_empty();
    seal_fact(
        kernel,
        actor,
        ResourceFact {
            domain: DOMAIN,
            resource: RESOURCE,
            profile: PROFILE,
            author: actor.reference(kernel),
            policy: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
            parents: CanonicalSet::new(parents),
            metadata: ResourceMetadata::File(FileVersion {
                content: content(ObjectId::from_bytes([root; 32]), u64::MAX),
                adopted_from: None,
                write_policy: is_genesis.then_some(ResourceWritePolicy::DomainEditors),
            }),
            write_grant: None,
        },
    )
}

/// Metadata-only fixture; no actual objects or body availability are implied.
pub fn content(root: ObjectId, length: u64) -> FileContentRef {
    FileContentRef::new(
        ManifestDescriptor::new(
            ObjectBinding {
                object_id: root,
                domain_id: DOMAIN,
                kind: protocol_types::cipher::CipherKind::ManifestBranch,
                plaintext_length: 3,
            },
            ObjectKey::from_bytes([0x55; 32]),
            0,
            length,
        )
        .unwrap(),
    )
    .unwrap()
}

pub fn target() -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    }
}

pub fn operation_key(subject: Subject, id: OperationId) -> LocalRecordId {
    use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
    let mut locator = Encoder::default();
    locator.array(3);
    SchemaVersion.encode(&mut locator);
    subject.encode(&mut locator);
    id.encode(&mut locator);
    store_key().record_id(
        STORE,
        protocol_types::local::LocalRecordPurpose::FileOperation,
        &locator.into_bytes(),
    )
}

pub fn work_key(subject: Subject, id: ObjectWorkId) -> LocalRecordId {
    use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
    let mut locator = Encoder::default();
    locator.array(3);
    SchemaVersion.encode(&mut locator);
    subject.encode(&mut locator);
    id.encode(&mut locator);
    store_key().record_id(
        STORE,
        protocol_types::local::LocalRecordPurpose::ObjectWork,
        &locator.into_bytes(),
    )
}

pub fn import_key(subject: Subject, id: FileImportId) -> LocalRecordId {
    use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
    let mut locator = Encoder::default();
    locator.array(3);
    SchemaVersion.encode(&mut locator);
    subject.encode(&mut locator);
    id.encode(&mut locator);
    store_key().record_id(
        STORE,
        protocol_types::local::LocalRecordPurpose::FileImport,
        &locator.into_bytes(),
    )
}

#[derive(Clone, Copy)]
pub enum Fault {
    BeforeCommit,
    AfterCommit,
    RecoveryBarrier,
}

pub struct FaultRepository {
    pub inner: TestRepository,
    pub fault: Rc<Cell<Option<Fault>>>,
}

pub struct FaultAtRepository {
    pub inner: TestRepository,
    pub remaining: Rc<Cell<Option<(u64, bool)>>>,
}

impl Repository for FaultAtRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        if let Some((remaining, committed)) = self.remaining.get() {
            if remaining == 1 {
                self.remaining.set(None);
                if committed {
                    self.inner.commit(transaction)?;
                }
                return Err(RepositoryError::OutcomeUnknown);
            }
            self.remaining.set(Some((remaining - 1, committed)));
        }
        self.inner.commit(transaction)
    }
}

impl Repository for FaultRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        if matches!(self.fault.get(), Some(Fault::RecoveryBarrier)) {
            self.fault.take();
            return Err(RepositoryError::Unavailable);
        }
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        match self.fault.take() {
            Some(Fault::BeforeCommit) => Err(RepositoryError::Unavailable),
            Some(Fault::AfterCommit) => {
                self.inner.commit(transaction)?;
                Err(RepositoryError::OutcomeUnknown)
            }
            Some(Fault::RecoveryBarrier) => panic!("expected a recovery barrier, not a commit"),
            None => self.inner.commit(transaction),
        }
    }
}
