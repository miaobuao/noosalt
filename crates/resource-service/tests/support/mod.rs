use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use resource_core::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use resource_core::files::{FileVersion, ResourceFact, ResourceMetadata, SignedResourceFact};
use resource_core::identity::{DeviceRegistration, Identity, UserGenesis};
use resource_core::repository::{Repository, RepositoryError, RepositoryTransaction, StoredRecord};
use resource_core::*;
use resource_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, LocalStoreKey,
    ManagementSigningKey,
};
use resource_identity::RecoveryPhrase;
use resource_service::FileIntentService;
use resource_types::control::ControlScope;
use resource_types::*;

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
}

pub fn service() -> FileIntentService<TestRepository> {
    FileIntentService::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0x50),
    )
    .unwrap()
}

pub const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xa0; 32]);
pub const RESOURCE: ResourceId = ResourceId::from_bytes([0xb0; 32]);
pub const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc0; 32]);
const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd0; 32]);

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
    genesis: UserGenesis,
}

impl Actor {
    pub fn new(seed: u8) -> Self {
        let mut entropy = Entropy(seed);
        let root = RecoveryPhrase::generate(&mut entropy).unwrap();
        let device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(root.user_id()), &mut entropy)
                .unwrap();
        let registration = DeviceRegistration::sign(
            root.user_id(),
            EndpointId::from_bytes([seed; 32]),
            [seed; 32],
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
            &root,
        )
        .unwrap();
        Self {
            subject,
            device,
            genesis,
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

pub fn setup(actors: &[&Actor]) -> (Kernel, ManagementSigningKey) {
    setup_with_entropy(actors, 0xf0)
}

pub fn setup_with_entropy(actors: &[&Actor], seed: u8) -> (Kernel, ManagementSigningKey) {
    let mut kernel = Kernel::new(&mut Entropy(seed)).unwrap();
    for actor in actors {
        kernel
            .add_identity(
                Identity::initialize(&actor.genesis, actor.subject.user, IDENTITY_PROFILE).unwrap(),
            )
            .unwrap();
    }
    let owner = actors[0];
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let genesis = DomainGenesis::sign(
        DOMAIN,
        owner.reference(&kernel),
        Appointment::new(0, owner.subject, &manager).unwrap(),
        owner.reference(&kernel),
        IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    kernel
        .create_domain(&owner.caller(&kernel), &genesis)
        .unwrap();
    (kernel, manager)
}

pub fn set_member(
    kernel: &mut Kernel,
    owner: &Actor,
    manager: &ManagementSigningKey,
    user: UserId,
    role: Option<Role>,
    seal: Vec<FactId>,
    nonce: u8,
) {
    let authority = kernel.authority(DOMAIN).unwrap();
    let request = Request {
        scope: ControlScope::Domain(DOMAIN),
        predecessor: authority.current_control().unwrap(),
        term: authority.manager().unwrap().term,
        requester: owner.reference(kernel),
        nonce: IntentNonce::from_bytes([nonce; 32]),
        action: DomainProposal {
            change: DomainChange::SetMember { user, role },
            seal: CanonicalSet::new(seal),
        },
    };
    let record = ControlRecord::sign(
        SignedRequest::sign(request, &owner.device).unwrap(),
        owner.reference(kernel),
        manager,
    )
    .unwrap();
    let id = kernel.observe_domain(DOMAIN, &record).unwrap();
    kernel.finish_domain(DOMAIN, id).unwrap();
}

pub fn file(kernel: &Kernel, actor: &Actor, parents: Vec<FactId>, root: u8) -> SignedResourceFact {
    SignedResourceFact::sign(
        ResourceFact {
            domain: DOMAIN,
            resource: RESOURCE,
            profile: PROFILE,
            author: actor.reference(kernel),
            policy: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
            parents: CanonicalSet::new(parents),
            metadata: ResourceMetadata::File(FileVersion {
                root: ObjectId::from_bytes([root; 32]),
                length: u64::MAX,
                adopted_from: None,
            }),
        },
        &actor.device,
    )
    .unwrap()
}

pub fn target() -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    }
}
