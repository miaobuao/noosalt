use resource_core::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use resource_core::files::{FileVersion, ResourceFact, ResourceMetadata, SignedResourceFact};
use resource_core::identity::{DeviceRegistration, Identity, UserGenesis};
use resource_core::*;
use resource_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, ManagementSigningKey,
};
use resource_identity::RecoveryPhrase;
use resource_types::control::ControlScope;
use resource_types::*;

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
    let mut kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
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
