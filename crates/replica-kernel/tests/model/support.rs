use identity_root::RecoveryPhrase;
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, HpkeReceivingKey,
    ManagementSigningKey, ObjectBinding, ObjectKey, PhaseSecret,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, DomainRecovery};
use replica_kernel::files::{
    FileContentRef, FileVersion, OpenedResourceFact, ResourceFact, ResourceMetadata,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, Identity, UserGenesis};
use replica_kernel::objects::ManifestDescriptor;
use replica_kernel::*;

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
    pub user: UserId,
    pub root: RecoveryPhrase,
    pub device: DeviceSigningKey,
    pub receiving: HpkeReceivingKey,
    pub manager: ManagementSigningKey,
    pub genesis: UserGenesis,
}

impl Actor {
    pub fn new(seed: u8) -> Self {
        let mut entropy = Entropy(seed);
        let root = RecoveryPhrase::generate(&mut entropy).unwrap();
        let user = root.user_id();
        let device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
        let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let registration = DeviceRegistration::sign(
            user,
            EndpointId::from_bytes([seed; 32]),
            receiving.public_key(),
            &device,
        )
        .unwrap();
        let appointment = Appointment::new(0, registration.subject, &manager).unwrap();
        let genesis = UserGenesis::sign(
            IDENTITY_PROFILE,
            registration,
            appointment,
            root.recovery_public_key(),
            &root,
        )
        .unwrap();
        Self {
            user,
            root,
            device,
            receiving,
            manager,
            genesis,
        }
    }
    pub fn subject(&self) -> Subject {
        Subject {
            user: self.user,
            device: self.device.device_id(),
        }
    }
    pub fn reference(&self, kernel: &Kernel) -> DeviceRef {
        kernel
            .identity(self.user)
            .unwrap()
            .current_device(self.device.device_id())
            .unwrap()
            .reference()
    }
    pub fn caller(&self, kernel: &Kernel) -> Caller {
        kernel.authenticate(self.subject(), &self.device).unwrap()
    }
    pub fn identity(&self) -> Identity {
        Identity::initialize(&self.genesis, self.user, IDENTITY_PROFILE).unwrap()
    }
}

pub fn registration(user: UserId, device: &impl DeviceSigner, seed: u8) -> DeviceRegistration {
    DeviceRegistration::sign(
        user,
        EndpointId::from_bytes([seed; 32]),
        [seed.wrapping_add(1); 32],
        device,
    )
    .unwrap()
}

pub fn device_session(
    kernel: &Kernel,
    local: &Actor,
    peer: &Actor,
    entropy: &mut impl EntropySource,
) -> Result<
    (
        replica_kernel::replication::AuthenticatedConnection,
        DeviceSession,
    ),
    RuleError,
> {
    use protocol_types::replication::SessionRole;
    use replica_kernel::replication::AuthenticatedConnection;

    let local_caller = kernel.authenticate(local.subject(), &local.device)?;
    let peer_caller = kernel.authenticate(peer.subject(), &peer.device)?;
    let connection = AuthenticatedConnection::new(
        local.genesis.device.endpoint,
        peer.genesis.device.endpoint,
        SessionRole::Initiator,
    );
    let reverse = AuthenticatedConnection::new(
        peer.genesis.device.endpoint,
        local.genesis.device.endpoint,
        SessionRole::Responder,
    );
    let local_start = kernel.begin_device_session(
        &local_caller,
        &connection,
        PROFILE,
        peer.subject(),
        entropy,
    )?;
    let peer_start =
        kernel.begin_device_session(&peer_caller, &reverse, PROFILE, local.subject(), entropy)?;
    let hello = local_start.hello().clone();
    let local_pending =
        kernel.prove_device_session(local_start, peer_start.hello(), &local.device)?;
    let peer_pending = kernel.prove_device_session(peer_start, &hello, &peer.device)?;
    let session = kernel.finish_device_session(local_pending, peer_pending.proof())?;
    Ok((connection, session))
}

pub fn setup(actors: &[&Actor]) -> (Kernel, ManagementSigningKey) {
    let mut kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
    for actor in actors {
        kernel.add_identity(actor.identity()).unwrap();
    }
    let owner = actors[0];
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let appointment = Appointment::new(0, owner.subject(), &manager).unwrap();
    let genesis = DomainGenesis::sign(
        DOMAIN,
        owner.reference(&kernel),
        appointment,
        owner.reference(&kernel),
        protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    kernel
        .create_domain(&owner.caller(&kernel), &genesis)
        .unwrap();
    (kernel, manager)
}

pub fn setup_ready(actors: &[&Actor]) -> (Kernel, ManagementSigningKey) {
    let (mut kernel, manager) = setup(actors);
    make_ready(&mut kernel, actors[0], &manager, vec![]);
    (kernel, manager)
}

pub fn make_ready(
    kernel: &mut Kernel,
    host: &Actor,
    manager: &ManagementSigningKey,
    seal: Vec<FactId>,
) {
    make_ready_in(kernel, host, manager, DOMAIN, seal);
}

pub fn make_ready_in(
    kernel: &mut Kernel,
    host: &Actor,
    manager: &ManagementSigningKey,
    domain: AccessDomainId,
    seal: Vec<FactId>,
) {
    let seal = seal_index(kernel, domain, seal);
    let authority = kernel.authority(domain).unwrap();
    let seed = authority.current_phase().unwrap().to_le_bytes()[0];
    let prepared = kernel
        .prepare_key_distribution(
            &host.caller(kernel),
            domain,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(domain, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap();
    let request = Request {
        scope: ControlScope::Domain(domain),
        predecessor: authority.current_control().unwrap(),
        term: authority.manager().unwrap().term,
        requester: host.reference(kernel),
        nonce: IntentNonce::from_bytes([seed; 32]),
        action: DomainProposal {
            change: DomainChange::RotateSecret {
                distribution: Box::new(prepared.distribution().clone()),
            },
            seal: seal.commitment(),
        },
    };
    let record = ControlRecord::sign(
        SignedRequest::sign(request, &host.device).unwrap(),
        host.reference(kernel),
        manager,
    )
    .unwrap();
    let id = kernel.observe_domain(domain, &record).unwrap();
    kernel.finish_domain(domain, id, &seal).unwrap();
}

pub fn phase_secret(kernel: &Kernel, actor: &Actor) -> PhaseSecret {
    kernel
        .open_current_phase_secret(&actor.caller(kernel), DOMAIN, &actor.receiving)
        .unwrap()
}

pub fn seal_fact(
    kernel: &Kernel,
    provider: &Actor,
    body: ResourceFact,
    signer: &impl DeviceSigner,
) -> OpenedResourceFact {
    let source = kernel
        .historical_phase_secret_source(body.domain, body.policy)
        .unwrap();
    let secret = kernel
        .open_current_phase_secret(&provider.caller(kernel), body.domain, &provider.receiving)
        .unwrap();
    let mut entropy = FactEntropy(*blake3::hash(&body.to_canonical_bytes()).as_bytes());
    OpenedResourceFact::seal(body, source, &secret, signer, &mut entropy).unwrap()
}

pub fn open_fact(
    kernel: &Kernel,
    provider: &Actor,
    original: replica_kernel::files::SignedResourceFact,
) -> Result<OpenedResourceFact, RuleError> {
    let context = &original.encrypted.header.context;
    let source = kernel.historical_phase_secret_source(context.domain, context.policy)?;
    let secret = kernel.open_current_phase_secret(
        &provider.caller(kernel),
        context.domain,
        &provider.receiving,
    )?;
    OpenedResourceFact::open(original, source, &secret)
}

struct FactEntropy([u8; 32]);

impl EntropySource for FactEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.0 = *blake3::hash(&self.0).as_bytes();
        *output = self.0;
        Ok(())
    }
}

pub fn domain_record(
    kernel: &Kernel,
    requester: &Actor,
    host: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: Vec<FactId>,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    domain_record_with_seal(
        kernel,
        requester,
        host,
        manager,
        change,
        &seal_index(kernel, DOMAIN, seal),
        nonce,
    )
}

pub fn domain_record_with_seal(
    kernel: &Kernel,
    requester: &Actor,
    host: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: &protocol_types::seal::HistorySealIndex,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let authority = kernel.authority(DOMAIN).unwrap();
    let request = Request {
        scope: ControlScope::Domain(DOMAIN),
        predecessor: authority.current_control().unwrap(),
        term: authority.manager().unwrap().term,
        requester: requester.reference(kernel),
        nonce: IntentNonce::from_bytes([nonce; 32]),
        action: DomainProposal {
            change,
            seal: seal.commitment(),
        },
    };
    ControlRecord::sign(
        SignedRequest::sign(request, &requester.device).unwrap(),
        host.reference(kernel),
        manager,
    )
    .unwrap()
}

pub fn apply_domain(
    kernel: &mut Kernel,
    record: &ControlRecord<DomainProposal>,
) -> DomainControlId {
    apply_sealed_domain(
        kernel,
        record,
        &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
    )
}

pub fn apply_sealed_domain(
    kernel: &mut Kernel,
    record: &ControlRecord<DomainProposal>,
    seal: &protocol_types::seal::HistorySealIndex,
) -> DomainControlId {
    let id = kernel.observe_domain(DOMAIN, record).unwrap();
    kernel.finish_domain(DOMAIN, id, seal).unwrap();
    id
}

pub fn seal_index(
    kernel: &Kernel,
    domain: AccessDomainId,
    ids: Vec<FactId>,
) -> protocol_types::seal::HistorySealIndex {
    let mut claims: std::collections::BTreeMap<ResourceId, Vec<FactId>> =
        std::collections::BTreeMap::new();
    for id in ids {
        let resource = match kernel.history_seal_index(domain, &CanonicalSet::new(vec![id])) {
            Ok(index) => *index.claims().keys().next().unwrap(),
            // Missing-ID fixtures refer to the default file resource. Other
            // resources must supply their original explicit partition.
            Err(RuleError::MissingFact(missing)) if missing == id => RESOURCE,
            Err(error) => panic!("unexpected seal fixture: {error}"),
        };
        claims.entry(resource).or_default().push(id);
    }
    protocol_types::seal::HistorySealIndex::new(
        domain,
        claims
            .into_iter()
            .map(|(resource, facts)| (resource, CanonicalSet::new(facts)))
            .collect(),
    )
    .unwrap()
}

pub fn seal_facts(facts: &[&OpenedResourceFact]) -> protocol_types::seal::HistorySealIndex {
    let mut claims: std::collections::BTreeMap<ResourceId, Vec<FactId>> =
        std::collections::BTreeMap::new();
    for fact in facts {
        assert_eq!(fact.body().domain, DOMAIN);
        claims
            .entry(fact.body().resource)
            .or_default()
            .push(fact.id());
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
    changes: DeviceChanges,
    nonce: u8,
) -> ControlRecord<DeviceChanges> {
    let reference = DeviceRef {
        subject: actor.subject(),
        control: predecessor,
    };
    let request = Request {
        scope: ControlScope::User(actor.user),
        predecessor,
        term: 0,
        requester: reference,
        nonce: IntentNonce::from_bytes([nonce; 32]),
        action: changes,
    };
    ControlRecord::sign(
        SignedRequest::sign(request, &actor.device).unwrap(),
        reference,
        &actor.manager,
    )
    .unwrap()
}

pub fn file(kernel: &Kernel, actor: &Actor, parents: Vec<FactId>, root: u8) -> OpenedResourceFact {
    let write_policy = parents
        .is_empty()
        .then_some(ResourceWritePolicy::DomainEditors);
    resource_fact(
        kernel,
        actor,
        RESOURCE,
        parents,
        ResourceMetadata::File(FileVersion {
            content: content(ObjectId::from_bytes([root; 32]), u64::MAX),
            adopted_from: None,
            write_policy,
        }),
    )
}

/// Metadata-only fixture; no actual objects or body availability are implied.
pub fn content(root: ObjectId, length: u64) -> FileContentRef {
    content_in(DOMAIN, root, length)
}

pub fn content_in(domain: AccessDomainId, root: ObjectId, length: u64) -> FileContentRef {
    FileContentRef::new(
        ManifestDescriptor::new(
            ObjectBinding {
                object_id: root,
                domain_id: domain,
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

pub fn resource_fact(
    kernel: &Kernel,
    actor: &Actor,
    resource: ResourceId,
    parents: Vec<FactId>,
    metadata: ResourceMetadata,
) -> OpenedResourceFact {
    seal_fact(
        kernel,
        actor,
        ResourceFact {
            domain: DOMAIN,
            resource,
            profile: PROFILE,
            author: actor.reference(kernel),
            policy: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
            parents: CanonicalSet::new(parents),
            metadata,
            write_grant: None,
        },
        &actor.device,
    )
}

pub fn file_version(fact: &OpenedResourceFact) -> &FileVersion {
    let ResourceMetadata::File(version) = &fact.body().metadata else {
        panic!("expected a file version")
    };
    version
}

pub fn recovery(
    kernel: &Kernel,
    owner: &Actor,
    selected: DomainControlId,
    manager: &ManagementSigningKey,
    nonce: u8,
) -> DomainRecovery {
    let parents = kernel.authority(DOMAIN).unwrap().heads();
    DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: owner.user,
            parents,
            selected,
            manager: Appointment::new(10, owner.subject(), manager).unwrap(),
            host: owner.reference(kernel),
            nonce: IntentNonce::from_bytes([nonce; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &owner.root,
    )
    .unwrap()
}
