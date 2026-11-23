#![allow(
    dead_code,
    reason = "shared integration-test harness module; not every test binary uses every helper"
)]

use std::collections::BTreeMap;

use peer_transport::{DeviceConnection, TransportConnection};
use peer_workflows::ResourceSession;
use protocol_crypto::{
    DomainIndexKey, LocalStoreKey, ManagementSigningKey, ObjectBinding, ObjectKey,
};
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::files::{
    DirectoryChange, FileContentRef, FileVersion, OpenedResourceFact, ResourceFact,
    ResourceMetadata,
};
use replica_kernel::objects::ManifestDescriptor;
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{
    Appointment, ControlRecord, ControlTransition, Kernel, Request, SignedRequest,
};

use crate::support::{Actor, Entropy, IDENTITY_PROFILE, PROFILE, exchange_hellos, exchange_proofs};

pub const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xa0; 32]);
pub const RESOURCE: ResourceId = ResourceId::from_bytes([0xb0; 32]);
pub const STORE: LocalStoreId = LocalStoreId::from_bytes([0x41; 32]);
pub type Session = ResourceSession<TestRepository>;

pub fn store_key() -> LocalStoreKey {
    LocalStoreKey::from_bytes([0x42; 32])
}

// Deterministic atomic test repository, never a claim of durable storage.
#[derive(Default)]
pub struct TestRepository(BTreeMap<LocalRecordId, StoredRecord>);

impl Repository for TestRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        Ok(())
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        Ok(self.0.get(&key).cloned())
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        transaction.validate()?;
        if transaction.require_empty && !self.0.is_empty() {
            return Err(RepositoryError::Conflict);
        }
        for write in &transaction.writes {
            if self.0.get(&write.key).map(|record| record.revision) != write.expected {
                return Err(RepositoryError::Conflict);
            }
        }
        for write in &transaction.writes {
            self.0.insert(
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

pub fn target() -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    }
}

pub async fn raw_write(send: &mut iroh::endpoint::SendStream, bytes: &[u8]) {
    send.write_all(&(bytes.len() as u64).to_be_bytes())
        .await
        .unwrap();
    send.write_all(bytes).await.unwrap();
}

pub async fn raw_read(recv: &mut iroh::endpoint::RecvStream, maximum: usize) -> Vec<u8> {
    let mut header = [0; 8];
    recv.read_exact(&mut header).await.unwrap();
    let length = usize::try_from(u64::from_be_bytes(header)).unwrap();
    // This fixture reads only records sent by our local adapter.
    assert!(length <= maximum);
    let mut bytes = vec![0; length];
    recv.read_exact(&mut bytes).await.unwrap();
    bytes
}

pub fn reference(kernel: &Kernel, actor: &Actor) -> DeviceRef {
    kernel
        .identity(actor.subject.user)
        .unwrap()
        .current_device(actor.subject.device)
        .unwrap()
        .reference()
}

/// Peers preinstall the same trusted controls and their own phase key.
/// This deliberately does not bootstrap identities, controls or secrets over QUIC.
pub fn setup<R: Repository, const N: usize>(
    repository: R,
    actors: &[Actor; N],
    local: usize,
    admit_peers: bool,
) -> (ResourceSession<R>, ManagementSigningKey) {
    let mut session =
        ResourceSession::create(repository, STORE, store_key(), &mut Entropy(0xf0)).unwrap();
    for actor in actors {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0xf1),
            )
            .unwrap();
    }
    let alice = &actors[0];
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let owner = reference(session.kernel().unwrap(), alice);
    let genesis = DomainGenesis::sign(
        DOMAIN,
        owner,
        Appointment::new(0, alice.subject, &manager).unwrap(),
        owner,
        DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &alice.device,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::CreateDomain(Box::new(genesis)),
            &mut Entropy(0xf2),
        )
        .unwrap();
    if admit_peers {
        for (index, actor) in actors[1..].iter().enumerate() {
            change(
                &mut session,
                alice,
                &manager,
                DomainChange::SetMember {
                    user: actor.subject.user,
                    role: Some(Role::Viewer),
                },
                vec![],
                0x60_u8.wrapping_add(2 * u8::try_from(index).unwrap()),
            );
        }
    }
    rotate(&mut session, alice, &manager, vec![], 0x61);
    let actor = &actors[local];
    session
        .cache_current_phase_secret(
            &actor.caller(session.kernel().unwrap()),
            DOMAIN,
            &actor.receiving,
            &mut Entropy(0xf3),
        )
        .unwrap();
    (session, manager)
}

pub fn change<R: Repository>(
    session: &mut ResourceSession<R>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    facts: Vec<FactId>,
    nonce: u8,
) {
    let kernel = session.kernel().unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    let evidence = kernel
        .history_seal_index(DOMAIN, &CanonicalSet::new(facts))
        .unwrap();
    let record = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: authority.current_control().unwrap(),
                term: authority.manager().unwrap().term,
                requester: reference(kernel, owner),
                nonce: IntentNonce::from_bytes([nonce; 32]),
                action: DomainProposal {
                    change,
                    seal: evidence.commitment(),
                },
            },
            &owner.device,
        )
        .unwrap(),
        reference(kernel, owner),
        manager,
    )
    .unwrap();
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(nonce),
        )
        .unwrap();
    session
        .finish_domain(DOMAIN, id, &evidence, &mut Entropy(nonce))
        .unwrap();
}

pub fn rotate<R: Repository>(
    session: &mut ResourceSession<R>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    seal: Vec<FactId>,
    seed: u8,
) {
    let kernel = session.kernel().unwrap();
    let prepared = kernel
        .prepare_key_distribution(
            &owner.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap();
    change(
        session,
        owner,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        seal,
        seed,
    );
    session
        .cache_current_phase_secret(
            &owner.caller(session.kernel().unwrap()),
            DOMAIN,
            &owner.receiving,
            &mut Entropy(seed),
        )
        .unwrap();
}

pub fn seal(
    kernel: &Kernel,
    actor: &Actor,
    parents: Vec<FactId>,
    metadata: ResourceMetadata,
    seed: u8,
) -> OpenedResourceFact {
    let policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let body = ResourceFact {
        domain: DOMAIN,
        resource: RESOURCE,
        profile: PROFILE,
        author: reference(kernel, actor),
        policy,
        parents: CanonicalSet::new(parents),
        metadata,
        write_grant: None,
    };
    let secret = kernel
        .open_current_phase_secret(&actor.caller(kernel), DOMAIN, &actor.receiving)
        .unwrap();
    OpenedResourceFact::seal(
        body,
        kernel
            .historical_phase_secret_source(DOMAIN, policy)
            .unwrap(),
        &secret,
        &actor.device,
        &mut Entropy(seed),
    )
    .unwrap()
}

pub fn file(kernel: &Kernel, actor: &Actor, parents: Vec<FactId>, seed: u8) -> OpenedResourceFact {
    let content = FileContentRef::new(
        ManifestDescriptor::new(
            ObjectBinding {
                object_id: ObjectId::from_bytes([seed; 32]),
                domain_id: DOMAIN,
                kind: protocol_types::cipher::CipherKind::ManifestBranch,
                plaintext_length: 3,
            },
            ObjectKey::from_bytes([0x55; 32]),
            0,
            u64::MAX,
        )
        .unwrap(),
    )
    .unwrap();
    let is_genesis = parents.is_empty();
    seal(
        kernel,
        actor,
        parents,
        ResourceMetadata::File(FileVersion {
            content,
            adopted_from: None,
            write_policy: is_genesis.then_some(protocol_types::ResourceWritePolicy::DomainEditors),
        }),
        seed,
    )
}

pub fn large_directory(session: &mut Session, actor: &Actor) -> OpenedResourceFact {
    let root = seal(
        session.kernel().unwrap(),
        actor,
        vec![],
        ResourceMetadata::Directory(DirectoryChange::Initialize {
            write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
        }),
        0x71,
    );
    session
        .retain_history_candidate(root.original(), &mut Entropy(0x72))
        .unwrap();
    let fact = seal(
        session.kernel().unwrap(),
        actor,
        vec![root.id()],
        ResourceMetadata::Directory(DirectoryChange::Create {
            entry: EntryId::from_bytes([0x73; 32]),
            name: EntryName::new(&"x".repeat(16 * 1024)).unwrap(),
            target: target(),
        }),
        0x73,
    );
    session
        .retain_history_candidate(fact.original(), &mut Entropy(0x74))
        .unwrap();
    fact
}

pub async fn authenticate(
    transports: [TransportConnection; 2],
    actors: &[Actor; 2],
    kernels: [&Kernel; 2],
) -> [DeviceConnection; 2] {
    authenticate_peers(transports, [&actors[0], &actors[1]], kernels).await
}

pub async fn authenticate_peers(
    transports: [TransportConnection; 2],
    actors: [&Actor; 2],
    kernels: [&Kernel; 2],
) -> [DeviceConnection; 2] {
    let [a, b] = transports;
    let begin = |transport: TransportConnection, i: usize| {
        transport
            .begin_device_session(
                kernels[i],
                &actors[i].caller(kernels[i]),
                PROFILE,
                actors[1 - i].subject,
                &mut Entropy(0x90 + u8::try_from(i).unwrap()),
            )
            .unwrap()
    };
    let starts = [begin(a, 0), begin(b, 1)];
    let [a, b] = exchange_hellos(starts).await;
    let proofs = [
        a.prove(kernels[0], &actors[0].device).unwrap(),
        b.prove(kernels[1], &actors[1].device).unwrap(),
    ];
    let [a, b] = exchange_proofs(proofs).await;
    [a.finish(kernels[0]).unwrap(), b.finish(kernels[1]).unwrap()]
}

pub async fn authenticate_raw(
    transport: TransportConnection,
    raw: &iroh::endpoint::Connection,
    actors: &[Actor; 2],
    kernel: &Kernel,
) -> DeviceConnection {
    use protocol_crypto::{DeviceSigner, DeviceSigningPurpose};
    use protocol_types::codec::WireValue;
    use protocol_types::replication::{
        DeviceSessionHello, DeviceSessionProof, DeviceSessionTranscript, SessionParty, SessionRole,
    };

    let start = transport
        .begin_device_session(
            kernel,
            &actors[0].caller(kernel),
            PROFILE,
            actors[1].subject,
            &mut Entropy(0x90),
        )
        .unwrap();
    let hello = DeviceSessionHello {
        profile: PROFILE,
        role: SessionRole::Responder,
        party: SessionParty {
            subject: actors[1].subject,
            endpoint: actors[1].genesis.device.endpoint,
            challenge: [0xa0; 32],
        },
    };
    let (local, (mut send, mut recv, initiator)) = tokio::join!(start.exchange_hello(), async {
        let (mut send, mut recv) = raw.accept_bi().await.unwrap();
        send.write_all(&hello.to_canonical_bytes()).await.unwrap();
        let mut local = [0; 175];
        recv.read_exact(&mut local).await.unwrap();
        (
            send,
            recv,
            DeviceSessionHello::from_canonical_bytes(&local).unwrap(),
        )
    });
    let local = local.unwrap().prove(kernel, &actors[0].device).unwrap();
    let mut proof = DeviceSessionProof {
        transcript: DeviceSessionTranscript {
            profile: PROFILE,
            initiator: initiator.party,
            responder: hello.party,
        },
        role: SessionRole::Responder,
        signature: Ed25519Signature::from_bytes([0; 64]),
    };
    proof.signature = actors[1]
        .device
        .sign_device(
            DeviceSigningPurpose::SessionAuthentication,
            &proof.body_bytes(),
        )
        .unwrap();
    let (local, ()) = tokio::join!(local.exchange_proof(), async {
        send.write_all(&proof.to_canonical_bytes()).await.unwrap();
        send.finish().unwrap();
        recv.read_to_end(385).await.unwrap();
    });
    local.unwrap().finish(kernel).unwrap()
}

#[cfg(unix)]
pub struct Scratch(pub std::path::PathBuf);

#[cfg(unix)]
impl Scratch {
    pub fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-iroh-resource-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

#[cfg(unix)]
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
