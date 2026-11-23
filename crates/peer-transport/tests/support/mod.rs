#![allow(
    dead_code,
    reason = "shared integration-test harness module; not every test binary uses every helper"
)]

use std::net::Ipv4Addr;
use std::time::Duration;

use identity_root::RecoveryPhrase;
use iroh::RelayMode;
use iroh::endpoint::{Builder, presets};
use peer_transport::{
    ConnectionWatcher, DeviceConnection, DeviceHandshake, DeviceHello, DeviceProof, PeerProof,
    TransportConnection, TransportEndpoint,
};
use protocol_crypto::{
    DeviceSigningKey, EntropySource, EntropyUnavailable, HpkeReceivingKey, ManagementSigningKey,
};
use protocol_types::control::ControlScope;
use protocol_types::replication::{DeviceSessionHello, SessionParty, SessionRole};
use protocol_types::{
    CanonicalSet, DeviceRef, EndpointId, IdentityProfileId, IntentNonce, ProtocolProfileId,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, Identity, UserGenesis};
use replica_kernel::{Appointment, Caller, ControlRecord, Kernel, Request, SignedRequest, Subject};

pub const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc0; 32]);
pub const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd0; 32]);

mod wakes;
#[allow(
    unused_imports,
    reason = "re-exported test helpers consumed selectively by individual integration test binaries"
)]
pub use wakes::Wakes;

pub struct Entropy(pub u8);

impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

pub struct NoEntropy;

impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("rejected authentication consumed entropy");
    }
}

pub struct Actor {
    pub subject: Subject,
    pub root: RecoveryPhrase,
    pub device: DeviceSigningKey,
    pub genesis: UserGenesis,
    pub manager: ManagementSigningKey,
    pub receiving: HpkeReceivingKey,
}

impl Actor {
    pub fn new(seed: u8, endpoint: EndpointId) -> Self {
        let mut entropy = Entropy(seed);
        let root = RecoveryPhrase::generate(&mut entropy).unwrap();
        let device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(root.user_id()), &mut entropy)
                .unwrap();
        let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let registration =
            DeviceRegistration::sign(root.user_id(), endpoint, receiving.public_key(), &device)
                .unwrap();
        let subject = registration.subject;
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
            root,
            device,
            genesis,
            manager,
            receiving,
        }
    }

    pub fn caller(&self, kernel: &Kernel) -> Caller {
        kernel.authenticate(self.subject, &self.device).unwrap()
    }

    pub fn enroll(&self, kernel: &mut Kernel, nonce: u8) {
        let device = DeviceSigningKey::generate(&mut Entropy(nonce)).unwrap();
        let registration = DeviceRegistration::sign(
            self.subject.user,
            EndpointId::from_bytes([nonce; 32]),
            self.receiving.public_key(),
            &device,
        )
        .unwrap();
        let reference = DeviceRef {
            subject: self.subject,
            control: self.genesis.id(),
        };
        let request = Request {
            scope: ControlScope::User(self.subject.user),
            predecessor: self.genesis.id(),
            term: 0,
            requester: reference,
            nonce: IntentNonce::from_bytes([nonce; 32]),
            action: DeviceChanges {
                enroll: vec![registration],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
        };
        let record = ControlRecord::sign(
            SignedRequest::sign(request, &self.device).unwrap(),
            reference,
            &self.manager,
        )
        .unwrap();
        kernel.observe_user(&record).unwrap();
    }
}

pub fn kernel(actors: &[&Actor], seed: u8) -> Kernel {
    let mut kernel = Kernel::new(&mut Entropy(seed)).unwrap();
    for actor in actors {
        kernel
            .add_identity(
                Identity::initialize(&actor.genesis, actor.subject.user, IDENTITY_PROFILE).unwrap(),
            )
            .unwrap();
    }
    kernel
}

pub fn builder() -> Builder {
    // No public discovery, relay, port mapping or non-loopback listener.
    iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
}

pub async fn deadline<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("local transport test exceeded its failure deadline")
}

pub struct Pair {
    pub endpoints: [TransportEndpoint; 2],
    pub actors: [Actor; 2],
    pub kernels: [Kernel; 2],
}

impl Pair {
    pub async fn new() -> Self {
        let endpoints = [
            TransportEndpoint::bind(builder()).await.unwrap(),
            TransportEndpoint::bind(builder()).await.unwrap(),
        ];
        let actors = [
            Actor::new(10, endpoints[0].id()),
            Actor::new(30, endpoints[1].id()),
        ];
        let kernels = [
            kernel(&[&actors[0], &actors[1]], 0x70),
            kernel(&[&actors[0], &actors[1]], 0x80),
        ];
        Self {
            endpoints,
            actors,
            kernels,
        }
    }

    pub async fn connect(&self) -> [(TransportConnection, ConnectionWatcher); 2] {
        let (out, incoming) = tokio::join!(
            self.endpoints[0].connect(self.endpoints[1].addr()),
            self.endpoints[1].accept(),
        );
        [out.unwrap(), incoming.unwrap().unwrap()]
    }

    pub fn begin(&self, transports: [TransportConnection; 2]) -> [DeviceHandshake; 2] {
        let [a, b] = transports;
        [
            a.begin_device_session(
                &self.kernels[0],
                &self.actors[0].caller(&self.kernels[0]),
                PROFILE,
                self.actors[1].subject,
                &mut Entropy(0x90),
            )
            .unwrap(),
            b.begin_device_session(
                &self.kernels[1],
                &self.actors[1].caller(&self.kernels[1]),
                PROFILE,
                self.actors[0].subject,
                &mut Entropy(0xa0),
            )
            .unwrap(),
        ]
    }

    pub fn prove(&self, hellos: [DeviceHello; 2]) -> [DeviceProof; 2] {
        let [a, b] = hellos;
        [
            a.prove(&self.kernels[0], &self.actors[0].device).unwrap(),
            b.prove(&self.kernels[1], &self.actors[1].device).unwrap(),
        ]
    }

    pub fn finish(&self, proofs: [PeerProof; 2]) -> [DeviceConnection; 2] {
        let [a, b] = proofs;
        [
            a.finish(&self.kernels[0]).unwrap(),
            b.finish(&self.kernels[1]).unwrap(),
        ]
    }

    pub async fn authenticate(
        &self,
        transports: [TransportConnection; 2],
    ) -> [DeviceConnection; 2] {
        let hellos = exchange_hellos(self.begin(transports)).await;
        let proofs = exchange_proofs(self.prove(hellos)).await;
        self.finish(proofs)
    }
}

pub async fn exchange_hellos(starts: [DeviceHandshake; 2]) -> [DeviceHello; 2] {
    let [a, b] = starts;
    let (a, b) = tokio::join!(a.exchange_hello(), b.exchange_hello());
    [a.unwrap(), b.unwrap()]
}

pub async fn exchange_proofs(proofs: [DeviceProof; 2]) -> [PeerProof; 2] {
    let [a, b] = proofs;
    let (a, b) = tokio::join!(a.exchange_proof(), b.exchange_proof());
    [a.unwrap(), b.unwrap()]
}

pub struct RawPair {
    pub endpoint: TransportEndpoint,
    pub peer: iroh::Endpoint,
    pub actors: [Actor; 2],
    pub kernel: Kernel,
}

impl RawPair {
    pub async fn new() -> Self {
        Self::with_peer_alpn(peer_transport::ALPN).await
    }

    pub async fn new_recovery() -> Self {
        Self::with_peer_alpn(peer_transport::RECOVERY_ALPN).await
    }

    async fn with_peer_alpn(alpn: &[u8]) -> Self {
        let endpoint = TransportEndpoint::bind(builder()).await.unwrap();
        let peer = builder().alpns(vec![alpn.to_vec()]).bind().await.unwrap();
        let actors = [
            Actor::new(10, endpoint.id()),
            Actor::new(30, EndpointId::from_bytes(*peer.id().as_bytes())),
        ];
        let kernel = kernel(&[&actors[0], &actors[1]], 0x70);
        Self {
            endpoint,
            peer,
            actors,
            kernel,
        }
    }

    pub async fn connect(
        &self,
    ) -> (
        TransportConnection,
        ConnectionWatcher,
        iroh::endpoint::Connection,
    ) {
        let (out, incoming) = tokio::join!(self.endpoint.connect(self.peer.addr()), async {
            self.peer.accept().await.unwrap().await.unwrap()
        });
        let (transport, watcher) = out.unwrap();
        (transport, watcher, incoming)
    }

    pub async fn connect_recovery(
        &self,
    ) -> (
        TransportConnection,
        ConnectionWatcher,
        iroh::endpoint::Connection,
    ) {
        let (out, incoming) =
            tokio::join!(self.endpoint.connect_recovery(self.peer.addr()), async {
                self.peer.accept().await.unwrap().await.unwrap()
            });
        let (transport, watcher) = out.unwrap();
        (transport, watcher, incoming)
    }

    pub fn begin(&self, transport: TransportConnection) -> DeviceHandshake {
        transport
            .begin_device_session(
                &self.kernel,
                &self.actors[0].caller(&self.kernel),
                PROFILE,
                self.actors[1].subject,
                &mut Entropy(0x90),
            )
            .unwrap()
    }

    pub fn hello(&self) -> DeviceSessionHello {
        DeviceSessionHello {
            profile: PROFILE,
            role: SessionRole::Responder,
            party: SessionParty {
                subject: self.actors[1].subject,
                endpoint: self.actors[1].genesis.device.endpoint,
                challenge: [0xa0; 32],
            },
        }
    }
}
