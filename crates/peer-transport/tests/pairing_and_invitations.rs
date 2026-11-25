#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use identity_root::{RecoveryCard, RecoveryCardBytes};
use iroh::RelayMode;
use iroh::endpoint::{Builder, presets};
use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
use peer_transport::{
    BodyFetchProgress, BodyPreparation, DeviceConnection, DomainConvergenceProgress,
    MetadataFetchProgress, PairingApproverConnection, PairingEnrolleeConnection, ReplicaIncoming,
    TransportConnection, TransportEndpoint, TransportError, UserControlFetchProgress,
};
use peer_workflows::product::{Host, ProductError};
use peer_workflows::{
    ClaimerInvitationPhase, EnrolleePairingOutcome, EnrolleePairingPhase, EnrolleePairingStatus,
    IntentError, KeyHostError, KeyHostInteraction, OutboxExecution, OutboxPhase, ProtectedStoreKey,
    RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialHost, RecoveryMaterialReceipt,
    RecoverySetupRequest, ResourceSession, StoreKeyHost,
};
use protocol_crypto::{CeremonySecret, EntropySource, EntropyUnavailable, LocalStoreKey};
use protocol_types::control::ControlScope;
use protocol_types::replication::{ReplicaBodyScope, ReplicaBodySelection, ReplicaMetadataScope};
use protocol_types::{
    AccessDomainId, EntryName, FileImportId, IdentityProfileId, IntentNonce, InvitationId,
    LocalStoreId, OperationId, PairingCeremonyId, ProtocolProfileId, RecoveryTargetId, ResourceId,
    ResourceKind, ResourceRef, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::replication::{
    InvitationClaimResponse, ManagementSubmitResponse, PairingOfferV1, PairingPollResponse,
};
use replica_kernel::{
    Caller, ControlEvidence, ControlEvidenceKey, ControlTransition, Kernel, RuleError, Subject,
};
use tokio::task::JoinHandle;

const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc0; 32]);
const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd0; 32]);
const USER_INTERACTION: KeyHostInteraction = KeyHostInteraction::UserInitiated;
const RECOVERY_TARGET: RecoveryTargetId = RecoveryTargetId::from_bytes([0x81; 32]);
const BUDGET: usize = 256 * 1024;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "noosalt-pairing-test-{}-{tag}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct CounterEntropy {
    seed: u64,
    counter: u64,
}

impl CounterEntropy {
    fn new(seed: u64) -> Self {
        Self { seed, counter: 1 }
    }

    fn next_bytes(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_256_bits(&mut out).unwrap();
        out
    }

    fn next_nonce(&mut self) -> IntentNonce {
        IntentNonce::from_bytes(self.next_bytes())
    }
}

impl EntropySource for CounterEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.counter = self.counter.wrapping_add(1);
        let mut x = self.seed ^ self.counter.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for chunk in output.as_chunks_mut::<8>().0 {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes());
        }
        Ok(())
    }
}

#[derive(Default)]
struct MemoryKeyHost {
    secrets: BTreeMap<LocalStoreId, [u8; 32]>,
}

impl StoreKeyHost for MemoryKeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        if interaction != USER_INTERACTION {
            return Err(KeyHostError::InteractionRequired);
        }
        let secret = match self.secrets.get(&store).copied() {
            Some(existing) => existing,
            None => {
                let generated = LocalStoreKey::generate(entropy)
                    .map_err(|_| KeyHostError::EntropyUnavailable)?;
                let raw = *generated.expose_secret();
                self.secrets.insert(store, raw);
                raw
            }
        };
        Ok(ProtectedStoreKey::system_software(
            store,
            LocalStoreKey::from_bytes(secret),
        ))
    }

    fn unseal(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        if interaction != USER_INTERACTION {
            return Err(KeyHostError::InteractionRequired);
        }
        let secret = self
            .secrets
            .get(&store)
            .copied()
            .ok_or(KeyHostError::UnknownKey)?;
        Ok(ProtectedStoreKey::system_software(
            store,
            LocalStoreKey::from_bytes(secret),
        ))
    }
}

#[derive(Default)]
struct MemoryCardHost {
    bytes: Option<RecoveryCardBytes>,
}

impl MemoryCardHost {
    fn import(&self) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        let bytes = self
            .bytes
            .as_ref()
            .ok_or(RecoveryMaterialError::UnknownMaterial)?;
        let card = RecoveryCard::import(bytes.as_bytes())
            .map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
        Ok(RecoveryMaterial::from_persisted_card(RECOVERY_TARGET, card))
    }
}

impl RecoveryMaterialHost for MemoryCardHost {
    fn target(&self) -> RecoveryTargetId {
        RECOVERY_TARGET
    }

    fn provision(
        &mut self,
        request: RecoverySetupRequest,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        if interaction != USER_INTERACTION {
            return Err(RecoveryMaterialError::InteractionRequired);
        }
        if self.bytes.is_none() {
            let card = RecoveryCard::generate(request.operation, request.profile, entropy)
                .map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
            self.bytes = Some(card.expose_bytes());
        }
        self.import()
    }

    fn read(
        &mut self,
        receipt: RecoveryMaterialReceipt,
        interaction: KeyHostInteraction,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        if interaction != USER_INTERACTION {
            return Err(RecoveryMaterialError::InteractionRequired);
        }
        let material = self.import()?;
        if material.receipt() != receipt {
            return Err(RecoveryMaterialError::InvalidMaterial);
        }
        Ok(material)
    }
}

type SqlHost = Host<SqliteInstallationRepository, FileObjectRepository>;

fn builder() -> Builder {
    iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
}

fn open_sqlite_repo(path: &Path) -> SqliteInstallationRepository {
    SqliteRepository::discover(path).unwrap().into_repository()
}

struct Node {
    _dir: ScratchDir,
    db_path: PathBuf,
    objects_path: PathBuf,
    endpoint: TransportEndpoint,
    keys: MemoryKeyHost,
    cards: MemoryCardHost,
    host: Option<SqlHost>,
}

impl Node {
    async fn create_initialized(tag: &str, seed: u8, entropy: &mut CounterEntropy) -> Self {
        let dir = ScratchDir::new(tag);
        let db_path = dir.join("install.sqlite");
        let objects_path = dir.join("objects");
        let endpoint = TransportEndpoint::bind(builder()).await.unwrap();
        let mut keys = MemoryKeyHost::default();
        let mut cards = MemoryCardHost::default();
        let repo = open_sqlite_repo(&db_path);
        let host = Host::create_installation(
            repo,
            |store| FileObjectRepository::create(&objects_path, store),
            &mut keys,
            &mut cards,
            RecoverySetupRequest {
                target: RECOVERY_TARGET,
                operation: OperationId::from_bytes([seed; 32]),
                profile: IDENTITY_PROFILE,
            },
            endpoint.id(),
            USER_INTERACTION,
            entropy,
        )
        .unwrap();
        Self {
            _dir: dir,
            db_path,
            objects_path,
            endpoint,
            keys,
            cards,
            host: Some(host),
        }
    }

    async fn create_blank(tag: &str, entropy: &mut CounterEntropy) -> Self {
        let dir = ScratchDir::new(tag);
        let db_path = dir.join("install.sqlite");
        let objects_path = dir.join("objects");
        let endpoint = TransportEndpoint::bind(builder()).await.unwrap();
        let mut keys = MemoryKeyHost::default();
        let cards = MemoryCardHost::default();
        let repo = open_sqlite_repo(&db_path);
        let host = Host::create_blank_installation(
            repo,
            |store| FileObjectRepository::create(&objects_path, store),
            &mut keys,
            USER_INTERACTION,
            entropy,
        )
        .unwrap();
        Self {
            _dir: dir,
            db_path,
            objects_path,
            endpoint,
            keys,
            cards,
            host: Some(host),
        }
    }

    fn host(&mut self) -> &mut SqlHost {
        self.host.as_mut().expect("host present")
    }

    fn subject(&self) -> Subject {
        self.host
            .as_ref()
            .expect("host present")
            .caller()
            .unwrap()
            .subject()
    }

    fn session(&self) -> &ResourceSession<SqliteInstallationRepository> {
        self.host
            .as_ref()
            .expect("host present")
            .host()
            .session()
            .unwrap()
    }

    fn kernel(&self) -> &Kernel {
        self.session().kernel().unwrap()
    }

    fn with_session_and_objects<T>(
        &mut self,
        work: impl FnOnce(
            &mut ResourceSession<SqliteInstallationRepository>,
            &mut FileObjectRepository,
            &Caller,
        ) -> Result<T, ProductError>,
    ) -> T {
        self.host()
            .with_session_and_objects(|session, objects, caller| work(session, objects, caller))
            .unwrap()
    }

    fn try_with_session<T>(
        &mut self,
        work: impl FnOnce(
            &mut ResourceSession<SqliteInstallationRepository>,
            &Caller,
        ) -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        let mut captured = None;
        let result = self.host().with_session_and_objects(|session, _, caller| {
            match work(session, caller) {
                Ok(value) => Ok(value),
                Err(error) => {
                    captured = Some(error);
                    Err(ProductError::InvalidInput)
                }
            }
        });
        match result {
            Ok(value) => Ok(value),
            Err(error) => Err(captured.unwrap_or_else(|| match error {
                ProductError::Rule(rule) => TransportError::Rule(rule),
                ProductError::Intent(intent) => TransportError::Service(intent),
                other => panic!("unexpected session error: {other:?}"),
            })),
        }
    }

    fn reopen_host(&mut self, entropy: &mut CounterEntropy) -> SqlHost {
        let _ = &self.cards;
        drop(self.host.take());
        let repo = open_sqlite_repo(&self.db_path);
        Host::open_existing(
            repo,
            |_store| FileObjectRepository::open(&self.objects_path),
            &mut self.keys,
            USER_INTERACTION,
            entropy,
        )
        .unwrap()
    }

    fn restart_enrollee(&mut self, entropy: &mut CounterEntropy) -> EnrolleePairingStatus {
        let mut host = self.reopen_host(entropy);
        let status = host
            .unlock_enrollee_pairing(&mut self.keys, USER_INTERACTION, entropy)
            .unwrap();
        self.host = Some(host);
        status
    }

    fn restart_unlocked(&mut self, subject: Subject, entropy: &mut CounterEntropy) {
        let mut host = self.reopen_host(entropy);
        host.unlock(subject, &mut self.keys, USER_INTERACTION, entropy)
            .unwrap();
        self.host = Some(host);
    }
}

async fn deadline<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .expect("local integration test exceeded deadline")
}

fn op(tag: u8) -> OperationId {
    OperationId::from_bytes([tag; 32])
}

fn import_id(tag: u8) -> FileImportId {
    FileImportId::from_bytes([tag; 32])
}

fn file_ref(domain: AccessDomainId, tag: u8) -> ResourceRef {
    ResourceRef {
        domain,
        resource: ResourceId::from_bytes([tag; 32]),
    }
}

fn try_begin_device_pair(
    transport: TransportConnection,
    node: &mut Node,
    peer_subject: Subject,
    entropy: &mut CounterEntropy,
) -> Result<peer_transport::DeviceHandshake, TransportError> {
    let res = node
        .host()
        .host_mut()
        .with_local_device(|session, caller, _signer| {
            Ok(transport.begin_device_session(
                session.kernel()?,
                caller,
                PROFILE,
                peer_subject,
                entropy,
            ))
        })
        .unwrap();
    node.host().reauthenticate_caller().unwrap();
    res
}

async fn connect_devices(
    initiator: &mut Node,
    responder: &mut Node,
    entropy: &mut CounterEntropy,
) -> Result<
    (
        DeviceConnection,
        DeviceConnection,
        JoinHandle<()>,
        JoinHandle<()>,
    ),
    TransportError,
> {
    let init_subj = initiator.subject();
    let resp_subj = responder.subject();
    let (out, inc) = tokio::join!(
        initiator.endpoint.connect(responder.endpoint.addr()),
        responder.endpoint.accept(),
    );
    let (t_init, w_init) = out?;
    let (t_resp, w_resp) = inc?.ok_or(TransportError::UnexpectedEnd)?;
    let w_init = tokio::spawn(w_init);
    let w_resp = tokio::spawn(w_resp);

    let h_init = try_begin_device_pair(t_init, initiator, resp_subj, entropy)?;
    let h_resp = try_begin_device_pair(t_resp, responder, init_subj, entropy)?;
    let (d_init, d_resp) = tokio::join!(h_init.exchange_hello(), h_resp.exchange_hello());
    let d_init = d_init?;
    let d_resp = d_resp?;

    let p_init = initiator
        .host()
        .host_mut()
        .with_local_device(|session, _, signer| Ok(d_init.prove(session.kernel()?, signer)))
        .unwrap()?;
    initiator.host().reauthenticate_caller().unwrap();
    let p_resp = responder
        .host()
        .host_mut()
        .with_local_device(|session, _, signer| Ok(d_resp.prove(session.kernel()?, signer)))
        .unwrap()?;
    responder.host().reauthenticate_caller().unwrap();

    let (pp_init, pp_resp) = tokio::join!(p_init.exchange_proof(), p_resp.exchange_proof());
    let pp_init = pp_init?;
    let pp_resp = pp_resp?;

    let link_init = pp_init.finish(initiator.kernel())?;
    let link_resp = pp_resp.finish(responder.kernel())?;
    Ok((link_init, link_resp, w_init, w_resp))
}

async fn close_devices(
    link_a: DeviceConnection,
    link_b: DeviceConnection,
    w_a: JoinHandle<()>,
    w_b: JoinHandle<()>,
) {
    drop((link_a, link_b));
    w_a.await.unwrap();
    w_b.await.unwrap();
}

type StreamFuture<'a> = Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>>;

fn spawn_readonly_handler<'a>(
    incoming: ReplicaIncoming<'a>,
    sender: &'a ResourceSession<SqliteInstallationRepository>,
) -> StreamFuture<'a> {
    Box::pin(async move {
        match incoming {
            ReplicaIncoming::UserControl(inc) => {
                let mut server = inc.qualify(sender)?;
                while let Some(req) = server.receive().await? {
                    let mut reply = req.prepare_reply(sender)?;
                    server = poll_fn(|cx| reply.poll_send(sender, cx)).await?;
                }
            }
            ReplicaIncoming::DomainControl(inc) => {
                let mut server = inc.qualify(sender)?;
                while let Some(req) = server.receive().await? {
                    let mut reply = req.prepare_reply(sender)?;
                    server = poll_fn(|cx| reply.poll_send(sender, cx)).await?;
                }
            }
            ReplicaIncoming::DomainUserControl(inc) => {
                let mut server = inc.qualify(sender)?;
                while let Some(req) = server.receive().await? {
                    let mut reply = req.prepare_reply(sender)?;
                    server = poll_fn(|cx| reply.poll_send(sender, cx)).await?;
                }
            }
            ReplicaIncoming::DomainSeal(inc) => {
                let mut server = inc.qualify(sender)?;
                while let Some(req) = server.receive().await? {
                    let mut reply = req.prepare_reply(sender)?;
                    server = poll_fn(|cx| reply.poll_send(sender, cx)).await?;
                }
            }
            ReplicaIncoming::KeyShard(inc) => {
                let mut server = inc.qualify(sender)?;
                while let Some(req) = server.receive().await? {
                    let mut reply = req.prepare_reply(sender)?;
                    server = poll_fn(|cx| reply.poll_send(sender, cx)).await?;
                }
            }
            ReplicaIncoming::ResourceSeal(inc) => {
                let req = inc.receive().await?;
                let mut reply = req.prepare_reply(sender, &[])?;
                poll_fn(|cx| reply.poll_send(sender, cx)).await?;
            }
            ReplicaIncoming::Metadata(inc) => {
                let mut server = inc.qualify(sender, &[])?;
                while let Some(req) = server.receive().await? {
                    let mut reply = req.prepare_reply(sender)?;
                    server = poll_fn(|cx| reply.poll_send(sender, cx)).await?;
                }
            }
            ReplicaIncoming::Body(_)
            | ReplicaIncoming::Custody(_)
            | ReplicaIncoming::ManagementRequest(_)
            | ReplicaIncoming::UserCatalog(_)
            | ReplicaIncoming::DomainCatalog(_)
            | ReplicaIncoming::DomainSync(_)
            | ReplicaIncoming::BlindDepot(_)
            | ReplicaIncoming::MemberChannel(_)
            | ReplicaIncoming::RealtimeCrdt(_)
            | ReplicaIncoming::PeerCaps(_) => return Err(TransportError::WrongProtocol),
        }
        Ok(())
    })
}

async fn serve_readonly_until<'a, T>(
    server_link: &'a DeviceConnection,
    sender: &'a ResourceSession<SqliteInstallationRepository>,
    client_fut: impl Future<Output = T>,
) -> T {
    let mut client_fut = pin!(client_fut);
    let mut accept_fut = Box::pin(server_link.accept_replica());
    let mut handlers: FuturesUnordered<StreamFuture<'a>> = FuturesUnordered::new();

    poll_fn(|cx| {
        loop {
            let mut progressed = false;
            if let std::task::Poll::Ready(out) = client_fut.as_mut().poll(cx) {
                return std::task::Poll::Ready(out);
            }
            if let std::task::Poll::Ready(res) = accept_fut.as_mut().poll(cx) {
                progressed = true;
                if let Ok(incoming) = res {
                    let handler = spawn_readonly_handler(incoming, sender);
                    handlers.push(handler);
                }
                accept_fut = Box::pin(server_link.accept_replica());
            }
            while !handlers.is_empty() {
                match handlers.poll_next_unpin(cx) {
                    std::task::Poll::Ready(Some(_res)) => {
                        progressed = true;
                    }
                    std::task::Poll::Ready(None) | std::task::Poll::Pending => break,
                }
            }
            if !progressed {
                return std::task::Poll::Pending;
            }
        }
    })
    .await
}

async fn sync_user_control(
    client_link: &DeviceConnection,
    server_link: &DeviceConnection,
    receiver: &mut Node,
    sender: &Node,
    entropy: &mut CounterEntropy,
) -> Result<(), TransportError> {
    let opening = client_link.begin_user_control(receiver.kernel(), BUDGET)?;
    let sender_session = sender.session();
    serve_readonly_until(server_link, sender_session, async {
        let client = opening.open().await?;
        let mut fetch = client.begin_reconcile(receiver.session())?;
        loop {
            let step = receiver.with_session_and_objects(|session, _, _| {
                fetch.advance(session, entropy).map_err(|err| match err {
                    TransportError::Rule(rule) => ProductError::Rule(rule),
                    TransportError::Service(intent) => ProductError::Intent(intent),
                    other => panic!("unexpected user control advance error: {other:?}"),
                })
            });
            match step {
                UserControlFetchProgress::NeedsNetwork(_) => {
                    fetch = fetch.exchange().await?;
                }
                UserControlFetchProgress::Unavailable(_) => {
                    return Err(TransportError::UnexpectedEnd);
                }
                UserControlFetchProgress::Complete => break,
                UserControlFetchProgress::DiscoveredHead(_)
                | UserControlFetchProgress::Staged(_)
                | UserControlFetchProgress::Retained(_) => {}
            }
        }
        receiver.with_session_and_objects(|session, _, _| {
            fetch.finish(session).unwrap();
            Ok(())
        });
        Ok(())
    })
    .await
}

async fn try_sync_domain(
    client_link: &DeviceConnection,
    server_link: &DeviceConnection,
    receiver: &mut Node,
    sender: &Node,
    domain: AccessDomainId,
    expected_genesis: Option<protocol_types::DomainControlId>,
    entropy: &mut CounterEntropy,
) -> Result<(), TransportError> {
    let mut work = client_link.begin_domain_convergence(
        receiver.session(),
        domain,
        expected_genesis,
        BUDGET,
    )?;
    let sender_session = sender.session();
    serve_readonly_until(server_link, sender_session, async {
        loop {
            let mut captured = None;
            let res = receiver
                .host()
                .with_session_and_objects(|session, _, caller| {
                    match work.advance(session, caller, entropy) {
                        Ok(step) => Ok(step),
                        Err(error) => {
                            captured = Some(error);
                            Err(ProductError::InvalidInput)
                        }
                    }
                });
            let step = match res {
                Ok(step) => step,
                Err(_) => return Err(captured.unwrap()),
            };
            match step {
                DomainConvergenceProgress::OpeningDomainControl
                | DomainConvergenceProgress::OpeningUserControl { .. }
                | DomainConvergenceProgress::OpeningKeyShards
                | DomainConvergenceProgress::OpeningSeal(_)
                | DomainConvergenceProgress::DomainControl(
                    peer_transport::DomainControlFetchProgress::NeedUserControl { .. }
                    | peer_transport::DomainControlFetchProgress::NeedsNetwork(_),
                )
                | DomainConvergenceProgress::UserControl {
                    progress: peer_transport::DomainUserControlFetchProgress::NeedsNetwork(_),
                    ..
                }
                | DomainConvergenceProgress::KeyShard(
                    peer_transport::KeyShardFetchProgress::NeedsNetwork(_),
                )
                | DomainConvergenceProgress::Seal(
                    peer_transport::DomainSealFetchProgress::NeedsNetwork(_),
                ) => {
                    work = work.exchange().await?;
                }
                DomainConvergenceProgress::Complete => return Ok(()),
                DomainConvergenceProgress::DomainControl(
                    peer_transport::DomainControlFetchProgress::Unavailable(_),
                )
                | DomainConvergenceProgress::UserControl {
                    progress: peer_transport::DomainUserControlFetchProgress::Unavailable(_),
                    ..
                }
                | DomainConvergenceProgress::KeyShard(
                    peer_transport::KeyShardFetchProgress::Unavailable(_),
                )
                | DomainConvergenceProgress::Seal(
                    peer_transport::DomainSealFetchProgress::Unavailable(_),
                ) => {
                    return Err(TransportError::UnexpectedEnd);
                }
                _ => {}
            }
        }
    })
    .await
}

async fn sync_inventory_metadata(
    client_link: &DeviceConnection,
    server_link: &DeviceConnection,
    receiver: &mut Node,
    sender: &Node,
    scope: ReplicaMetadataScope,
    entropy: &mut CounterEntropy,
) {
    let opening = client_link
        .begin_metadata(receiver.kernel(), scope, BUDGET)
        .unwrap();
    let sender_session = sender.session();
    serve_readonly_until(server_link, sender_session, async {
        let client = opening.open().await.unwrap();
        let mut fetch = client.begin_reconcile(receiver.session(), &[]).unwrap();
        loop {
            let progress = receiver.with_session_and_objects(|session, _, _| {
                Ok(fetch.advance(session, entropy).unwrap())
            });
            match progress {
                MetadataFetchProgress::NeedsNetwork(_) => {
                    fetch = fetch.exchange().await.unwrap();
                }
                MetadataFetchProgress::Unavailable(id) => {
                    panic!("metadata unavailable for {id:?}");
                }
                MetadataFetchProgress::Complete => break,
                MetadataFetchProgress::Compared
                | MetadataFetchProgress::WaitingDependencies(_)
                | MetadataFetchProgress::Retained(_) => {}
            }
        }
        receiver.with_session_and_objects(|session, _, _| {
            fetch.finish(session).unwrap();
            Ok(())
        });
    })
    .await;
}

async fn sync_file_body(
    client_link: &DeviceConnection,
    server_link: &DeviceConnection,
    receiver: &mut Node,
    sender: &mut Node,
    target: ResourceRef,
    entropy: &mut CounterEntropy,
) {
    let history = receiver.host().list_file_history(target).unwrap();
    let version = history
        .current
        .expect("file version present after metadata sync");
    let scope = ReplicaBodyScope {
        target,
        version: version.fact_id(),
        selection: ReplicaBodySelection::Full,
    };
    let r_index = receiver
        .host()
        .load_domain_index_key(target.domain)
        .unwrap();
    let s_index = sender.host().load_domain_index_key(target.domain).unwrap();
    let opening = client_link
        .begin_body(receiver.kernel(), scope, BUDGET)
        .unwrap();

    let (client_open, server_inc) = tokio::join!(opening.open(), server_link.accept_replica());
    let client = client_open.unwrap();
    let ReplicaIncoming::Body(incoming) = server_inc.unwrap() else {
        panic!("expected body stream");
    };

    let (r_host, r_obj) = receiver.host().host_and_objects_mut();
    let r_sess = r_host.session_mut().unwrap();
    let mut fetch = client.begin_fetch(r_sess, r_obj, &r_index, &[]).unwrap();
    receiver.host().reauthenticate_caller().unwrap();

    let (s_host, s_obj) = sender.host().host_and_objects_mut();
    let s_sess = s_host.session_mut().unwrap();
    let mut server = incoming.qualify(s_sess, s_obj, &s_index, &[]).unwrap();
    let s_sess: &ResourceSession<SqliteInstallationRepository> = &*s_sess;
    let s_obj: &FileObjectRepository = &*s_obj;

    tokio::join!(
        async {
            while let Some(mut req) = server.receive().await.unwrap() {
                let mut reply = loop {
                    match req.prepare_reply(s_sess, s_obj).unwrap() {
                        BodyPreparation::Pending(next) => req = next,
                        BodyPreparation::Ready(reply) => break reply,
                    }
                };
                server = poll_fn(|cx| reply.poll_send(s_sess, s_obj, cx))
                    .await
                    .unwrap();
            }
        },
        async {
            loop {
                let progress = receiver.with_session_and_objects(|sess, obj, _| {
                    Ok(fetch.advance(sess, obj, entropy).unwrap())
                });
                match progress {
                    BodyFetchProgress::NeedsNetwork => {
                        fetch = fetch.exchange().await.unwrap();
                    }
                    BodyFetchProgress::Complete => break,
                    BodyFetchProgress::Retained(_)
                    | BodyFetchProgress::Staged(_)
                    | BodyFetchProgress::Discarded(_) => {}
                    BodyFetchProgress::WaitingForShared => panic!("unexpected shared wait"),
                }
            }
            receiver.with_session_and_objects(|sess, obj, _| {
                fetch.finish(sess, obj).unwrap();
                Ok(())
            });
        }
    );
    sender.host().reauthenticate_caller().unwrap();
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
async fn sync_directory_and_files(
    client_link: &DeviceConnection,
    server_link: &DeviceConnection,
    receiver: &mut Node,
    sender: &mut Node,
    domain: AccessDomainId,
    expected_genesis: Option<protocol_types::DomainControlId>,
    directory: Option<ResourceRef>,
    extra_files: &[ResourceRef],
    entropy: &mut CounterEntropy,
) {
    try_sync_domain(
        client_link,
        server_link,
        receiver,
        sender,
        domain,
        expected_genesis,
        entropy,
    )
    .await
    .unwrap();

    let mut file_targets = extra_files.to_vec();
    if let Some(dir) = directory {
        sync_inventory_metadata(
            client_link,
            server_link,
            receiver,
            sender,
            ReplicaMetadataScope::Inventory {
                target: dir,
                kind: ResourceKind::Directory,
            },
            entropy,
        )
        .await;
        let listing = receiver.host().list_directory(dir).unwrap();
        for entry in listing.entries {
            if !entry.is_removed() && !file_targets.contains(&entry.target) {
                file_targets.push(entry.target);
            }
        }
    }

    for target in file_targets {
        sync_inventory_metadata(
            client_link,
            server_link,
            receiver,
            sender,
            ReplicaMetadataScope::Inventory {
                target,
                kind: ResourceKind::File,
            },
            entropy,
        )
        .await;
        sync_file_body(client_link, server_link, receiver, sender, target, entropy).await;
    }
}

async fn connect_pairing(
    enrollee: &Node,
    approver: &Node,
) -> (
    TransportConnection,
    TransportConnection,
    JoinHandle<()>,
    JoinHandle<()>,
) {
    let (out, inc) = tokio::join!(
        enrollee.endpoint.connect_pairing(approver.endpoint.addr()),
        approver.endpoint.accept(),
    );
    let (t_e, w_e) = out.unwrap();
    let (t_a, w_a) = inc.unwrap().unwrap();
    (t_e, t_a, tokio::spawn(w_e), tokio::spawn(w_a))
}

async fn connect_invitation(
    claimer: &Node,
    inviter: &Node,
) -> (
    TransportConnection,
    TransportConnection,
    JoinHandle<()>,
    JoinHandle<()>,
) {
    let (out, inc) = tokio::join!(
        claimer.endpoint.connect_invitation(inviter.endpoint.addr()),
        inviter.endpoint.accept(),
    );
    let (t_c, w_c) = out.unwrap();
    let (t_i, w_i) = inc.unwrap().unwrap();
    (t_c, t_i, tokio::spawn(w_c), tokio::spawn(w_i))
}

async fn run_pairing_handshake(
    enrollee: &mut Node,
    approver: &mut Node,
    ceremony: PairingCeremonyId,
    entropy_e: &mut CounterEntropy,
    entropy_a: &mut CounterEntropy,
) -> Result<
    (
        PairingEnrolleeConnection,
        PairingApproverConnection,
        JoinHandle<()>,
        JoinHandle<()>,
    ),
    TransportError,
> {
    let (t_e, t_a, w_e, w_a) = connect_pairing(enrollee, approver).await;
    let init = t_e.begin_pairing_enrollee(enrollee.session())?;
    let resp = t_a.accept_pairing_approver()?;

    let (res_e, res_a) = tokio::join!(
        async {
            let challenged = init.exchange_hello().await?;
            let proving = challenged.prove(enrollee.session())?;
            let verifying = proving.exchange_proof().await?;
            let (host_e, _) = enrollee.host().host_and_objects_mut();
            verifying.finish(host_e.session_mut().unwrap(), entropy_e)
        },
        async {
            let hello = resp.receive_hello().await?;
            let challenging = approver.try_with_session(|session, caller| {
                hello.challenge(session, caller, Some(ceremony), entropy_a)
            })?;
            let verifying = challenging.exchange_challenge().await?;
            let confirming = approver
                .try_with_session(|session, caller| verifying.verify(session, caller, entropy_a))?;
            confirming.finish().await
        }
    );

    match (res_e, res_a) {
        (Ok(conn_e), Ok((got_ceremony, conn_a))) => {
            assert_eq!(got_ceremony, ceremony);
            Ok((conn_e, conn_a, w_e, w_a))
        }
        (Err(err), Ok(_)) | (Ok(_), Err(err)) | (Err(err), Err(_)) => {
            w_e.await.unwrap();
            w_a.await.unwrap();
            Err(err)
        }
    }
}

async fn poll_pairing_once(
    conn_e: &PairingEnrolleeConnection,
    conn_a: &PairingApproverConnection,
    approver: &Node,
) -> PairingPollResponse {
    let (client_res, ()) = tokio::join!(conn_e.poll(BUDGET), async {
        let responder = conn_a.accept_poll().await.unwrap();
        let response = approver
            .session()
            .pairing_ceremony_poll_response(responder.ceremony())
            .unwrap();
        responder.respond(&response).await.unwrap();
    });
    client_res.unwrap()
}

async fn pair_device_and_approve(
    enrollee: &mut Node,
    approver: &mut Node,
    entropy: &mut CounterEntropy,
) -> Subject {
    let mut e_enr = CounterEntropy::new(u64::from(entropy.next_bytes()[0]) + 1000);
    let mut e_app = CounterEntropy::new(u64::from(entropy.next_bytes()[0]) + 2000);
    let ep_a = approver.endpoint.id();
    let offer = approver
        .host()
        .create_pairing_offer(PROFILE, ep_a, entropy)
        .unwrap();
    let ceremony = offer.ceremony;
    let ep_e = enrollee.endpoint.id();
    let status = enrollee
        .host()
        .begin_enrollee_pairing(&offer, ep_e, entropy)
        .unwrap();
    let subject = status.local_subject;

    let (conn_e, conn_a, w_e, w_a) =
        run_pairing_handshake(enrollee, approver, ceremony, &mut e_enr, &mut e_app)
            .await
            .unwrap();

    approver
        .host()
        .approve_pairing_ceremony(ceremony, entropy.next_nonce(), entropy)
        .unwrap();
    let poll_resp = poll_pairing_once(&conn_e, &conn_a, approver).await;
    drop((conn_e, conn_a));
    w_e.await.unwrap();
    w_a.await.unwrap();

    if matches!(poll_resp, PairingPollResponse::Enrolled { .. }) {
        let outcome = enrollee
            .host()
            .complete_enrollee_pairing_poll(poll_resp, entropy)
            .unwrap();
        assert_eq!(outcome, EnrolleePairingOutcome::Enrolled(subject));
    }
    subject
}

async fn run_invitation_claim_at(
    claimer: &mut Node,
    responder: &mut Node,
    invitation: InvitationId,
    now_unix_secs: u64,
    entropy_c: &mut CounterEntropy,
    entropy_i: &mut CounterEntropy,
) -> Result<InvitationClaimResponse, TransportError> {
    let (t_c, t_i, w_c, w_i) = connect_invitation(claimer, responder).await;
    let init = claimer.try_with_session(|session, caller| {
        t_c.begin_invitation_claim(session, caller, invitation, entropy_c)
    })?;
    let resp = t_i.accept_invitation_claim()?;

    let (res_c, res_i) = tokio::join!(
        async {
            let challenged = init.exchange_hello().await?;
            let proving =
                claimer.try_with_session(|session, caller| challenged.prove(session, caller))?;
            let claimed = proving.exchange_claim().await?;
            claimer.try_with_session(|session, caller| {
                claimed.finish(session, caller, IDENTITY_PROFILE, entropy_c)
            })
        },
        async {
            let hello = resp.receive_hello(BUDGET).await?;
            let challenging = responder.try_with_session(|session, caller| {
                hello.challenge(
                    session,
                    caller,
                    IDENTITY_PROFILE,
                    Some(invitation),
                    entropy_i,
                )
            })?;
            let verifying = challenging.exchange_challenge(BUDGET).await?;
            let nonce = entropy_i.next_nonce();
            let responding = responder.try_with_session(|session, caller| {
                verifying.verify_and_admit(
                    session,
                    caller,
                    IDENTITY_PROFILE,
                    nonce,
                    now_unix_secs,
                    entropy_i,
                )
            })?;
            responding.finish().await
        }
    );

    let result = match (res_c, res_i) {
        (Ok((response, conn_c)), Ok((got_inv, _, conn_i))) => {
            assert_eq!(got_inv, invitation);
            drop((conn_c, conn_i));
            Ok(response)
        }
        (Err(err), Ok((_, _, conn_i))) => {
            drop(conn_i);
            Err(err)
        }
        (Ok((_, conn_c)), Err(err)) => {
            drop(conn_c);
            Err(err)
        }
        (Err(err), Err(_)) => Err(err),
    };
    w_c.await.unwrap();
    w_i.await.unwrap();
    result
}

async fn run_invitation_claim(
    claimer: &mut Node,
    responder: &mut Node,
    invitation: InvitationId,
    entropy_c: &mut CounterEntropy,
    entropy_i: &mut CounterEntropy,
) -> Result<InvitationClaimResponse, TransportError> {
    run_invitation_claim_at(
        claimer, responder, invitation, 1_000_000, entropy_c, entropy_i,
    )
    .await
}

async fn submit_management_over_quic(
    client_link: &DeviceConnection,
    server_link: &DeviceConnection,
    submitter: &mut Node,
    host_node: &mut Node,
    scope: ControlScope,
    operation: OperationId,
    entropy: &mut CounterEntropy,
) -> (ManagementSubmitResponse, OutboxPhase) {
    let request = submitter
        .try_with_session(|session, caller| {
            session
                .prepare_outbox_submission(caller, operation, entropy)
                .map_err(|err| match err {
                    IntentError::Rule(rule) => TransportError::Rule(rule),
                    other => TransportError::Service(other),
                })
        })
        .unwrap()
        .expect("outbox entry prepared for submission");

    let mut entropy_server = CounterEntropy::new(u64::from(entropy.next_bytes()[0]) + 9000);
    let opening = client_link
        .begin_management_request(submitter.kernel(), scope, BUDGET)
        .unwrap();

    let (client_open, server_inc) = tokio::join!(opening.open(), server_link.accept_replica());
    let client = client_open.unwrap();
    let ReplicaIncoming::ManagementRequest(inc) = server_inc.unwrap() else {
        panic!("expected management request stream");
    };
    let server = inc.qualify(host_node.kernel()).unwrap();

    let (resp, ()) = tokio::join!(
        async { client.submit(submitter.kernel(), &request).await.unwrap() },
        async {
            let received = server.receive(host_node.kernel(), BUDGET).await.unwrap();
            let (responder, req) = received.split();
            let response = host_node
                .try_with_session(|session, caller| {
                    session
                        .receive_management_request(
                            caller,
                            responder.session(),
                            responder.observation(),
                            IDENTITY_PROFILE,
                            PROFILE,
                            req,
                            1_000_000,
                            &mut entropy_server,
                        )
                        .map_err(TransportError::Service)
                })
                .unwrap();
            responder
                .respond(host_node.kernel(), &response)
                .await
                .unwrap();
        }
    );

    let status = submitter
        .try_with_session(|session, caller| {
            session
                .apply_outbox_response(caller, operation, resp.clone(), entropy)
                .map_err(TransportError::Service)
        })
        .unwrap();
    (resp, status.phase)
}

#[tokio::test]
async fn zero_mnemonic_pairing_converges_space_across_enrollee_restart_and_refuses_wrong_secret() {
    deadline(async {
        let mut entropy = CounterEntropy::new(11);
        let mut a = Node::create_initialized("device-a", 1, &mut entropy).await;
        let mut b1 = Node::create_blank("device-b1-wrong", &mut entropy).await;
        let mut b2 = Node::create_blank("device-b2-good", &mut entropy).await;

        let space = SpaceId::from_bytes([0x42; 32]);
        let hello_ref = file_ref(space.default_domain(), 0x43);
        a.host()
            .create_space(
                op(1),
                space,
                PROFILE,
                EntryName::new("PrivateSpace").unwrap(),
                &mut entropy,
            )
            .unwrap();
        a.host()
            .create_file(
                import_id(1),
                hello_ref,
                PROFILE,
                b"hello from device A",
                &mut entropy,
            )
            .unwrap();
        a.host()
            .add_directory_entry(
                op(2),
                space.root_ref(),
                EntryName::new("hello.txt").unwrap(),
                hello_ref,
                &mut entropy,
            )
            .unwrap();

        let ep_a = a.endpoint.id();
        let offer = a
            .host()
            .create_pairing_offer(PROFILE, ep_a, &mut entropy)
            .unwrap();

        // PAIRING_ALPN rejects DeviceSession authentication.
        let (t_pair_e, t_pair_a, w_pe, w_pa) = connect_pairing(&b1, &a).await;
        let a_self = a.subject();
        let wrong_proto = try_begin_device_pair(t_pair_a, &mut a, a_self, &mut entropy);
        assert!(matches!(wrong_proto, Err(TransportError::WrongProtocol)));
        drop(t_pair_e);
        w_pe.await.unwrap();
        w_pa.await.unwrap();

        // Tampered CeremonySecret is rejected before networking; decoy ceremony also fails closed on wire.
        let wrong_offer = PairingOfferV1 {
            ceremony: offer.ceremony,
            secret: CeremonySecret::from_bytes([0xff; 32]),
            protocol_profile: offer.protocol_profile,
            identity_profile: offer.identity_profile,
            user: offer.user,
            approver: offer.approver,
            approver_endpoint: offer.approver_endpoint,
            signature: offer.signature,
        };
        let ep_b1 = b1.endpoint.id();
        assert!(matches!(
            b1.host()
                .begin_enrollee_pairing(&wrong_offer, ep_b1, &mut entropy),
            Err(ProductError::Intent(IntentError::Rule(
                RuleError::WrongScope
            )))
        ));
        let decoy_offer = a
            .host()
            .create_pairing_offer(PROFILE, ep_a, &mut entropy)
            .unwrap();
        b1.host()
            .begin_enrollee_pairing(&decoy_offer, ep_b1, &mut entropy)
            .unwrap();
        let mut e_enr = CounterEntropy::new(201);
        let mut e_app = CounterEntropy::new(202);
        let failed =
            run_pairing_handshake(&mut b1, &mut a, offer.ceremony, &mut e_enr, &mut e_app).await;
        assert!(failed.is_err());
        assert!(
            !a.host()
                .approver_pairing_status(offer.ceremony)
                .unwrap()
                .verified
        );

        // Legitimate enrollee verifies approver, then survives a hard restart mid-ceremony.
        let ep_b2 = b2.endpoint.id();
        let b2_status = b2
            .host()
            .begin_enrollee_pairing(&offer, ep_b2, &mut entropy)
            .unwrap();
        let initial_subject = b2_status.local_subject;
        assert_eq!(b2_status.phase, EnrolleePairingPhase::Initialized);

        let (conn_e, conn_a, w_e, w_a) =
            run_pairing_handshake(&mut b2, &mut a, offer.ceremony, &mut e_enr, &mut e_app)
                .await
                .unwrap();
        assert_eq!(
            b2.host().enrollee_pairing_status().unwrap().unwrap().phase,
            EnrolleePairingPhase::ApproverVerified
        );
        let approver_status = a.host().approver_pairing_status(offer.ceremony).unwrap();
        assert!(approver_status.verified);
        assert_eq!(approver_status.candidate, Some(initial_subject));
        drop((conn_e, conn_a));
        w_e.await.unwrap();
        w_a.await.unwrap();

        let restarted_status = b2.restart_enrollee(&mut entropy);
        assert_eq!(
            restarted_status.phase,
            EnrolleePairingPhase::ApproverVerified
        );
        assert_eq!(restarted_status.local_subject, initial_subject);
        assert_eq!(restarted_status.ceremony, offer.ceremony);

        // Reconnect and poll before approval -> PendingApproval, zero replication grants.
        let (conn_e, conn_a, w_e, w_a) =
            run_pairing_handshake(&mut b2, &mut a, offer.ceremony, &mut e_enr, &mut e_app)
                .await
                .unwrap();
        let pending_resp = poll_pairing_once(&conn_e, &conn_a, &a).await;
        assert_eq!(pending_resp, PairingPollResponse::PendingApproval);
        let pending_outcome = b2
            .host()
            .complete_enrollee_pairing_poll(pending_resp, &mut entropy)
            .unwrap();
        assert_eq!(pending_outcome, EnrolleePairingOutcome::PendingApproval);

        // Approver explicitly approves, enrollee polls -> Enrolled, syncs Space and reads file.
        a.host()
            .approve_pairing_ceremony(offer.ceremony, entropy.next_nonce(), &mut entropy)
            .unwrap();
        let enrolled_resp = poll_pairing_once(&conn_e, &conn_a, &a).await;
        drop((conn_e, conn_a));
        w_e.await.unwrap();
        w_a.await.unwrap();
        assert!(matches!(
            enrolled_resp,
            PairingPollResponse::Enrolled { .. }
        ));

        let outcome = b2
            .host()
            .complete_enrollee_pairing_poll(enrolled_resp, &mut entropy)
            .unwrap();
        assert_eq!(outcome, EnrolleePairingOutcome::Enrolled(initial_subject));
        assert_eq!(b2.subject(), initial_subject);

        let space_genesis = a
            .kernel()
            .authority(space.default_domain())
            .unwrap()
            .domain_index_binding()
            .genesis;
        let (link_b2, link_a, w_b2, w_la) = connect_devices(&mut b2, &mut a, &mut entropy)
            .await
            .unwrap();
        sync_directory_and_files(
            &link_b2,
            &link_a,
            &mut b2,
            &mut a,
            space.default_domain(),
            Some(space_genesis),
            Some(space.root_ref()),
            &[],
            &mut entropy,
        )
        .await;
        close_devices(link_b2, link_a, w_b2, w_la).await;

        assert_eq!(
            b2.host().read_file(hello_ref).unwrap().bytes,
            b"hello from device A"
        );
        let listing = b2.host().list_directory(space.root_ref()).unwrap();
        assert!(
            listing
                .entries
                .iter()
                .any(|entry| entry.target == hello_ref && !entry.is_removed())
        );

        // Lock/restart after enrollment preserves unlocked device key and offline Space reads.
        b2.restart_unlocked(initial_subject, &mut entropy);
        assert_eq!(
            b2.host().read_file(hello_ref).unwrap().bytes,
            b"hello from device A"
        );
    })
    .await;
}

#[tokio::test]
async fn non_host_pairing_rebases_stale_outbox_and_fails_closed_when_approver_retired() {
    deadline(async {
        let mut entropy = CounterEntropy::new(33);
        let mut a = Node::create_initialized("host-a", 10, &mut entropy).await;
        let mut b = Node::create_blank("approver-b", &mut entropy).await;
        let mut c = Node::create_blank("enrollee-c", &mut entropy).await;
        let mut d = Node::create_blank("aux-d", &mut entropy).await;

        let space = SpaceId::from_bytes([0x55; 32]);
        let hello_ref = file_ref(space.default_domain(), 0x56);
        a.host()
            .create_space(
                op(1),
                space,
                PROFILE,
                EntryName::new("Team").unwrap(),
                &mut entropy,
            )
            .unwrap();
        a.host()
            .create_file(
                import_id(1),
                hello_ref,
                PROFILE,
                b"shared before B and C",
                &mut entropy,
            )
            .unwrap();
        a.host()
            .add_directory_entry(
                op(2),
                space.root_ref(),
                EntryName::new("hello.txt").unwrap(),
                hello_ref,
                &mut entropy,
            )
            .unwrap();

        let space_genesis = a
            .kernel()
            .authority(space.default_domain())
            .unwrap()
            .domain_index_binding()
            .genesis;
        let b_subject = pair_device_and_approve(&mut b, &mut a, &mut entropy).await;
        let (link_b, link_a, w_b, w_a) =
            connect_devices(&mut b, &mut a, &mut entropy).await.unwrap();
        sync_directory_and_files(
            &link_b,
            &link_a,
            &mut b,
            &mut a,
            space.default_domain(),
            Some(space_genesis),
            Some(space.root_ref()),
            &[],
            &mut entropy,
        )
        .await;
        close_devices(link_b, link_a, w_b, w_a).await;

        // Non-host B issues offer_c and approves C -> queued in B's outbox.
        let ep_b = b.endpoint.id();
        let offer_c = b
            .host()
            .create_pairing_offer(PROFILE, ep_b, &mut entropy)
            .unwrap();
        let ceremony_c = offer_c.ceremony;
        let op_c = OperationId::for_pairing_enrollment(ceremony_c);
        let ep_c = c.endpoint.id();
        let c_subject = c
            .host()
            .begin_enrollee_pairing(&offer_c, ep_c, &mut entropy)
            .unwrap()
            .local_subject;

        let mut e_enr = CounterEntropy::new(301);
        let mut e_app = CounterEntropy::new(302);
        let (conn_c, conn_b, w_c, w_b) =
            run_pairing_handshake(&mut c, &mut b, ceremony_c, &mut e_enr, &mut e_app)
                .await
                .unwrap();

        b.host()
            .approve_pairing_ceremony(ceremony_c, entropy.next_nonce(), &mut entropy)
            .unwrap();
        assert_eq!(
            b.host().outbox_status(op_c).unwrap().phase,
            OutboxPhase::Prepared
        );

        let pending_host = poll_pairing_once(&conn_c, &conn_b, &b).await;
        let a_subject = a.subject();
        assert_eq!(
            pending_host,
            PairingPollResponse::PendingManagementHost { host: a_subject }
        );
        assert_eq!(
            c.host()
                .complete_enrollee_pairing_poll(pending_host, &mut entropy)
                .unwrap(),
            EnrolleePairingOutcome::PendingManagementHost { host: a_subject }
        );

        // Host A concurrently advances UserControl by enrolling device D -> B's outbox is stale.
        let _d_subject = pair_device_and_approve(&mut d, &mut a, &mut entropy).await;

        let (link_b, link_a, w_b2, w_a2) =
            connect_devices(&mut b, &mut a, &mut entropy).await.unwrap();
        let user_scope = ControlScope::User(a_subject.user);
        let (resp1, phase1) = submit_management_over_quic(
            &link_b,
            &link_a,
            &mut b,
            &mut a,
            user_scope,
            op_c,
            &mut entropy,
        )
        .await;
        assert!(matches!(resp1, ManagementSubmitResponse::StaleUser { .. }));
        assert_eq!(phase1, OutboxPhase::NeedsResync);

        // B syncs UserControl from A, closes the invalidated DeviceSession, reconciles & rebases outbox,
        // reconnects cleanly, and resubmits -> AcceptedUser!
        sync_user_control(&link_b, &link_a, &mut b, &a, &mut entropy)
            .await
            .unwrap();
        close_devices(link_b, link_a, w_b2, w_a2).await;
        b.try_with_session(|s, _| {
            s.reconcile_outbox(&mut entropy)
                .map_err(TransportError::Service)
        })
        .unwrap();
        let (link_b, link_a, w_b3, w_a3) =
            connect_devices(&mut b, &mut a, &mut entropy).await.unwrap();
        let (resp2, phase2) = submit_management_over_quic(
            &link_b,
            &link_a,
            &mut b,
            &mut a,
            user_scope,
            op_c,
            &mut entropy,
        )
        .await;
        assert!(matches!(resp2, ManagementSubmitResponse::AcceptedUser(_)));
        assert_eq!(phase2, OutboxPhase::Completed);
        close_devices(link_b, link_a, w_b3, w_a3).await;

        // C polls B -> receives Enrolled { controls }, adopts local device, connects to A and reads file.
        let enrolled_resp = poll_pairing_once(&conn_c, &conn_b, &b).await;
        drop((conn_c, conn_b));
        w_c.await.unwrap();
        w_b.await.unwrap();
        assert_eq!(
            c.host()
                .complete_enrollee_pairing_poll(enrolled_resp, &mut entropy)
                .unwrap(),
            EnrolleePairingOutcome::Enrolled(c_subject)
        );

        let (link_c, link_a, w_c2, w_a3) =
            connect_devices(&mut c, &mut a, &mut entropy).await.unwrap();
        sync_directory_and_files(
            &link_c,
            &link_a,
            &mut c,
            &mut a,
            space.default_domain(),
            Some(space_genesis),
            Some(space.root_ref()),
            &[],
            &mut entropy,
        )
        .await;
        close_devices(link_c, link_a, w_c2, w_a3).await;
        assert_eq!(
            c.host().read_file(hello_ref).unwrap().bytes,
            b"shared before B and C"
        );

        // B queues another outbox op; A retires B -> QUIC rejects retired B AND outbox fails closed.
        let op_retire_c = OperationId::from_bytes([0x91; 32]);
        let queued = b
            .host()
            .retire_device(
                op_retire_c,
                PROFILE,
                c_subject.device,
                entropy.next_nonce(),
                &mut entropy,
            )
            .unwrap();
        assert!(matches!(queued, OutboxExecution::Queued(_)));

        let op_retire_b = OperationId::from_bytes([0x92; 32]);
        let executed = a
            .host()
            .retire_device(
                op_retire_b,
                PROFILE,
                b_subject.device,
                entropy.next_nonce(),
                &mut entropy,
            )
            .unwrap();
        assert!(matches!(executed, OutboxExecution::Executed(_)));

        let rejected_link = connect_devices(&mut b, &mut a, &mut entropy).await;
        assert!(matches!(
            rejected_link,
            Err(TransportError::Rule(RuleError::DeviceRetired))
        ));

        let head_a = a
            .kernel()
            .identity(a_subject.user)
            .unwrap()
            .current_control()
            .unwrap();
        let Some(ControlEvidence::UserControl(retire_record)) = a
            .session()
            .local_control_evidence(ControlEvidenceKey::User(a_subject.user, head_a))
            .unwrap()
        else {
            panic!("expected user retirement record on host A");
        };
        b.try_with_session(|s, _| {
            s.apply_control(ControlTransition::ObserveUser(retire_record), &mut entropy)
                .map_err(TransportError::Service)?;
            s.reconcile_outbox(&mut entropy)
                .map_err(TransportError::Service)
        })
        .unwrap();

        let failed_status = b
            .session()
            .outbox_entry_status(op_retire_c)
            .unwrap()
            .expect("retired device retains outbox failure record");
        assert_eq!(failed_status.phase, OutboxPhase::FailedClosed);
        assert!(matches!(
            b.host().outbox_status(op_retire_c),
            Err(ProductError::Host(peer_workflows::HostError::Locked))
        ));
        assert!(b.host().reauthenticate_caller().is_err());
    })
    .await;
}

#[tokio::test]
async fn space_invitations_enforce_single_use_revocation_history_boundary_and_manager_outbox() {
    deadline(async {
        let mut entropy = CounterEntropy::new(77);
        let mut alice = Node::create_initialized("alice", 20, &mut entropy).await;
        let mut bob = Node::create_initialized("bob", 21, &mut entropy).await;
        let mut carol = Node::create_initialized("carol", 22, &mut entropy).await;
        let mut mallory = Node::create_initialized("mallory", 23, &mut entropy).await;

        // INVITATION_ALPN rejects DeviceSession authentication.
        let (t_inv_m, t_inv_a, w_im, w_ia) = connect_invitation(&mallory, &alice).await;
        let alice_subj = alice.subject();
        let wrong_proto = try_begin_device_pair(t_inv_a, &mut alice, alice_subj, &mut entropy);
        assert!(matches!(wrong_proto, Err(TransportError::WrongProtocol)));
        drop(t_inv_m);
        w_im.await.unwrap();
        w_ia.await.unwrap();

        let space = SpaceId::from_bytes([0x66; 32]);
        let phase1_ref = file_ref(space.default_domain(), 0x67);
        alice
            .host()
            .create_space(
                op(1),
                space,
                PROFILE,
                EntryName::new("SharedSpace").unwrap(),
                &mut entropy,
            )
            .unwrap();
        alice
            .host()
            .create_file(
                import_id(1),
                phase1_ref,
                PROFILE,
                b"phase 1 secret",
                &mut entropy,
            )
            .unwrap();
        alice
            .host()
            .add_directory_entry(
                op(2),
                space.root_ref(),
                EntryName::new("phase1.txt").unwrap(),
                phase1_ref,
                &mut entropy,
            )
            .unwrap();

        let ep_alice = alice.endpoint.id();
        let inv_bob = alice
            .host()
            .create_space_invitation(
                PROFILE,
                space,
                Role::Editor,
                true,
                replica_kernel::GrantAudience::Open { max_uses: Some(1) },
                None,
                ep_alice,
                &mut entropy,
            )
            .unwrap();
        bob.host()
            .import_invitation(
                &inv_bob,
                vec![(ep_alice, Vec::new())],
                Some("SharedSpace".into()),
                IDENTITY_PROFILE,
                &mut entropy,
            )
            .unwrap();

        let mut e_c = CounterEntropy::new(501);
        let mut e_i = CounterEntropy::new(502);
        let phase_before_bob = alice
            .kernel()
            .authority(space.default_domain())
            .unwrap()
            .qualified_phase()
            .unwrap();
        let bob_claim = run_invitation_claim(
            &mut bob,
            &mut alice,
            inv_bob.invitation_id(),
            &mut e_c,
            &mut e_i,
        )
        .await
        .unwrap();
        assert!(matches!(
            bob_claim,
            InvitationClaimResponse::Admitted { .. }
        ));
        // O(1) PhaseAccessGrant: phase did NOT rotate on member admission!
        assert_eq!(
            alice
                .kernel()
                .authority(space.default_domain())
                .unwrap()
                .qualified_phase()
                .unwrap(),
            phase_before_bob
        );
        assert_eq!(
            bob.host()
                .claimer_invitation_status(inv_bob.invitation_id())
                .unwrap()
                .phase,
            ClaimerInvitationPhase::Admitted
        );

        // Single-use enforcement: Mallory cannot replay Bob's consumed invitation.
        mallory
            .host()
            .import_invitation(&inv_bob, Vec::new(), None, IDENTITY_PROFILE, &mut entropy)
            .unwrap();
        let mallory_replay = run_invitation_claim(
            &mut mallory,
            &mut alice,
            inv_bob.invitation_id(),
            &mut e_c,
            &mut e_i,
        )
        .await
        .unwrap();
        assert_eq!(mallory_replay, InvitationClaimResponse::Rejected);

        // Revoked invitation cannot be claimed either.
        let inv_revoked = alice
            .host()
            .create_space_invitation(
                PROFILE,
                space,
                Role::Viewer,
                true,
                replica_kernel::GrantAudience::Open { max_uses: Some(1) },
                None,
                ep_alice,
                &mut entropy,
            )
            .unwrap();
        alice
            .host()
            .revoke_domain_grant(
                space.default_domain(),
                inv_revoked.invitation_id(),
                entropy.next_nonce(),
                &mut entropy,
            )
            .unwrap();
        mallory
            .host()
            .import_invitation(
                &inv_revoked,
                Vec::new(),
                None,
                IDENTITY_PROFILE,
                &mut entropy,
            )
            .unwrap();
        let revoked_resp = run_invitation_claim(
            &mut mallory,
            &mut alice,
            inv_revoked.invitation_id(),
            &mut e_c,
            &mut e_i,
        )
        .await
        .unwrap();
        assert_eq!(revoked_resp, InvitationClaimResponse::Rejected);

        // Bob syncs Space (with include_history: true), reads phase1.txt, writes bob.txt; Alice reads bob.txt.
        let (link_b, link_a, w_b, w_a) = connect_devices(&mut bob, &mut alice, &mut entropy)
            .await
            .unwrap();
        sync_directory_and_files(
            &link_b,
            &link_a,
            &mut bob,
            &mut alice,
            space.default_domain(),
            inv_bob.grant.admit_member().map(|a| a.domain_genesis),
            Some(space.root_ref()),
            &[],
            &mut entropy,
        )
        .await;
        assert_eq!(
            bob.host().read_file(phase1_ref).unwrap().bytes,
            b"phase 1 secret"
        );

        let bob_ref = file_ref(space.default_domain(), 0x68);
        bob.host()
            .create_file(
                import_id(2),
                bob_ref,
                PROFILE,
                b"written by bob",
                &mut entropy,
            )
            .unwrap();
        bob.host()
            .add_directory_entry(
                op(3),
                space.root_ref(),
                EntryName::new("bob.txt").unwrap(),
                bob_ref,
                &mut entropy,
            )
            .unwrap();

        sync_directory_and_files(
            &link_a,
            &link_b,
            &mut alice,
            &mut bob,
            space.default_domain(),
            None,
            Some(space.root_ref()),
            &[],
            &mut entropy,
        )
        .await;
        assert_eq!(
            alice.host().read_file(bob_ref).unwrap().bytes,
            b"written by bob"
        );

        // Isolated D_collab: Alice creates domain, promotes Bob to Manager, Bob invites Carol (include_history: false).
        let d_collab = AccessDomainId::from_bytes([0x77; 32]);
        alice
            .host()
            .create_domain(op(10), d_collab, PROFILE, &mut entropy)
            .unwrap();
        let phase1_control = alice
            .kernel()
            .authority(d_collab)
            .unwrap()
            .current_control()
            .unwrap();

        let promoted = alice
            .host()
            .propose_domain_member(
                op(11),
                d_collab,
                PROFILE,
                bob.subject().user,
                Some(Role::Manager {
                    editors: true,
                    viewers: true,
                }),
                true,
                entropy.next_nonce(),
                &mut entropy,
            )
            .unwrap();
        assert!(matches!(promoted, OutboxExecution::Executed(_)));

        let d_collab_genesis = alice
            .kernel()
            .authority(d_collab)
            .unwrap()
            .domain_index_binding()
            .genesis;
        try_sync_domain(
            &link_b,
            &link_a,
            &mut bob,
            &alice,
            d_collab,
            Some(d_collab_genesis),
            &mut entropy,
        )
        .await
        .unwrap();

        let ep_bob = bob.endpoint.id();
        let carol_user = carol.subject().user;
        let inv_carol = bob
            .host()
            .create_domain_invitation(
                PROFILE,
                d_collab,
                Role::Viewer,
                false,
                replica_kernel::GrantAudience::Targeted(carol_user),
                None,
                ep_bob,
                &mut entropy,
            )
            .unwrap();
        carol
            .host()
            .import_invitation(&inv_carol, Vec::new(), None, IDENTITY_PROFILE, &mut entropy)
            .unwrap();

        let carol_claim = run_invitation_claim(
            &mut carol,
            &mut bob,
            inv_carol.invitation_id(),
            &mut e_c,
            &mut e_i,
        )
        .await
        .unwrap();
        assert!(matches!(
            carol_claim,
            InvitationClaimResponse::PendingManagementHost { host, .. } if host == alice_subj
        ));
        assert_eq!(
            carol
                .host()
                .claimer_invitation_status(inv_carol.invitation_id())
                .unwrap()
                .phase,
            ClaimerInvitationPhase::PendingManagementHost
        );

        // Non-host Manager Bob submits admission request to Owner/Host Alice over ManagementRequest.
        let op_carol = OperationId::for_grant_admission(inv_carol.invitation_id(), carol_user);
        let (mgmt_resp, outbox_phase) = submit_management_over_quic(
            &link_b,
            &link_a,
            &mut bob,
            &mut alice,
            ControlScope::Domain(d_collab),
            op_carol,
            &mut entropy,
        )
        .await;
        assert!(matches!(
            mgmt_resp,
            ManagementSubmitResponse::AcceptedDomain(_)
        ));
        assert_eq!(outbox_phase, OutboxPhase::Completed);

        // Alice writes after_carol.txt in D_collab's new phase.
        let after_carol_ref = file_ref(d_collab, 0x78);
        alice
            .host()
            .create_file(
                import_id(3),
                after_carol_ref,
                PROFILE,
                b"after carol",
                &mut entropy,
            )
            .unwrap();

        // Carol converges D_collab from Bob first (learning Alice's identity via DomainUserControl),
        // then connects directly to Alice to fetch after_carol.txt.
        let (link_c_b, link_b_c, w_cb, w_bc) = connect_devices(&mut carol, &mut bob, &mut entropy)
            .await
            .unwrap();
        try_sync_domain(
            &link_c_b,
            &link_b_c,
            &mut carol,
            &bob,
            d_collab,
            inv_carol.grant.admit_member().map(|a| a.domain_genesis),
            &mut entropy,
        )
        .await
        .unwrap();
        close_devices(link_c_b, link_b_c, w_cb, w_bc).await;
        close_devices(link_b, link_a, w_b, w_a).await;

        let (link_c_a, link_a_c, w_ca, w_ac) =
            connect_devices(&mut carol, &mut alice, &mut entropy)
                .await
                .unwrap();
        sync_directory_and_files(
            &link_c_a,
            &link_a_c,
            &mut carol,
            &mut alice,
            d_collab,
            None,
            None,
            &[after_carol_ref],
            &mut entropy,
        )
        .await;
        assert_eq!(
            carol.host().read_file(after_carol_ref).unwrap().bytes,
            b"after carol"
        );

        // History boundary & Space isolation: Carol has zero Phase 1 material for D_collab and no Space access.
        let phase1_err = carol.try_with_session(|sess, caller| {
            sess.kernel()?
                .phase_material_evidence_at(caller, d_collab, phase1_control)
                .map(|_| ())
                .map_err(TransportError::Rule)
        });
        assert!(matches!(
            phase1_err,
            Err(TransportError::Rule(RuleError::NotAuthorized))
        ));

        let space_sync = try_sync_domain(
            &link_c_a,
            &link_a_c,
            &mut carol,
            &alice,
            space.default_domain(),
            inv_bob.grant.admit_member().map(|a| a.domain_genesis),
            &mut entropy,
        )
        .await;
        assert!(space_sync.is_err());
        assert!(carol.kernel().authority(space.default_domain()).is_err());
        close_devices(link_c_a, link_a_c, w_ca, w_ac).await;
    })
    .await;
}

#[tokio::test]
async fn delegated_signed_grant_expiry_open_cap_and_owner_redemption_without_inviter_state() {
    deadline(async {
        let mut entropy = CounterEntropy::new(177);
        let mut alice = Node::create_initialized("alice_del", 30, &mut entropy).await;
        let mut bob = Node::create_initialized("bob_del", 31, &mut entropy).await;
        let mut carol = Node::create_initialized("carol_del", 32, &mut entropy).await;
        let mut dave = Node::create_initialized("dave_del", 33, &mut entropy).await;

        let space = SpaceId::from_bytes([0x88; 32]);
        let domain = space.default_domain();
        alice
            .host()
            .create_space(
                op(1),
                space,
                PROFILE,
                EntryName::new("Team").unwrap(),
                &mut entropy,
            )
            .unwrap();
        let space_genesis = alice
            .kernel()
            .authority(domain)
            .unwrap()
            .domain_index_binding()
            .genesis;

        // Alice admits Bob as Manager.
        let ep_alice = alice.endpoint.id();
        let inv_bob = alice
            .host()
            .create_space_invitation(
                PROFILE,
                space,
                Role::Manager {
                    editors: true,
                    viewers: true,
                },
                true,
                replica_kernel::GrantAudience::Targeted(bob.subject().user),
                None,
                ep_alice,
                &mut entropy,
            )
            .unwrap();
        bob.host()
            .import_invitation(&inv_bob, Vec::new(), None, IDENTITY_PROFILE, &mut entropy)
            .unwrap();
        let mut e_setup_c = CounterEntropy::new(601);
        let mut e_setup_a = CounterEntropy::new(602);
        let bob_resp = run_invitation_claim(
            &mut bob,
            &mut alice,
            inv_bob.invitation_id(),
            &mut e_setup_c,
            &mut e_setup_a,
        )
        .await
        .unwrap();
        assert!(matches!(bob_resp, InvitationClaimResponse::Admitted { .. }));
        let (link_b, link_a, w_b, w_a) = connect_devices(&mut bob, &mut alice, &mut entropy)
            .await
            .unwrap();
        try_sync_domain(
            &link_b,
            &link_a,
            &mut bob,
            &alice,
            domain,
            Some(space_genesis),
            &mut entropy,
        )
        .await
        .unwrap();
        close_devices(link_b, link_a, w_b, w_a).await;

        // Bob issues an Open grant (max_uses=1, expires at 2000).
        let bob_ep = bob.endpoint.id();
        let open_inv = bob
            .host()
            .create_space_invitation(
                PROFILE,
                space,
                Role::Editor,
                true,
                replica_kernel::GrantAudience::Open { max_uses: Some(1) },
                Some(2_000),
                bob_ep,
                &mut entropy,
            )
            .unwrap();

        // Expired attempt (now = 2_001) at Alice fails closed!
        carol
            .host()
            .import_invitation(&open_inv, Vec::new(), None, IDENTITY_PROFILE, &mut entropy)
            .unwrap();
        let mut e_c = CounterEntropy::new(701);
        let mut e_a = CounterEntropy::new(702);
        let expired_resp = run_invitation_claim_at(
            &mut carol,
            &mut alice,
            open_inv.invitation_id(),
            2_001,
            &mut e_c,
            &mut e_a,
        )
        .await
        .unwrap();
        assert_eq!(expired_resp, InvitationClaimResponse::Rejected);

        // Before expiry (now = 1_500): Owner Alice redeems Bob's grant WITHOUT holding Bob's secret
        // or StoredInviterInvitation, via O(1) PhaseAccessGrant (phase unchanged!).
        let phase_before = alice
            .kernel()
            .authority(domain)
            .unwrap()
            .qualified_phase()
            .unwrap();
        let carol_resp = run_invitation_claim_at(
            &mut carol,
            &mut alice,
            open_inv.invitation_id(),
            1_500,
            &mut e_c,
            &mut e_a,
        )
        .await
        .unwrap();
        assert!(matches!(
            carol_resp,
            InvitationClaimResponse::Admitted { .. }
        ));
        assert_eq!(
            alice
                .kernel()
                .authority(domain)
                .unwrap()
                .qualified_phase()
                .unwrap(),
            phase_before
        );

        // Carol idempotent retry still returns Admitted; Dave (2nd user) is Rejected (max_uses=1).
        let carol_retry = run_invitation_claim_at(
            &mut carol,
            &mut alice,
            open_inv.invitation_id(),
            1_500,
            &mut e_c,
            &mut e_a,
        )
        .await
        .unwrap();
        assert!(matches!(
            carol_retry,
            InvitationClaimResponse::Admitted { .. }
        ));

        dave.host()
            .import_invitation(&open_inv, Vec::new(), None, IDENTITY_PROFILE, &mut entropy)
            .unwrap();
        let dave_resp = run_invitation_claim_at(
            &mut dave,
            &mut alice,
            open_inv.invitation_id(),
            1_500,
            &mut e_c,
            &mut e_a,
        )
        .await
        .unwrap();
        assert_eq!(dave_resp, InvitationClaimResponse::Rejected);

        let grants = alice.host().list_domain_grants(domain, 1_500).unwrap();
        assert_eq!(grants.len(), 2);
        let open_grant = grants
            .iter()
            .find(|g| g.grant_id == open_inv.invitation_id())
            .expect("open grant recorded on domain authority");
        assert_eq!(open_grant.uses, 1);
        assert!(open_grant.exhausted);
        assert!(!open_grant.revoked);
    })
    .await;
}
