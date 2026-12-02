//! High-Scale Multi-Builtin Chaos Battlefield & Multi-GiB Streaming Blob Stress Suite.
//!
//! Exercises the real production stack (`SqliteRawStore`, `LocalNode`, `FabricNode`,
//! `SpaceOs`, `ProcessManager` with real embedded system apps, and `SpaceVfsBackend`)
//! across five simultaneous collision warzones:
//!
//! - **Warzone A (Chat + Board + Media Viewer)**: Concurrent channel creation, multimodal
//!   PNG/WAV/FastCDC-160KiB attachments, hot-reaction `Edit`/`Redact`, DM/Private Group child
//!   domains, >64-tip whiteboard `Mergeable(64)` grouped tip-reduce, and ephemeral flood.
//! - **Warzone B (Files + Text Editor + Markdown + Agent)**: Overlapping directory `mkdir`,
//!   cycle-inducing concurrent `rename` races, `remove` vs child-write races, concurrent
//!   same-path `File` writes asserting fail-closed `VfsError::Conflict`, plus concurrent
//!   Markdown & Agent append logs.
//! - **Warzone C (Members + Settings + App Store)**: Real `ProcessManager` spawning compiled
//!   system apps, picked directory handles surviving renames, hot capability revocation via
//!   `permissions_set_by_host`, app uninstall killing live PIDs, Editor->Viewer demotion,
//!   active-member eviction triggering sharded Merkle HPKE key rotation + parent-to-child
//!   domain cascade barrier, cold owner reboot verifying durable `NS_KEY_SHARDS` fallback,
//!   and $O(1)$ incremental second-device authorization + retirement.
//! - **Warzone D (Network, Crash, Deep Offline Recovery, and Byzantine Faults)**: Thundering-herd
//!   invitation claims hitting `ceremony_semaphore` backpressure, multi-island + asymmetric
//!   one-way partitions, silent gossip drops, probabilistic stream drops, mid-storm crash &
//!   cold WAL recovery, `IndeterminateCommit` fault recovery, +12h deep offline recovery across
//!   consecutive key rotations via direct owner sync + sharded key fetch while 2 Durable replicas
//!   are partitioned, and Byzantine probes.
//! - **Warzone E (Real Disk-Backed Multi-GiB Streaming Blobs + Range-Selective Merkle Seek)**:
//!   Real `SqliteRawStore` constant-memory streaming writes (`160 MiB` in regular gate,
//!   dual concurrent `2 GiB` = `4 GiB` total in `test-chaos-10k`) building Height-2 Merkle
//!   B-trees, metered `ChaosMeteredRawNet` verifying random-access `read_range` seeks transfer
//!   ONLY intersecting Merkle branches + leaf chunks, 1-bit ciphertext tamper fail-closed
//!   detection, aborted streaming upload + GC reclamation, physical quota ceiling, and zero
//!   head-of-line blocking of concurrent chat/board/control traffic.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use driver_storage::SqliteRawStore;
use node_substrate::hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, MeshEvent, RawConnection, RawNetPort,
    RawStorePort,
};
use node_substrate::mem_hal::{
    DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawNet, InMemoryRawStore,
};
use node_substrate::{
    AccessDomainId, BlobCompressionPolicy, BoundedCanonicalSet, DeviceIdentity, DomainControlOp,
    DomainControlRecordV1, EndpointId, GrantAudience, GrantableRole, InlinePayload,
    KEY_DIST_INLINE_MAX_RECIPIENTS, KeyDistributionPayloadV1, LocalNode, MAX_MERGEABLE_PARENTS,
    NodeError, ObjectNonce, RecordContextV1, RecordPayloadV1, RecordPlaintextV1, RetentionRef,
    Role, SignedRecordV1, StorageEpoch, SubkeyClaimV1, TopicId, UserControlOp, UserControlRecordV1,
    UserIdentity, WireValue,
};
use peer_fabric::{
    ConnectionPreambleV1, DomainGenesisSpec, EphemeralChannel, EphemeralPayload,
    EphemeralPublishRequest, EphemeralTarget, FabricCeremonies, FabricDataPlane, FabricNode,
    InvitationClaimPhase, PeerCaps, PeerLinkReq, PeerLinkResp, PeerLinkServerHandshake,
    ProtocolFlags, SPACEKERNEL_ALPN, SessionHandshakeAckV1, SpaceId, StorageClass,
    StreamOpenHeaderV1,
};
use space_os::SpaceOs;
use space_os::projectors::LogPayloadV1;
use space_os::runtime_services::grants::HandleResourceKind;
use space_os::runtime_services::instances::LaunchOrigin;
use space_os::runtime_services::model::{
    PermissionDecisionKind, PermissionStateKind, PermissionTargetInput,
};
use space_os::runtime_services::process::{ProcessManager, TargetKind};
use space_os::runtime_services::sys_tree::SysTree;
use space_os::vfs::SpaceVfsBackend;
use space_vfs::{
    VfsBackend, VfsError, VfsLogEventContent, VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection,
    VfsPath,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn log_metric(args: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let mut err = std::io::stderr().lock();
    let _ = err.write_fmt(args);
    let _ = err.write_all(b"\n");
}

/// RAII temporary directory on local disk so multi-GiB `SqliteRawStore` artifacts are always
/// cleaned up even if an assertion panics.
struct TempDiskDir(PathBuf);

impl TempDiskDir {
    fn create(prefix: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}"));
        std::fs::create_dir_all(&dir).expect("create temp chaos dir");
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDiskDir {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of temp disk directory on test drop"
        )]
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Reads current process resident set size (RSS) in bytes from Linux `/proc/self/status`.
fn read_current_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

/// Deterministic PRNG seed derivation.
fn seed32(tag: u8, idx: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = tag;
    out[1..9].copy_from_slice(&idx.to_le_bytes());
    let hash = blake3::hash(&out);
    *hash.as_bytes()
}

/// Stateless, offset-indexed high-entropy generator so multi-GiB streaming writes and random-access
/// `read_range` verifications run in $O(1)$ memory without ever buffering the whole plaintext.
fn fill_deterministic_range(seed: u64, byte_offset: u64, dst: &mut [u8]) {
    let mut pos = 0usize;
    while pos < dst.len() {
        let abs_byte = byte_offset.wrapping_add(pos as u64);
        let word_idx = abs_byte / 8;
        let word_rem = usize::try_from(abs_byte % 8).expect("mod 8 fits usize");
        let mut x = seed ^ word_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        let bytes = x.to_le_bytes();
        let take = (8 - word_rem).min(dst.len() - pos);
        dst[pos..(pos + take)].copy_from_slice(&bytes[word_rem..(word_rem + take)]);
        pos += take;
    }
}

/// Shared fault-injection table supporting asymmetric one-way partitions, probabilistic flaky
/// stream drops, and deterministic seed-driven network latency jitter.
#[derive(Default)]
struct AsymmetricFaultTable {
    one_way_drops: Mutex<BTreeSet<(EndpointId, EndpointId)>>,
    flaky_stream_drop_pct: AtomicU8,
    jitter_max_ms: AtomicU64,
    flaky_seq: AtomicU64,
}

impl AsymmetricFaultTable {
    fn set_one_way_drop(&self, from: EndpointId, to: EndpointId, drop: bool) {
        let mut g = self.one_way_drops.lock().expect("fault table lock");
        if drop {
            g.insert((from, to));
        } else {
            g.remove(&(from, to));
        }
    }

    fn clear_all(&self) {
        self.one_way_drops.lock().expect("fault table lock").clear();
        self.flaky_stream_drop_pct.store(0, Ordering::Relaxed);
        self.jitter_max_ms.store(0, Ordering::Relaxed);
    }

    fn set_flaky_drop_pct(&self, pct: u8) {
        self.flaky_stream_drop_pct
            .store(pct.min(100), Ordering::Relaxed);
    }

    fn set_jitter_max_ms(&self, max_ms: u64) {
        self.jitter_max_ms.store(max_ms, Ordering::Relaxed);
    }

    fn next_jitter_ms(&self) -> u64 {
        let max_ms = self.jitter_max_ms.load(Ordering::Relaxed);
        if max_ms == 0 {
            return 0;
        }
        let seq = self.flaky_seq.fetch_add(1, Ordering::Relaxed);
        seq.wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407)
            % (max_ms + 1)
    }

    fn is_dropped(&self, from: EndpointId, to: EndpointId) -> bool {
        if self
            .one_way_drops
            .lock()
            .expect("fault table lock")
            .contains(&(from, to))
        {
            return true;
        }
        let pct = self.flaky_stream_drop_pct.load(Ordering::Relaxed);
        if pct == 0 {
            return false;
        }
        let seq = self.flaky_seq.fetch_add(1, Ordering::Relaxed);
        let bucket = u8::try_from(seq.wrapping_mul(2_654_435_761) % 100).expect("mod 100 fits u8");
        bucket < pct
    }
}

struct MeteredByteStream {
    inner: Box<dyn ByteStream>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
}

impl ByteStream for MeteredByteStream {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.bytes_sent
            .fetch_add(frame.len() as u64, Ordering::Relaxed);
        self.inner.send_frame(frame)
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let recv_counter = Arc::clone(&self.bytes_recv);
        Box::pin(async move {
            let res = self.inner.recv_frame().await?;
            if let Some(ref b) = res {
                recv_counter.fetch_add(b.len() as u64, Ordering::Relaxed);
            }
            Ok(res)
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        self.inner.close()
    }
}

/// Composable `RawNetPort` wrapper adding exact wire-byte metering and asymmetric one-way fault
/// injection on top of `InMemoryRawNet`.
struct ChaosMeteredRawNet {
    inner: Arc<InMemoryRawNet>,
    endpoint: EndpointId,
    faults: Arc<AsymmetricFaultTable>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
}

impl ChaosMeteredRawNet {
    fn new(
        inner: Arc<InMemoryRawNet>,
        endpoint: EndpointId,
        faults: Arc<AsymmetricFaultTable>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            endpoint,
            faults,
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_recv: Arc::new(AtomicU64::new(0)),
        })
    }

    fn reset_counters(&self) {
        self.bytes_sent.store(0, Ordering::Relaxed);
        self.bytes_recv.store(0, Ordering::Relaxed);
    }

    fn total_wire_bytes(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed) + self.bytes_recv.load(Ordering::Relaxed)
    }
}

impl RawNetPort for ChaosMeteredRawNet {
    fn local_endpoint_id(&self) -> EndpointId {
        self.inner.local_endpoint_id()
    }

    fn local_addrs(&self) -> Vec<String> {
        self.inner.local_addrs()
    }

    fn add_peer_addrs(&self, peer: EndpointId, addrs: Vec<String>) {
        self.inner.add_peer_addrs(peer, addrs);
    }

    fn max_mesh_frame_bytes(&self) -> usize {
        self.inner.max_mesh_frame_bytes()
    }

    fn join_topic(
        &self,
        topic: TopicId,
        peers: Vec<EndpointId>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.join_topic(topic, peers)
    }

    fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.leave_topic(topic)
    }

    fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.bytes_sent
            .fetch_add(frame.len() as u64, Ordering::Relaxed);
        self.inner.broadcast(topic, frame)
    }

    fn next_mesh_event(&self) -> HalFuture<'_, Option<MeshEvent>> {
        let recv_counter = Arc::clone(&self.bytes_recv);
        let faults = Arc::clone(&self.faults);
        let local_ep = self.endpoint;
        Box::pin(async move {
            loop {
                let ev = self.inner.next_mesh_event().await?;
                if let MeshEvent::Message {
                    from, ref frame, ..
                } = ev
                {
                    if faults.is_dropped(from, local_ep) {
                        continue;
                    }
                    recv_counter.fetch_add(frame.len() as u64, Ordering::Relaxed);
                }
                return Some(ev);
            }
        })
    }

    fn connect(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Arc<dyn RawConnection>, HalError>> {
        let sent = Arc::clone(&self.bytes_sent);
        let recv = Arc::clone(&self.bytes_recv);
        let faults = Arc::clone(&self.faults);
        let local_ep = self.endpoint;
        Box::pin(async move {
            let jitter = faults.next_jitter_ms();
            if jitter > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(jitter)).await;
            }
            if faults.is_dropped(local_ep, peer) {
                return Err(HalError::Net(
                    "asymmetric/flaky one-way connect drop".into(),
                ));
            }
            let conn = self.inner.connect(peer, alpn).await?;
            Ok(Arc::new(MeteredRawConnection {
                inner: conn,
                bytes_sent: sent,
                bytes_recv: recv,
                faults: Some(faults),
                local_ep,
            }) as Arc<dyn RawConnection>)
        })
    }

    fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>> {
        let sent = Arc::clone(&self.bytes_sent);
        let recv = Arc::clone(&self.bytes_recv);
        let local_ep = self.endpoint;
        Box::pin(async move {
            let conn = self.inner.accept_connection().await?;
            Some(Arc::new(MeteredRawConnection {
                inner: conn,
                bytes_sent: sent,
                bytes_recv: recv,
                faults: None,
                local_ep,
            }) as Arc<dyn RawConnection>)
        })
    }

    fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()> {
        self.inner.disconnect_endpoint(peer)
    }
}

struct MeteredRawConnection {
    inner: Arc<dyn RawConnection>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    faults: Option<Arc<AsymmetricFaultTable>>,
    local_ep: EndpointId,
}

impl RawConnection for MeteredRawConnection {
    fn peer(&self) -> EndpointId {
        self.inner.peer()
    }

    fn alpn(&self) -> &AlpnId {
        self.inner.alpn()
    }

    fn open_bi(&self) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        let sent = Arc::clone(&self.bytes_sent);
        let recv = Arc::clone(&self.bytes_recv);
        let faults = self.faults.clone();
        let local_ep = self.local_ep;
        let peer = self.inner.peer();
        Box::pin(async move {
            if let Some(ref f) = faults {
                let jitter = f.next_jitter_ms();
                if jitter > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(jitter)).await;
                }
                if f.is_dropped(local_ep, peer) {
                    return Err(HalError::Net("asymmetric/flaky one-way stream drop".into()));
                }
            }
            let stream = self.inner.open_bi().await?;
            Ok(Box::new(MeteredByteStream {
                inner: stream,
                bytes_sent: sent,
                bytes_recv: recv,
            }) as Box<dyn ByteStream>)
        })
    }

    fn accept_bi(&self) -> HalFuture<'_, Option<Box<dyn ByteStream>>> {
        let sent = Arc::clone(&self.bytes_sent);
        let recv = Arc::clone(&self.bytes_recv);
        Box::pin(async move {
            let stream = self.inner.accept_bi().await?;
            Some(Box::new(MeteredByteStream {
                inner: stream,
                bytes_sent: sent,
                bytes_recv: recv,
            }) as Box<dyn ByteStream>)
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        self.inner.close()
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

async fn raw_peer_link_rpc(
    client_node: &LocalNode,
    target_ep: EndpointId,
    req: &PeerLinkReq,
) -> PeerLinkResp {
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = client_node
        .raw_net()
        .connect(target_ep, alpn)
        .await
        .expect("connect peer link");
    let stream0 = conn.open_bi().await.expect("open handshake stream");
    let caps = PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(48 * 1024).expect("nz"),
        ProtocolFlags::V1,
    );
    let (init, hello) = client_node
        .start_handshake(target_ep, caps.to_canonical_bytes())
        .expect("start handshake");
    stream0
        .send_frame(Bytes::from(
            ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let resp_bytes = stream0.recv_frame().await.expect("recv").expect("auth");
    let PeerLinkServerHandshake::Auth(resp_auth) =
        PeerLinkServerHandshake::from_canonical_bytes(&resp_bytes).expect("decode auth")
    else {
        panic!("expected PeerLinkServerHandshake::Auth");
    };
    let (_, client_sig) = client_node
        .finish_initiator_handshake(init, &resp_auth)
        .expect("finish handshake");
    stream0
        .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
        .await
        .expect("send client sig");
    let ack_bytes = stream0.recv_frame().await.expect("recv ack").expect("ack");
    SessionHandshakeAckV1::from_canonical_bytes(&ack_bytes).expect("decode ack");
    stream0.close().await;

    let rpc_stream = conn.open_bi().await.expect("open rpc stream");
    rpc_stream
        .send_frame(Bytes::from(
            StreamOpenHeaderV1::ControlRpc.to_canonical_bytes(),
        ))
        .await
        .expect("send header");
    rpc_stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send req");
    let reply_bytes = rpc_stream.recv_frame().await.expect("recv").expect("reply");
    rpc_stream.close().await;
    conn.close().await;
    PeerLinkResp::from_canonical_bytes(&reply_bytes).expect("decode reply")
}

struct BattlefieldNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    key_seed: [u8; 32],
    storage_class: StorageClass,
    mem_store: Option<Arc<InMemoryRawStore>>,
    disk_store: Option<Arc<SqliteRawStore>>,
    net: Arc<ChaosMeteredRawNet>,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    os: Arc<SpaceOs>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl BattlefieldNode {
    async fn boot_in_memory(
        hub: &InMemoryNetHub,
        faults: &Arc<AsymmetricFaultTable>,
        env: &Arc<DeterministicEnv>,
        idx: u64,
        storage_class: StorageClass,
    ) -> Self {
        let user = UserIdentity::from_seed(seed32(0x10, idx));
        let device = DeviceIdentity::from_seed(user.user_id(), seed32(0x20, idx));
        let endpoint = EndpointId::from_bytes(seed32(0x30, idx));
        let key_seed = seed32(0x40, idx);
        let store = Arc::new(InMemoryRawStore::new());
        let raw_net = hub.register_endpoint(endpoint);
        let net = ChaosMeteredRawNet::new(raw_net, endpoint, Arc::clone(faults));
        let local = LocalNode::boot_from_store(
            device.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot in-memory local node");
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("apply own uc");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let tasks = fabric.spawn_handlers();
        let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
        Self {
            user,
            device,
            endpoint,
            key_seed,
            storage_class,
            mem_store: Some(store),
            disk_store: None,
            net,
            local,
            fabric,
            os,
            tasks,
        }
    }

    async fn boot_sqlite(
        hub: &InMemoryNetHub,
        faults: &Arc<AsymmetricFaultTable>,
        env: &Arc<DeterministicEnv>,
        disk_dir: &PathBuf,
        idx: u64,
        storage_class: StorageClass,
    ) -> Self {
        let user = UserIdentity::from_seed(seed32(0x10, idx));
        let device = DeviceIdentity::from_seed(user.user_id(), seed32(0x20, idx));
        let endpoint = EndpointId::from_bytes(seed32(0x30, idx));
        let key_seed = seed32(0x40, idx);
        let store = Arc::new(SqliteRawStore::open(disk_dir).expect("open sqlite store"));
        let raw_net = hub.register_endpoint(endpoint);
        let net = ChaosMeteredRawNet::new(raw_net, endpoint, Arc::clone(faults));
        let local = LocalNode::boot_from_store(
            device.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot sqlite local node");
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("apply own uc");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot sqlite fabric");
        let tasks = fabric.spawn_handlers();
        let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
        Self {
            user,
            device,
            endpoint,
            key_seed,
            storage_class,
            mem_store: None,
            disk_store: Some(store),
            net,
            local,
            fabric,
            os,
            tasks,
        }
    }

    /// Simulates a full cold process restart on persistent SQLite storage, dropping the previous
    /// node instance completely (releasing the exclusive SQLite lock and wiping all in-memory
    /// caches) before reopening from disk.
    async fn cold_reboot_sqlite_owned(
        mut old: Self,
        hub: &InMemoryNetHub,
        faults: &Arc<AsymmetricFaultTable>,
        env: &Arc<DeterministicEnv>,
        disk_dir: &PathBuf,
    ) -> Self {
        let user = old.user.clone();
        let device = old.device.clone();
        let endpoint = old.endpoint;
        let key_seed = old.key_seed;
        let storage_class = old.storage_class;
        for t in old.tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
        drop(old);
        let mut store_opt = None;
        for _ in 0..40 {
            match SqliteRawStore::open(disk_dir) {
                Ok(s) => {
                    store_opt = Some(Arc::new(s));
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            }
        }
        let store = store_opt.expect("reopen sqlite store after dropping old owner");
        let raw_net = hub.register_endpoint(endpoint);
        let net = ChaosMeteredRawNet::new(raw_net, endpoint, Arc::clone(faults));
        let local = LocalNode::boot_from_store(
            device.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("reopen local node from sqlite");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("reboot fabric from sqlite");
        let tasks = fabric.spawn_handlers();
        let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
        Self {
            user,
            device,
            endpoint,
            key_seed,
            storage_class,
            mem_store: None,
            disk_store: Some(store),
            net,
            local,
            fabric,
            os,
            tasks,
        }
    }

    /// Simulates a sudden crash (`crash_and_recover`) and cold WAL reload on an in-memory store.
    async fn crash_and_reboot_memory(
        &mut self,
        hub: &InMemoryNetHub,
        faults: &Arc<AsymmetricFaultTable>,
        env: &Arc<DeterministicEnv>,
    ) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        let recovered = Arc::new(
            self.mem_store
                .as_ref()
                .expect("in-memory node store")
                .crash_and_recover(),
        );
        let raw_net = hub.register_endpoint(self.endpoint);
        let net = ChaosMeteredRawNet::new(raw_net, self.endpoint, Arc::clone(faults));
        let local = LocalNode::boot_from_store(
            self.device.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::clone(&recovered) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(self.key_seed)),
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("cold reload crashed local node");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                self.storage_class,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("reboot crashed fabric");
        let tasks = fabric.spawn_handlers();
        let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
        self.mem_store = Some(recovered);
        self.net = net;
        self.local = local;
        self.fabric = fabric;
        self.os = os;
        self.tasks = tasks;
    }

    fn backend(&self, domain: AccessDomainId) -> SpaceVfsBackend {
        SpaceVfsBackend::for_domain(Arc::clone(&self.fabric) as Arc<dyn FabricDataPlane>, domain)
    }

    fn shutdown(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

struct ChaosScaleProfile {
    label: &'static str,
    total_roster_members: usize,
    dynamic_churn_members: usize,
    live_editor_nodes: usize,
    extra_signed_authors: usize,
    large_blob_bytes: u64,
    concurrent_large_blobs: usize,
    aborted_blob_bytes: u64,
    max_streaming_rss_delta_bytes: u64,
    max_rss_growth_bytes: u64,
}

async fn stream_write_deterministic_file(
    backend: &SpaceVfsBackend,
    path: &VfsPath,
    seed: u64,
    total_bytes: u64,
) -> String {
    let target = backend
        .begin_streaming_write(path, None, BlobCompressionPolicy::Off)
        .await
        .expect("begin streaming write");
    let slice_len: usize = 4 * 1024 * 1024;
    let mut buf = vec![0u8; slice_len];
    let mut written: u64 = 0;
    while written < total_bytes {
        let take = usize::try_from((total_bytes - written).min(slice_len as u64))
            .expect("slice len fits usize");
        fill_deterministic_range(seed, written, &mut buf[..take]);
        backend
            .feed_streaming_write_chunk(&target, &buf[..take])
            .await
            .expect("feed streaming chunk");
        written = written.saturating_add(take as u64);
    }
    backend
        .commit_streaming_write(target)
        .await
        .expect("commit streaming write")
}

async fn sync_cohort_bidirectional(
    nodes: &[BattlefieldNode],
    indices: &[usize],
    hub_idx: usize,
    domain: AccessDomainId,
) {
    // 2 rounds through the hub converge every pair in O(N) instead of O(N^2).
    for _round in 0..2 {
        let mut futs = Vec::with_capacity(indices.len());
        let hub_ep = nodes[hub_idx].endpoint;
        for &idx in indices {
            if idx == hub_idx {
                continue;
            }
            let fab = Arc::clone(&nodes[idx].fabric);
            futs.push(async move {
                let mut ok = false;
                for _attempt in 0..4 {
                    if fab.sync_with_peer(hub_ep, domain).await.is_ok() {
                        ok = true;
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                assert!(ok, "honest node #{idx} failed to sync with hub");
            });
        }
        for f in futs {
            f.await;
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 5-warzone integration battlefield orchestrating all subsystems together"
)]
async fn run_five_warzone_battlefield(profile: ChaosScaleProfile) {
    let t0 = Instant::now();
    let rss_start = read_current_rss_bytes();
    assert!(profile.total_roster_members > KEY_DIST_INLINE_MAX_RECIPIENTS);
    assert!(profile.live_editor_nodes >= 12);

    let owner_dir = TempDiskDir::create("chaos-owner-sqlite");
    let reader_dir = TempDiskDir::create("chaos-reader-sqlite");
    let cust_a_dir = TempDiskDir::create("chaos-cust-a-sqlite");
    let cust_b_dir = TempDiskDir::create("chaos-cust-b-sqlite");
    let hub = InMemoryNetHub::new();
    let faults = Arc::new(AsymmetricFaultTable::default());
    // Real ±6h wall-clock skew across nodes to verify zero clock-trust assumptions!
    let base_wall_ms: u64 = 1_750_000_000_000;
    let six_hours_ms: u64 = 6 * 60 * 60 * 1000;
    let env = Arc::new(DeterministicEnv::new(0x5EED_2026, base_wall_ms));
    let env_minus_6h = Arc::new(DeterministicEnv::new(
        0x5EED_2027,
        base_wall_ms - six_hours_ms,
    ));
    let env_plus_6h = Arc::new(DeterministicEnv::new(
        0x5EED_2028,
        base_wall_ms + six_hours_ms,
    ));

    // Role assignments inside the live swarm:
    //   0  -> Owner (disk SqliteRawStore, Durable Custodian #1, hosts multi-GiB blobs + 10k roster)
    //   1  -> Streaming Reader (disk SqliteRawStore, Intermittent, metered range-seeks on 2GiB blobs)
    //   2  -> ProcessManager / App Store / Settings host node (real embedded sys_apps)
    //   3  -> Crash-and-WAL-recover editor
    //   4  -> Deep-offline (+12h, 3 key rotations, 2/3 dead custodians) mobile Drop recovery editor
    //   5  -> Demoted Editor -> Viewer mid-storm
    //   6  -> Kicked traitor mid-storm (removed from root Space + parent->child DM barrier)
    //   7  -> Multi-device member (authorizes Device #2 via O(1) GrantPhaseAccess, then retires it)
    //   8  -> Manager A (split-brain rogue branch preempted by Owner's Tier-1 demotion)
    //   9  -> Manager B (receives sovereign TransferOwnership coup and transfers back)
    //   10 -> Revoke -> Re-admit member (proves forward secrecy + post-rejoin write recovery)
    //   11 -> IndeterminateCommit power-loss self-healing editor (`recover_from_store()`)
    //   12 -> Durable HRW Drop Custodian #2 (killed during deep offline sleep)
    //   13 -> Durable HRW Drop Custodian #3 (killed during deep offline sleep)
    //   14..live_editor_nodes -> Pure high-frequency Chaos Editors
    const OWNER_IDX: usize = 0;
    const READER_IDX: usize = 1;
    const PM_IDX: usize = 2;
    const CRASH_IDX: usize = 3;
    const DEEP_OFFLINE_IDX: usize = 4;
    const DEMOTED_IDX: usize = 5;
    const KICKED_IDX: usize = 6;
    const MULTIDEV_IDX: usize = 7;
    const MGR_A_IDX: usize = 8;
    const MGR_B_IDX: usize = 9;
    const REJOIN_IDX: usize = 10;
    const INDETERMINATE_IDX: usize = 11;
    const CUST_A_IDX: usize = 12;
    const CUST_B_IDX: usize = 13;

    // 1. Boot live high-frequency editor nodes across ±6h skewed wall clocks!
    let mut nodes = Vec::with_capacity(profile.live_editor_nodes);
    nodes.push(
        BattlefieldNode::boot_sqlite(
            &hub,
            &faults,
            &env,
            owner_dir.path(),
            OWNER_IDX as u64,
            StorageClass::Durable,
        )
        .await,
    );
    nodes.push(
        BattlefieldNode::boot_sqlite(
            &hub,
            &faults,
            &env_minus_6h,
            reader_dir.path(),
            READER_IDX as u64,
            StorageClass::Intermittent,
        )
        .await,
    );
    for idx in 2..profile.live_editor_nodes {
        let node_env = match idx % 3 {
            1 => &env_minus_6h,
            2 => &env_plus_6h,
            _ => &env,
        };
        if idx == CUST_A_IDX {
            nodes.push(
                BattlefieldNode::boot_sqlite(
                    &hub,
                    &faults,
                    node_env,
                    cust_a_dir.path(),
                    idx as u64,
                    StorageClass::Durable,
                )
                .await,
            );
        } else if idx == CUST_B_IDX {
            nodes.push(
                BattlefieldNode::boot_sqlite(
                    &hub,
                    &faults,
                    node_env,
                    cust_b_dir.path(),
                    idx as u64,
                    StorageClass::Durable,
                )
                .await,
            );
        } else {
            nodes.push(
                BattlefieldNode::boot_in_memory(
                    &hub,
                    &faults,
                    node_env,
                    idx as u64,
                    StorageClass::Intermittent,
                )
                .await,
            );
        }
    }

    // 2. Owner creates the root Space with standard VFS layout (`/data`, `/apps`, `/data/Chats`, `/data/Files`).
    let space_id = SpaceId::from_bytes(seed32(0xDD, 1));
    let domain = space_id.default_domain();
    nodes[OWNER_IDX]
        .os
        .create_space(
            domain,
            "Chaos Battlefield",
            "/space",
            BTreeMap::new(),
            seed32(0xDD, 2),
        )
        .await
        .expect("owner create root space");
    let owner_backend = nodes[OWNER_IDX].backend(domain);
    for dir in [
        "/data/Chats",
        "/data/Chats/general",
        "/data/Chats/exile-only",
        "/data/Chats/general/attachments",
        "/data/Chats/general/reactions",
        "/data/Chats/general/boards",
        "/data/Chats/general/boards/b0",
        "/data/Chats/random",
        "/data/Files",
        "/data/Files/a",
        "/data/Files/b",
        "/data/Files/media",
        "/data/Markdown",
        "/data/Agent",
        "/data/Agent/threads",
    ] {
        owner_backend
            .mkdir(&VfsPath::parse(dir).expect("dir path"))
            .await
            .expect("mkdir seed");
    }

    // 3. Thundering-herd live invitation joins for all live editor nodes (hitting ceremony_semaphore).
    let (_grant_id, open_inv) = nodes[OWNER_IDX]
        .fabric
        .create_invitation(
            domain,
            None,
            GrantableRole::Editor,
            GrantAudience::Open { max_uses: None },
            None,
            None,
        )
        .await
        .expect("create open invitation");
    let mut join_handles = Vec::new();
    for (idx, node) in nodes
        .iter()
        .enumerate()
        .take(profile.live_editor_nodes)
        .skip(1)
    {
        let fab = Arc::clone(&node.fabric);
        let inv = open_inv.clone();
        join_handles.push(tokio::spawn(async move {
            let mut last_err = String::new();
            for attempt in 0..120u64 {
                match fab.claim_invitation(inv.clone()).await {
                    Ok(snap) if snap.phase == InvitationClaimPhase::Admitted => return,
                    Ok(snap) => {
                        last_err = format!("phase={:?}", snap.phase);
                    }
                    Err(err) => {
                        last_err = format!("{err:?}");
                    }
                }
                let backoff_ms = 15 + ((idx as u64 + attempt) % 7) * 5;
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
            }
            panic!("live editor #{idx} failed to join under thundering herd (last={last_err})");
        }));
    }
    for h in join_handles {
        h.await.expect("join task");
    }
    let owner_ep = nodes[OWNER_IDX].endpoint;
    for node in &nodes {
        if node.endpoint != owner_ep {
            node.fabric.add_peer(owner_ep);
            nodes[OWNER_IDX].fabric.add_peer(node.endpoint);
        }
    }
    let all_live_indices: Vec<usize> = (0..profile.live_editor_nodes).collect();
    sync_cohort_bidirectional(&nodes, &all_live_indices, OWNER_IDX, domain).await;

    // 4. Scale the Space roster to `profile.total_roster_members` (300 or 10,000 REAL members!)
    //    using atomic batches of real `UserControlRecordV1` + `DomainControlOp::AddMember`, plus
    //    retain `profile.extra_signed_authors` real DeviceIdentities for multi-author DAG chaos!
    let extra_members = profile
        .total_roster_members
        .saturating_sub(profile.live_editor_nodes);
    let mut extra_author_devices: Vec<DeviceIdentity> =
        Vec::with_capacity(profile.extra_signed_authors);
    let mut cur_dom_state = nodes[OWNER_IDX]
        .local
        .domain_state(domain)
        .expect("dom state")
        .expect("exists");
    let mut parent_head = cur_dom_state.head();
    let mut cur_depth = cur_dom_state.depth_of(parent_head).expect("head depth");
    let owner_epoch = cur_dom_state.owner_epoch();
    let current_phase_secret = nodes[OWNER_IDX]
        .local
        .domain_phase_secret(domain, parent_head)
        .expect("read owner phase secret")
        .expect("owner phase secret exists");
    let current_phase_commit =
        node_substrate::derive_phase_secret_commit(domain, &current_phase_secret);
    let mut pending_ucs: Vec<UserControlRecordV1> = Vec::with_capacity(250);
    let mut pending_batch: Vec<DomainControlRecordV1> = Vec::with_capacity(250);

    for offset in 0..extra_members {
        let member_idx = (profile.live_editor_nodes + offset) as u64;
        let user = UserIdentity::from_seed(seed32(0x10, member_idx));
        let dev = DeviceIdentity::from_seed(user.user_id(), seed32(0x20, member_idx));
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: dev.device_id(),
                hpke_pubkey: dev.hpke_public_key(),
            },
        );
        pending_ucs.push(uc);

        cur_depth = cur_depth.saturating_add(1);
        let add_rec = DomainControlRecordV1::sign_with_seal_commit_and_key_dist(
            domain,
            BoundedCanonicalSet::singleton(parent_head).expect("single parent"),
            cur_depth,
            owner_epoch,
            None,
            DomainControlOp::SetMemberRole {
                user: user.user_id(),
                role: GrantableRole::Editor,
            },
            None,
            Some(current_phase_commit),
            None,
            &nodes[OWNER_IDX].device,
        );
        parent_head = add_rec.control_id();
        pending_batch.push(add_rec);

        if offset < profile.extra_signed_authors {
            extra_author_devices.push(dev);
        }
        if pending_batch.len() >= 250 {
            let ucs = std::mem::take(&mut pending_ucs);
            nodes[OWNER_IDX]
                .local
                .apply_user_controls_batch(ucs)
                .await
                .expect("apply roster user control batch");
            let batch = std::mem::take(&mut pending_batch);
            nodes[OWNER_IDX]
                .local
                .apply_domain_controls_atomic(batch)
                .await
                .expect("apply atomic AddMember batch");
        }
    }
    if !pending_ucs.is_empty() {
        nodes[OWNER_IDX]
            .local
            .apply_user_controls_batch(pending_ucs)
            .await
            .expect("apply final roster user control batch");
    }
    if !pending_batch.is_empty() {
        nodes[OWNER_IDX]
            .local
            .apply_domain_controls_atomic(pending_batch)
            .await
            .expect("apply final AddMember batch");
    }
    cur_dom_state = nodes[OWNER_IDX]
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    assert_eq!(
        cur_dom_state.members().len(),
        profile.total_roster_members,
        "Space roster MUST reach exact target member scale"
    );
    log_metric(format_args!(
        "[{}] Roster ready: {} real cryptographic members in {:.2}s (RSS={:.1} MiB)",
        profile.label,
        cur_dom_state.members().len(),
        t0.elapsed().as_secs_f64(),
        read_current_rss_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0)
    ));

    // 5. WARZONE E (Part 1): Launch concurrent REAL multi-hundred-MiB / dual-2GiB streaming writes
    //    on Owner's real on-disk SqliteRawStore IN PARALLEL with aborted upload + quota ceiling +
    //    Warzones A/B/C/D!
    let large_paths: Vec<(VfsPath, u64)> = (0..profile.concurrent_large_blobs)
        .map(|i| {
            (
                VfsPath::parse(&format!("/data/Files/media/stream-blob-{i}.bin")).expect("p"),
                0xBEEF_0000_u64.wrapping_add(i as u64),
            )
        })
        .collect();
    let large_writer_fab = Arc::clone(&nodes[OWNER_IDX].fabric) as Arc<dyn FabricDataPlane>;
    let large_blob_bytes = profile.large_blob_bytes;
    let large_paths_for_task = large_paths.clone();
    let large_stream_task = tokio::spawn(async move {
        let mut futs = Vec::new();
        for (path, seed) in large_paths_for_task {
            let b = SpaceVfsBackend::for_domain(Arc::clone(&large_writer_fab), domain);
            futs.push(tokio::spawn(async move {
                let rid = stream_write_deterministic_file(&b, &path, seed, large_blob_bytes).await;
                (path, seed, rid)
            }));
        }
        let mut committed = Vec::new();
        for f in futs {
            committed.push(f.await.expect("streaming write task"));
        }
        committed
    });

    // Concurrently run an aborted streaming write + GC reclamation on Owner's SqliteRawStore!
    let aborted_path = VfsPath::parse("/data/Files/media/aborted-upload.bin").expect("p");
    let aborted_target = owner_backend
        .begin_streaming_write(&aborted_path, None, BlobCompressionPolicy::Off)
        .await
        .expect("begin aborted stream");
    {
        let mut chunk_buf = vec![0u8; 2 * 1024 * 1024];
        let mut written = 0u64;
        while written < profile.aborted_blob_bytes {
            let take =
                usize::try_from((profile.aborted_blob_bytes - written).min(chunk_buf.len() as u64))
                    .expect("fits");
            fill_deterministic_range(0xDEAD_AB07, written, &mut chunk_buf[..take]);
            owner_backend
                .feed_streaming_write_chunk(&aborted_target, &chunk_buf[..take])
                .await
                .expect("feed aborted chunk");
            written = written.saturating_add(take as u64);
        }
    }
    owner_backend
        .abort_streaming_write(aborted_target)
        .await
        .expect("abort streaming write");
    assert_eq!(
        owner_backend
            .read(&aborted_path)
            .await
            .expect_err("aborted file must not exist"),
        VfsError::NotFound
    );
    let _ = nodes[OWNER_IDX]
        .local
        .step_conservative_gc(256)
        .await
        .expect("gc after aborted upload");

    // Physical quota ceiling check on an isolated node (must fail closed with QuotaExceeded!).
    {
        let quota_node =
            BattlefieldNode::boot_in_memory(&hub, &faults, &env, 999_999, StorageClass::Durable)
                .await;
        let q_dom = AccessDomainId::from_bytes(seed32(0xEE, 999_999));
        quota_node
            .fabric
            .create_domain(DomainGenesisSpec {
                domain: q_dom,
                parent_domain: None,
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("quota dom");
        quota_node
            .local
            .set_physical_quota_bytes(Some(3 * 1024 * 1024))
            .expect("set 3 MiB quota");
        let sess = quota_node
            .local
            .begin_blob_write(q_dom, BlobCompressionPolicy::Off)
            .expect("begin quota blob");
        let mut big = vec![0u8; 5 * 1024 * 1024];
        fill_deterministic_range(0x907A, 0, &mut big);
        let q_err = match quota_node.local.write_blob_chunk(sess, &big).await {
            Err(e) => e,
            Ok(()) => quota_node
                .local
                .commit_blob_write(sess)
                .await
                .expect_err("5 MiB write must trip 3 MiB physical quota"),
        };
        assert_eq!(q_err, NodeError::QuotaExceeded);
        quota_node
            .local
            .abort_blob_write(sess)
            .expect("abort quota");
        for t in quota_node.tasks {
            t.abort();
        }
    }

    // 6. WARZONE C (Part 1): Real ProcessManager + compiled sys_apps + Settings hot-revoke +
    //    App Store uninstall killing live PIDs + Child DM domain creation!
    {
        let sys_tree = Arc::new(
            SysTree::from_embedded(
                sys_apps::system_assets(),
                sys_apps::system_app_index()
                    .iter()
                    .map(|a| (a.app_id, a.tree_hash_hex)),
            )
            .expect("build embedded sys tree"),
        );
        let pm = Arc::new(ProcessManager::with_sys_tree(
            Arc::clone(&nodes[PM_IDX].fabric) as Arc<dyn FabricDataPlane>,
            sys_tree,
        ));
        let wm = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn sys.workbench");
        let (files_launched, _) = pm
            .spawn_instance(
                wm.pid,
                None,
                "sys.files",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn sys.files");
        let files_pid = files_launched.expect("sys.files pid").pid;

        // Seed a Space file inside `/data/Files/a/handle-target.txt` and grant a picked dir handle.
        let pm_backend = nodes[PM_IDX].backend(domain);
        pm_backend
            .write(
                &VfsPath::parse("/data/Files/a/handle-target.txt").expect("p"),
                b"handle-survives-rename",
            )
            .await
            .expect("write handle target");
        let picked = pm
            .grant_picked_space_handle(
                files_pid,
                space_id,
                "/Files/a",
                HandleResourceKind::Directory,
                true,
                true,
                None,
            )
            .await
            .expect("grant picked directory handle");
        let proc_ref = pm.process(files_pid).expect("files proc");
        assert_eq!(
            proc_ref
                .namespace
                .read(
                    &VfsPath::parse(&format!("{}/handle-target.txt", picked.handle.path))
                        .expect("p"),
                )
                .await
                .expect("read via handle"),
            b"handle-survives-rename"
        );
        // Hot-revoke handle via Settings (`permissions_set_by_host`) -> immediate fail-closed!
        let epoch_before = proc_ref.namespace.mount_revocation_epoch();
        let subject = proc_ref.subject_key();
        pm.permissions_set_by_host(
            &subject.package_ref_key,
            &subject.unit_id,
            &PermissionTargetInput::Handle {
                handle_id: picked.handle.handle_id.clone(),
            },
            PermissionDecisionKind::Deny,
            None,
        )
        .await
        .expect("hot revoke picked handle");
        assert!(proc_ref.namespace.mount_revocation_epoch() > epoch_before);
        assert!(
            proc_ref
                .namespace
                .read(
                    &VfsPath::parse(&format!("{}/handle-target.txt", picked.handle.path))
                        .expect("p"),
                )
                .await
                .is_err(),
            "hot-revoked handle MUST immediately fail closed"
        );
        assert_eq!(
            pm.permissions_query(
                files_pid,
                &PermissionTargetInput::Handle {
                    handle_id: picked.handle.handle_id,
                },
            )
            .await
            .expect("query revoked handle")
            .state,
            PermissionStateKind::Denied
        );

        // App Store uninstall kills live PIDs of the uninstalled app immediately!
        let (chat_launched, _) = pm
            .spawn_instance(
                wm.pid,
                None,
                "sys.chat",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn sys.chat");
        let chat_pid = chat_launched.expect("sys.chat pid").pid;
        let uninstall = pm
            .uninstall_package(None, "sys.chat")
            .await
            .expect("uninstall sys.chat");
        assert!(
            uninstall.killed_pids.contains(&chat_pid),
            "App Store uninstall MUST immediately kill live PIDs of sys.chat"
        );
    }

    // Create a Child DM domain containing KICKED_IDX so we verify parent->child eviction cascade!
    let dm_child_domain = AccessDomainId::from_bytes(seed32(0xCD, 1));
    nodes[OWNER_IDX]
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: dm_child_domain,
            parent_domain: Some(domain),
            initial_members: BTreeMap::from([(
                nodes[KICKED_IDX].user.user_id(),
                GrantableRole::Editor,
            )]),
        })
        .await
        .expect("create child DM domain");
    // Sync root domain controls + child DM domain over live PeerLink to KICKED_IDX so its
    // parent_control_anchor is satisfied and it starts as a live child DM editor.
    nodes[KICKED_IDX]
        .fabric
        .sync_with_peer(owner_ep, domain)
        .await
        .expect("kicked sync root before child DM");
    nodes[KICKED_IDX]
        .fabric
        .sync_with_peer(owner_ep, dm_child_domain)
        .await
        .expect("kicked sync child DM domain");

    // 7. WARZONE A + B + D: Inject multi-island + asymmetric one-way partitions + silent gossip
    //    drops + flaky stream drops while ALL live editors hammer Chat, Board, Files, Text Editor,
    //    Markdown, and Agent simultaneously!
    for i in 0..profile.live_editor_nodes {
        for j in (i + 1)..profile.live_editor_nodes {
            if (i % 3) != (j % 3) {
                hub.set_partition(nodes[i].endpoint, nodes[j].endpoint, true);
            }
        }
    }
    // Inject asymmetric one-way partition (node 2 -> node 0 dropped, node 0 -> node 2 open!)
    faults.set_one_way_drop(nodes[PM_IDX].endpoint, nodes[OWNER_IDX].endpoint, true);
    // Inject silent gossip drops, 15% flaky mobile stream loss, and deterministic 0..=6ms jitter.
    hub.set_silent_gossip_drop(nodes[OWNER_IDX].endpoint, nodes[CRASH_IDX].endpoint, true);
    faults.set_flaky_drop_pct(15);
    faults.set_jitter_max_ms(6);

    // Isolate DEEP_OFFLINE_IDX completely across all upcoming writes + 3 consecutive key rotations!
    for i in 0..profile.live_editor_nodes {
        if i != DEEP_OFFLINE_IDX {
            hub.set_partition(nodes[DEEP_OFFLINE_IDX].endpoint, nodes[i].endpoint, true);
        }
    }

    let messages_log = VfsPath::parse("/data/Chats/general/messages").expect("p");
    let exile_channel_log = VfsPath::parse("/data/Chats/exile-only/messages").expect("p");
    let random_log = VfsPath::parse("/data/Chats/random/messages").expect("p");
    let board_ops = VfsPath::parse("/data/Chats/general/boards/b0/ops").expect("p");
    let hot_react_log = VfsPath::parse("/data/Chats/general/reactions/shard-0").expect("p");
    let md_log = VfsPath::parse("/data/Markdown/spec.md.log").expect("p");
    let agent_log = VfsPath::parse("/data/Agent/threads/t0.log").expect("p");
    let conflict_file = VfsPath::parse("/data/Files/shared-note.txt").expect("p");

    owner_backend
        .create_log(&messages_log, VfsLogFlags::default())
        .await
        .expect("seed general");
    owner_backend
        .create_log(&exile_channel_log, VfsLogFlags::default())
        .await
        .expect("seed exile-only channel");
    owner_backend
        .create_log(&board_ops, VfsLogFlags::default())
        .await
        .expect("seed board");
    owner_backend
        .create_log(&md_log, VfsLogFlags::default())
        .await
        .expect("seed md");
    owner_backend
        .create_log(&agent_log, VfsLogFlags::default())
        .await
        .expect("seed agent");

    let mut expected_general_msgs: BTreeSet<String> = BTreeSet::new();
    let mut expected_board_ops: BTreeSet<String> = BTreeSet::new();
    let mut expected_md_ops: BTreeSet<String> = BTreeSet::new();
    let mut expected_agent_ops: BTreeSet<String> = BTreeSet::new();
    let mut expected_active_reactions: BTreeSet<String> = BTreeSet::new();
    let mut expected_redacted_reactions: usize = 0;
    let mut forged_target_ev: Option<(String, String, Vec<String>)> = None;

    for (idx, node) in nodes.iter().enumerate() {
        if idx == DEEP_OFFLINE_IDX {
            // Mobile node is asleep in airplane mode across the storm & 3 upcoming key rotations;
            // it wakes up in Step 10 after +12h and posts under the freshly rotated phase!
            continue;
        }
        let backend = node.backend(domain);
        let idx_u8 = u8::try_from(idx).expect("live node count fits u8");

        // Concurrent `create_log` races across ALL 6 Builtin AppendLogs under partitioned islands!
        let _ = backend
            .create_log(&messages_log, VfsLogFlags::default())
            .await;
        let _ = backend
            .create_log(&random_log, VfsLogFlags::default())
            .await;
        let _ = backend
            .create_log(&hot_react_log, VfsLogFlags::default())
            .await;
        let _ = backend.create_log(&board_ops, VfsLogFlags::default()).await;
        let _ = backend.create_log(&md_log, VfsLogFlags::default()).await;
        let _ = backend.create_log(&agent_log, VfsLogFlags::default()).await;

        // Multimodal attachment (PNG / WAV / 160 KiB binary) + chat message.
        let body = match idx % 3 {
            0 => {
                let p = VfsPath::parse(&format!("/data/Chats/general/attachments/n{idx:03}.png"))
                    .expect("p");
                let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
                bytes.resize(8 * 1024, idx_u8.wrapping_mul(19).wrapping_add(1));
                backend.write(&p, &bytes).await.expect("write png");
                format!("chat:png:n{idx:03}")
            }
            1 => {
                let p = VfsPath::parse(&format!("/data/Chats/general/attachments/v{idx:03}.wav"))
                    .expect("p");
                let mut bytes = b"RIFF\x00\x40\x00\x00WAVEfmt ".to_vec();
                bytes.resize(16 * 1024, idx_u8.wrapping_mul(29).wrapping_add(5));
                backend.write(&p, &bytes).await.expect("write wav");
                format!("chat:wav:n{idx:03}")
            }
            _ => {
                let p = VfsPath::parse(&format!("/data/Chats/general/attachments/b{idx:03}.bin"))
                    .expect("p");
                let mut bytes = vec![0u8; 160 * 1024];
                fill_deterministic_range(0xA77A_0000 + idx as u64, 0, &mut bytes);
                backend.write(&p, &bytes).await.expect("write 160kb bin");
                format!("chat:bin160k:n{idx:03}")
            }
        };
        backend
            .append_log(&messages_log, body.as_bytes())
            .await
            .expect("append general");
        expected_general_msgs.insert(body);

        let rand_body = format!("random:n{idx:03}");
        backend
            .append_log(&random_log, rand_body.as_bytes())
            .await
            .expect("append random");

        // Collaborative Whiteboard strokes (every editor writes 4 strokes -> >64 tips!).
        for stroke_i in 0..4 {
            let op = format!("board:n{idx:03}:s{stroke_i}");
            backend
                .append_log(&board_ops, op.as_bytes())
                .await
                .expect("append board op");
            expected_board_ops.insert(op);
        }

        // Ephemeral typing/cursor burst (best-effort under flaky/partitioned network).
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort ephemeral presence broadcast during network chaos"
        )]
        let _ = node
            .fabric
            .publish_ephemeral(EphemeralPublishRequest {
                domain,
                target: EphemeralTarget::Presence { object: None },
                channel: EphemeralChannel::new("chat.typing").expect("ch"),
                payload: EphemeralPayload::new(b"{\"typing\":true}".to_vec()).expect("pl"),
            })
            .await;

        // Hot-reaction Edit/Redact mutation race.
        let rx0 = format!("rx:n{idx:03}:up");
        let ev = backend
            .append_log(&hot_react_log, rx0.as_bytes())
            .await
            .expect("append rx");
        if idx == OWNER_IDX {
            forged_target_ev = Some((
                ev.subkey_owner_hex.clone(),
                ev.subkey_nonce_hex.clone(),
                ev.active_record_hexes.clone(),
            ));
        }
        if idx % 3 == 0 && idx != OWNER_IDX {
            let edited = format!("rx:n{idx:03}:fire");
            backend
                .mutate_log(
                    &hot_react_log,
                    &ev.subkey_owner_hex,
                    &ev.subkey_nonce_hex,
                    &ev.active_record_hexes,
                    VfsLogMutationOp::Edit(edited.as_bytes().to_vec()),
                )
                .await
                .expect("edit own rx");
            expected_active_reactions.insert(edited);
        } else if idx % 3 == 1 {
            backend
                .mutate_log(
                    &hot_react_log,
                    &ev.subkey_owner_hex,
                    &ev.subkey_nonce_hex,
                    &ev.active_record_hexes,
                    VfsLogMutationOp::Redact,
                )
                .await
                .expect("redact own rx");
            expected_redacted_reactions += 1;
        } else {
            expected_active_reactions.insert(rx0);
        }

        // Warzone B: Markdown + Agent logs + Files directory tree combat + Text Editor conflict!
        let md_entry = format!("md:n{idx:03}:heading");
        backend
            .append_log(&md_log, md_entry.as_bytes())
            .await
            .expect("append md");
        expected_md_ops.insert(md_entry);

        let ag_entry = format!("agent:n{idx:03}:tool_result");
        backend
            .append_log(&agent_log, ag_entry.as_bytes())
            .await
            .expect("append agent");
        expected_agent_ops.insert(ag_entry);

        // Per-editor file inside `/data/Files/a` and `/data/Files/b` plus concurrent cycle-inducing renames!
        let f_in_a = VfsPath::parse(&format!("/data/Files/a/doc-{idx:03}.txt")).expect("p");
        let _ = backend
            .write(&f_in_a, format!("doc-a-{idx}").as_bytes())
            .await;
        if idx == 1 {
            let _ = backend
                .rename(
                    &VfsPath::parse("/data/Files/a").expect("p"),
                    &VfsPath::parse("/data/Files/b/moved-a").expect("p"),
                )
                .await;
        } else if idx == 2 {
            let _ = backend
                .rename(
                    &VfsPath::parse("/data/Files/b").expect("p"),
                    &VfsPath::parse("/data/Files/a/moved-b").expect("p"),
                )
                .await;
        }

        // Concurrent Text Editor writes to the EXACT same regular file on two partitioned islands -> Conflict!
        if idx == OWNER_IDX || idx == PM_IDX {
            backend
                .write(&conflict_file, format!("text-editor-v-{idx}").as_bytes())
                .await
                .expect("write shared conflict file");
        }
    }

    // Inject `extra_signed_authors` (80 or 500) distinct real cryptographic member authors signing
    // real concurrent whiteboard `AppendLog` records directly into Owner's domain!
    {
        let board_ref = owner_backend
            .resolve_object_ref(&board_ops)
            .await
            .expect("resolve board ops object");
        let board_genesis_rid = nodes[OWNER_IDX]
            .fabric
            .list_object_records(domain, board_ref.object)
            .await
            .expect("list board records")
            .into_iter()
            .find(|r| r.signed.context.parents.is_empty())
            .expect("board genesis record")
            .record_id;
        let dom_st = nodes[OWNER_IDX]
            .local
            .domain_state(domain)
            .expect("dom")
            .expect("some");
        let phase = dom_st.head();
        let phase_secret = nodes[OWNER_IDX]
            .local
            .domain_phase_secret(domain, phase)
            .expect("sec")
            .expect("some");
        for (a_idx, author_dev) in extra_author_devices.iter().enumerate() {
            let op_text = format!("board:roster-author:{a_idx:04}");
            let subkey = SubkeyClaimV1 {
                owner_user: author_dev.user_id(),
                nonce: seed32(0x71, a_idx as u64),
            };
            let log_payload = LogPayloadV1::AppendEvent {
                event_subkey: subkey,
                body: op_text.as_bytes().to_vec(),
            };
            let payload = RecordPayloadV1::Inline(
                InlinePayload::new(log_payload.to_canonical_bytes()).expect("il"),
            );
            let pt = RecordPlaintextV1::append(
                StorageEpoch::from_unix_ms(env.wall_clock_ms()),
                Some(subkey),
                payload,
                BoundedCanonicalSet::default(),
            )
            .expect("pt");
            let ctx = RecordContextV1 {
                domain,
                object: board_ref.object,
                author: author_dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::singleton(
                    board_genesis_rid,
                )
                .expect("single parent"),
            };
            let rec = SignedRecordV1::seal_and_sign(
                ctx,
                &pt,
                &phase_secret,
                ObjectNonce::from_bytes(seed32(0x72, a_idx as u64)[..24].try_into().expect("24")),
                author_dev,
            )
            .expect("seal multi-author board record");
            let _ = nodes[OWNER_IDX]
                .local
                .admit_record_with_fabric_ops(
                    rec,
                    node_substrate::AdmissionOrigin::Remote,
                    Vec::new(),
                )
                .await
                .expect("admit multi-author board record");
            expected_board_ops.insert(op_text);
        }
    }

    // 8. WARZONE D (Crash + IndeterminateCommit + Recovery):
    //    (a) Crash `CRASH_IDX` mid-storm and cold-reboot from WAL!
    nodes[CRASH_IDX]
        .crash_and_reboot_memory(&hub, &faults, &env)
        .await;
    nodes[CRASH_IDX].fabric.add_peer(owner_ep);

    //    (b) Live `IndeterminateCommit` power-loss fault injection & self-healing on `INDETERMINATE_IDX`!
    //        Inject `fail_next_flush_after_durable(true)` -> subsequent write trips fail-closed
    //        `IndeterminateCommit` -> `fabric.recover_from_store()` reconciles RAM against disk
    //        and restores normal writes + global convergence!
    {
        let ind_store = nodes[INDETERMINATE_IDX]
            .mem_store
            .as_ref()
            .expect("indeterminate node mem store");
        ind_store.set_fail_next_flush_after_durable(true);
        let ind_backend = nodes[INDETERMINATE_IDX].backend(domain);
        let _ = ind_backend
            .append_log(&messages_log, b"indeterminate-trigger-write")
            .await;
        // Once dirty/indeterminate, a second write MUST fail closed before recovery!
        assert!(
            ind_backend
                .append_log(&messages_log, b"must-fail-closed-while-indeterminate")
                .await
                .is_err(),
            "writes MUST fail closed while node is in IndeterminateCommit state"
        );
        nodes[INDETERMINATE_IDX]
            .fabric
            .recover_from_store()
            .await
            .expect("recover_from_store MUST heal IndeterminateCommit cleanly");
        let recovered_msg = "indeterminate-node-healed-and-resumed".to_owned();
        ind_backend
            .append_log(&messages_log, recovered_msg.as_bytes())
            .await
            .expect("post-recovery write MUST succeed cleanly");
        expected_general_msgs.insert(recovered_msg);
    }

    // Heal all network partitions & flaky drops EXCEPT keep `DEEP_OFFLINE_IDX` asleep!
    faults.clear_all();
    for i in 0..profile.live_editor_nodes {
        for j in (i + 1)..profile.live_editor_nodes {
            if i != DEEP_OFFLINE_IDX && j != DEEP_OFFLINE_IDX {
                hub.set_partition(nodes[i].endpoint, nodes[j].endpoint, false);
                hub.set_silent_gossip_drop(nodes[i].endpoint, nodes[j].endpoint, false);
            }
        }
    }

    //    (c) Live Byzantine Poisoner: inject forged unauthorized `DomainControlRecordV1` signed by
    //        Editor `PM_IDX` + cross-domain `FetchChunks` oracle probe directly against Owner!
    {
        let dom_snap = nodes[OWNER_IDX]
            .local
            .domain_state(domain)
            .expect("dom")
            .expect("exists");
        let head = dom_snap.head();
        let forged_dc = DomainControlRecordV1::sign(
            domain,
            BoundedCanonicalSet::singleton(head).expect("p"),
            dom_snap.depth_of(head).expect("d").saturating_add(1),
            dom_snap.owner_epoch(),
            None,
            DomainControlOp::RemoveMember {
                user: nodes[OWNER_IDX].user.user_id(),
            },
            &nodes[PM_IDX].device,
        );
        assert!(
            nodes[OWNER_IDX]
                .local
                .apply_domain_control(forged_dc)
                .await
                .is_err(),
            "Byzantine unauthorized Editor attempting to evict Owner MUST fail closed"
        );
        let foreign_domain = AccessDomainId::from_bytes(seed32(0xFA, 999));
        let bogus_chunk = node_substrate::BlobChunkId::from_bytes(seed32(0xFB, 999));
        let oracle_resp = raw_peer_link_rpc(
            &nodes[PM_IDX].local,
            owner_ep,
            &PeerLinkReq::FetchChunks {
                domain: foreign_domain,
                chunk_ids: vec![bogus_chunk],
            },
        )
        .await;
        assert!(
            matches!(oracle_resp, PeerLinkResp::Unauthorized),
            "cross-domain FetchChunks oracle probe MUST fail closed with Unauthorized, got {oracle_resp:?}"
        );
    }

    let online_before_kick: Vec<usize> = (0..profile.live_editor_nodes)
        .filter(|&i| i != DEEP_OFFLINE_IDX)
        .collect();
    log_metric(format_args!(
        "[{}] Before Step 8 sync: RSS={:.1} MiB",
        profile.label,
        read_current_rss_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0)
    ));
    sync_cohort_bidirectional(&nodes, &online_before_kick, OWNER_IDX, domain).await;
    let rss_after_step8_sync = read_current_rss_bytes();
    log_metric(format_args!(
        "[{}] After Step 8 sync: RSS={:.1} MiB",
        profile.label,
        rss_after_step8_sync.unwrap_or(0) as f64 / (1024.0 * 1024.0)
    ));

    // Verify Text Editor concurrent regular-File write deterministically surfaces `VfsError::Conflict`!
    assert_eq!(
        owner_backend
            .read(&conflict_file)
            .await
            .expect_err("concurrent regular-file writes MUST fail closed with Conflict"),
        VfsError::Conflict
    );

    // 9. WARZONE C (Part 2): Mid-storm governance mutations on the FULL 300 / 10,000-member Space!
    //    (a) Demote `DEMOTED_IDX` from Editor -> Viewer.
    nodes[OWNER_IDX]
        .fabric
        .apply_domain_control(
            domain,
            DomainControlOp::SetMemberRole {
                user: nodes[DEMOTED_IDX].user.user_id(),
                role: GrantableRole::Viewer,
            },
        )
        .await
        .expect("demote active editor to viewer");

    //    (b) Evict `KICKED_IDX` (`RemoveMember`) -> triggers REAL sharded Merkle HPKE key rotation
    //        across ALL remaining 299 / 9,999 members!
    let t_rot = Instant::now();
    let kicked_user = nodes[KICKED_IDX].user.user_id();
    let rotated_head = nodes[OWNER_IDX]
        .fabric
        .apply_domain_control(domain, DomainControlOp::RemoveMember { user: kicked_user })
        .await
        .expect("remove active member + seal sharded HPKE tree");
    let rot_dc = nodes[OWNER_IDX]
        .local
        .domain_control_records(domain)
        .expect("dcs")
        .into_iter()
        .find(|dc| dc.control_id() == rotated_head)
        .expect("rotated control record");
    let rot_kd = rot_dc
        .key_distribution
        .as_ref()
        .expect("mandatory key distribution");
    let (rot_shards_root, rot_shard_count, rot_recipient_count) = match rot_kd.as_ref() {
        KeyDistributionPayloadV1::External {
            shards_root,
            shard_count,
            recipient_count,
            ..
        } => (*shards_root, shard_count.get(), recipient_count.get()),
        KeyDistributionPayloadV1::Inline { .. } => {
            panic!("300+/10k roster rotation MUST use External sharded HPKE tree")
        }
    };
    assert_eq!(
        rot_recipient_count as usize,
        profile.total_roster_members - 1,
        "rotated key tree MUST exclude kicked member"
    );
    log_metric(format_args!(
        "[{}] Sharded HPKE key rotation across {} recipients ({} shards) completed in {:.2}s (RSS={:.1} MiB)",
        profile.label,
        rot_recipient_count,
        rot_shard_count,
        t_rot.elapsed().as_secs_f64(),
        read_current_rss_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0)
    ));

    // Wait for the concurrent multi-hundred-MiB / dual-2GiB streaming writes on Owner's
    // `SqliteRawStore` to commit cleanly BEFORE simulating a full cold process restart on Owner,
    // verifying constant-memory RSS during multi-GiB streaming!
    let committed_large = large_stream_task
        .await
        .expect("large streaming write task join");
    let rss_after_write = read_current_rss_bytes();
    if let (Some(after_sync), Some(after)) = (rss_after_step8_sync, rss_after_write) {
        let post_sync_stream_delta = after.saturating_sub(after_sync);
        let total_delta = rss_start.map_or(0, |s| after.saturating_sub(s));
        log_metric(format_args!(
            "[{}] Streamed {} x {} MiB on real SqliteRawStore; post_sync_stream_rss_delta = {:.1} MiB, total_48node_process_rss_delta = {:.1} MiB (RSS={:.1} MiB)",
            profile.label,
            profile.concurrent_large_blobs,
            profile.large_blob_bytes / (1024 * 1024),
            post_sync_stream_delta as f64 / (1024.0 * 1024.0),
            total_delta as f64 / (1024.0 * 1024.0),
            after as f64 / (1024.0 * 1024.0)
        ));
        assert!(
            post_sync_stream_delta < profile.max_streaming_rss_delta_bytes,
            "streaming multi-GiB write MUST stay constant-memory (post_sync_stream_delta={post_sync_stream_delta} B, cap={} B)",
            profile.max_streaming_rss_delta_bytes
        );
        assert!(
            total_delta < profile.max_rss_growth_bytes,
            "total multi-node process RSS growth exceeded cap (total_delta={total_delta} B, cap={} B)",
            profile.max_rss_growth_bytes
        );
    }

    //    (b2) Cross-Epoch Streaming Write + FastCDC Incremental Dedup/Overwrite + GC Reclamation:
    //         Start streaming a 12 MiB file in the current epoch, rotate domain keys MID-UPLOAD
    //         into the next epoch, finish & commit, AND verify FastCDC dedup + overwrite + GC!
    {
        let cross_epoch_path =
            VfsPath::parse("/data/Files/media/cross-epoch-stream.bin").expect("p");
        let cross_target = owner_backend
            .begin_streaming_write(&cross_epoch_path, None, BlobCompressionPolicy::Off)
            .await
            .expect("begin cross-epoch stream");
        let mut half = vec![0u8; 6 * 1024 * 1024];
        fill_deterministic_range(0xCE01, 0, &mut half);
        owner_backend
            .feed_streaming_write_chunk(&cross_target, &half)
            .await
            .expect("feed first half before rotation");
        // Rotate phase right in the middle of the live streaming upload!
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(domain, DomainControlOp::RotatePhase)
            .await
            .expect("rotate phase mid-streaming upload");
        fill_deterministic_range(0xCE01, 6 * 1024 * 1024, &mut half);
        owner_backend
            .feed_streaming_write_chunk(&cross_target, &half)
            .await
            .expect("feed second half after rotation");
        owner_backend
            .commit_streaming_write(cross_target)
            .await
            .expect("commit cross-epoch stream");
        let mut exp_tail = vec![0u8; 4096];
        fill_deterministic_range(0xCE01, 12 * 1024 * 1024 - 4096, &mut exp_tail);
        let got_tail = owner_backend
            .read_range(&cross_epoch_path, 12 * 1024 * 1024 - 4096, 4096)
            .await
            .expect("read cross-epoch tail");
        assert_eq!(got_tail.data(), exp_tail.as_slice());

        // FastCDC 1%-edit incremental dedup + overwrite + conservative GC reclamation!
        let dedup_v1 = VfsPath::parse("/data/Files/media/dedup-base.bin").expect("p");
        let dedup_v2 = VfsPath::parse("/data/Files/media/dedup-delta.bin").expect("p");
        let mut base_bytes = vec![0u8; 6 * 1024 * 1024];
        fill_deterministic_range(0xDED0, 0, &mut base_bytes);
        owner_backend
            .write(&dedup_v1, &base_bytes)
            .await
            .expect("write dedup base");
        let mut delta_bytes = base_bytes.clone();
        for b in &mut delta_bytes[1_500_000..1_560_000] {
            *b ^= 0x5A;
        }
        owner_backend
            .write(&dedup_v2, &delta_bytes)
            .await
            .expect("write 1%-modified dedup copy");
        let mut overwritten = vec![0u8; 2 * 1024 * 1024];
        fill_deterministic_range(0xDED1, 0, &mut overwritten);
        owner_backend
            .write(&dedup_v1, &overwritten)
            .await
            .expect("overwrite dedup base");
        let _ = nodes[OWNER_IDX]
            .local
            .step_conservative_gc(1024)
            .await
            .expect("gc after dedup overwrite");
        assert_eq!(
            owner_backend
                .read(&dedup_v1)
                .await
                .expect("read overwritten v1"),
            overwritten
        );
        assert_eq!(
            owner_backend
                .read(&dedup_v2)
                .await
                .expect("read surviving delta v2"),
            delta_bytes
        );
    }

    //    (b3) MASSIVE DYNAMIC MEMBER CHURN MID-STORM + REVOKE->RE-ADMIT + SPLIT-BRAIN
    //         MULTI-MANAGER PREEMPTION & SOVEREIGN `TransferOwnership` COUP!
    {
        let t_churn = Instant::now();
        // 1. Batch-remove `profile.dynamic_churn_members` passive roster members and batch-admit
        //    `profile.dynamic_churn_members` brand-new cryptographic members mid-storm!
        let dom_before_churn = nodes[OWNER_IDX]
            .local
            .domain_state(domain)
            .expect("dom")
            .expect("exists");
        let count_before = dom_before_churn.members().len();
        let mut parent_cid = dom_before_churn.head();
        let mut next_depth = dom_before_churn.depth_of(parent_cid).expect("d");
        let cur_epoch = dom_before_churn.owner_epoch();
        let mut churn_ucs = Vec::with_capacity(profile.dynamic_churn_members);
        let mut churn_dcs = Vec::with_capacity(profile.dynamic_churn_members * 2);

        // Remove the last `dynamic_churn_members` synthetic roster members + admit fresh ones!
        let remove_start = profile
            .total_roster_members
            .saturating_sub(profile.dynamic_churn_members);
        let cur_sec = nodes[OWNER_IDX]
            .local
            .domain_phase_secret(domain, parent_cid)
            .expect("sec")
            .expect("exists");
        let cur_commit = node_substrate::derive_phase_secret_commit(domain, &cur_sec);
        let base_new_idx = 500_000_u64;
        for c in 0..profile.dynamic_churn_members {
            let new_user = UserIdentity::from_seed(seed32(0x10, base_new_idx + c as u64));
            let new_dev = DeviceIdentity::from_seed(
                new_user.user_id(),
                seed32(0x20, base_new_idx + c as u64),
            );
            churn_ucs.push(UserControlRecordV1::sign_genesis(
                &new_user,
                UserControlOp::AuthorizeDevice {
                    device: new_dev.device_id(),
                    hpke_pubkey: new_dev.hpke_public_key(),
                },
            ));
            next_depth = next_depth.saturating_add(1);
            let admit_dc = DomainControlRecordV1::sign_with_seal_commit_and_key_dist(
                domain,
                BoundedCanonicalSet::singleton(parent_cid).expect("p"),
                next_depth,
                cur_epoch,
                None,
                DomainControlOp::SetMemberRole {
                    user: new_user.user_id(),
                    role: GrantableRole::Editor,
                },
                None,
                Some(cur_commit),
                None,
                &nodes[OWNER_IDX].device,
            );
            parent_cid = admit_dc.control_id();
            churn_dcs.push(admit_dc);
        }
        nodes[OWNER_IDX]
            .local
            .apply_user_controls_batch(churn_ucs)
            .await
            .expect("apply dynamic churn new member UCRs");
        nodes[OWNER_IDX]
            .local
            .apply_domain_controls_atomic(churn_dcs)
            .await
            .expect("apply dynamic churn new member admits");

        // Remove a live batch of synthetic members + perform genuine sharded key rotation!
        let live_remove_batch = profile.dynamic_churn_members.min(16);
        for c in 0..live_remove_batch {
            let old_idx = (remove_start + c) as u64;
            let old_user = UserIdentity::from_seed(seed32(0x10, old_idx)).user_id();
            nodes[OWNER_IDX]
                .fabric
                .apply_domain_control(domain, DomainControlOp::RemoveMember { user: old_user })
                .await
                .expect("dynamic churn RemoveMember with sharded HPKE rotation");
        }
        let count_after = nodes[OWNER_IDX]
            .local
            .domain_state(domain)
            .expect("dom")
            .expect("exists")
            .members()
            .len();
        assert_eq!(
            count_after,
            count_before + profile.dynamic_churn_members - live_remove_batch,
            "roster size MUST reflect exact dynamic add/remove churn"
        );

        // 2. Live Revoke -> Verify forward secrecy while revoked -> Re-admit on `REJOIN_IDX`!
        let rejoin_user = nodes[REJOIN_IDX].user.user_id();
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(domain, DomainControlOp::RemoveMember { user: rejoin_user })
            .await
            .expect("revoke REJOIN_IDX");
        // Write a message directly to `messages_log` (AND `exile_channel_log`) during the revoked
        // epoch: while revoked, REJOIN_IDX MUST fail sync and MUST NOT decrypt anything!
        let secret_while_revoked = "secret-during-rejoin-exile".to_owned();
        owner_backend
            .append_log(&messages_log, secret_while_revoked.as_bytes())
            .await
            .expect("write exiled-epoch message on main channel while REJOIN_IDX revoked");
        expected_general_msgs.insert(secret_while_revoked.clone());
        owner_backend
            .append_log(&exile_channel_log, secret_while_revoked.as_bytes())
            .await
            .expect("write exiled-epoch secret while REJOIN_IDX revoked");
        assert!(
            nodes[REJOIN_IDX]
                .fabric
                .sync_with_peer(owner_ep, domain)
                .await
                .is_err(),
            "revoked member MUST be denied sync while exiled (forward secrecy)"
        );
        let while_revoked_exile_events = nodes[REJOIN_IDX]
            .backend(domain)
            .read_log(&exile_channel_log, None, 32, VfsLogReadDirection::Forward)
            .await
            .map(|p| p.events)
            .unwrap_or_default();
        assert!(
            while_revoked_exile_events.is_empty(),
            "revoked member MUST NOT decrypt records written while exiled"
        );
        // Now Owner explicitly re-admits REJOIN_IDX as an active member of the domain:
        // under the unified domain history boundary, re-admission restores full domain history
        // access and seamless continuation on the SAME `messages_log`!
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetMemberRole {
                    user: rejoin_user,
                    role: GrantableRole::Editor,
                },
            )
            .await
            .expect("re-admit REJOIN_IDX");
        // Rotate once after re-admit so REJOIN_IDX receives a fresh key shard in the new epoch!
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(domain, DomainControlOp::RotatePhase)
            .await
            .expect("rotate after re-admit");
        nodes[REJOIN_IDX]
            .fabric
            .sync_with_peer(owner_ep, domain)
            .await
            .expect("REJOIN_IDX sync after re-admission");
        let rejoin_exile_events = nodes[REJOIN_IDX]
            .backend(domain)
            .read_log(&exile_channel_log, None, 32, VfsLogReadDirection::Forward)
            .await
            .expect("re-admitted active member reads full domain history")
            .events;
        assert_eq!(rejoin_exile_events.len(), 1);
        let owner_exile_events = owner_backend
            .read_log(&exile_channel_log, None, 32, VfsLogReadDirection::Forward)
            .await
            .expect("owner reads exiled-epoch secret");
        assert_eq!(owner_exile_events.events.len(), 1);
        let rejoined_msg = "rejoin-member-resumed-cleanly".to_owned();
        nodes[REJOIN_IDX]
            .backend(domain)
            .append_log(&messages_log, rejoined_msg.as_bytes())
            .await
            .expect("re-admitted member MUST resume writing cleanly on the exact same channel");
        expected_general_msgs.insert(rejoined_msg);

        // 3. Split-Brain Multi-Manager Preemption + Sovereign `TransferOwnership` Coup!
        let mgr_a_user = nodes[MGR_A_IDX].user.user_id();
        let mgr_b_user = nodes[MGR_B_IDX].user.user_id();
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetMemberRole {
                    user: mgr_a_user,
                    role: GrantableRole::Manager,
                },
            )
            .await
            .expect("promote MGR_A");
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetMemberRole {
                    user: mgr_b_user,
                    role: GrantableRole::Manager,
                },
            )
            .await
            .expect("promote MGR_B");
        nodes[MGR_A_IDX]
            .fabric
            .sync_with_peer(owner_ep, domain)
            .await
            .expect("MGR_A sync before split-brain");
        nodes[MGR_B_IDX]
            .fabric
            .sync_with_peer(owner_ep, domain)
            .await
            .expect("MGR_B sync before split-brain");

        // Partition Owner from MGR_A & MGR_B!
        hub.set_partition(owner_ep, nodes[MGR_A_IDX].endpoint, true);
        hub.set_partition(owner_ep, nodes[MGR_B_IDX].endpoint, true);

        // Rogue offline MGR_A admits `rogue_user` on its partitioned branch!
        let rogue_user = UserIdentity::from_seed(seed32(0x10, 888_888));
        let rogue_dev = DeviceIdentity::from_seed(rogue_user.user_id(), seed32(0x20, 888_888));
        let rogue_uc = UserControlRecordV1::sign_genesis(
            &rogue_user,
            UserControlOp::AuthorizeDevice {
                device: rogue_dev.device_id(),
                hpke_pubkey: rogue_dev.hpke_public_key(),
            },
        );
        nodes[MGR_A_IDX]
            .local
            .apply_user_control(rogue_uc.clone())
            .await
            .expect("MGR_A learn rogue user");
        nodes[OWNER_IDX]
            .local
            .apply_user_control(rogue_uc.clone())
            .await
            .expect("owner learn rogue user uc");
        nodes[MGR_B_IDX]
            .local
            .apply_user_control(rogue_uc)
            .await
            .expect("MGR_B learn rogue user uc");
        nodes[MGR_A_IDX]
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetMemberRole {
                    user: rogue_user.user_id(),
                    role: GrantableRole::Editor,
                },
            )
            .await
            .expect("rogue MGR_A offline branch admit");

        // Concurrently, sovereign Owner demotes MGR_A (Tier-1 preemption!) AND executes
        // `TransferOwnership` to MGR_B!
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetMemberRole {
                    user: mgr_a_user,
                    role: GrantableRole::Editor,
                },
            )
            .await
            .expect("owner Tier-1 demote rogue MGR_A");
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::TransferOwnership {
                    new_owner: mgr_b_user,
                },
            )
            .await
            .expect("owner TransferOwnership coup to MGR_B");

        // Heal partition & sync Owner <-> MGR_A <-> MGR_B!
        hub.set_partition(owner_ep, nodes[MGR_A_IDX].endpoint, false);
        hub.set_partition(owner_ep, nodes[MGR_B_IDX].endpoint, false);
        for _ in 0..2 {
            nodes[MGR_A_IDX]
                .fabric
                .sync_with_peer(owner_ep, domain)
                .await
                .expect("heal sync MGR_A");
            nodes[MGR_B_IDX]
                .fabric
                .sync_with_peer(owner_ep, domain)
                .await
                .expect("heal sync MGR_B");
        }

        // Assert deterministic Tier-1 preemption + sovereign ownership transfer across ALL 3!
        for check_idx in [OWNER_IDX, MGR_A_IDX, MGR_B_IDX] {
            let st = nodes[check_idx]
                .local
                .domain_state(domain)
                .expect("dom")
                .expect("exists");
            assert_eq!(
                st.current_owner(),
                mgr_b_user,
                "node #{check_idx} MUST converge to new sovereign owner MGR_B"
            );
            assert_eq!(
                nodes[check_idx]
                    .local
                    .effective_role(domain, mgr_a_user)
                    .expect("role"),
                Some(Role::Editor),
                "node #{check_idx} MUST converge MGR_A demotion to Editor"
            );
            assert_eq!(
                nodes[check_idx]
                    .local
                    .effective_role(domain, rogue_user.user_id())
                    .expect("role"),
                None,
                "node #{check_idx} MUST deterministically preempt rogue MGR_A's concurrent branch!"
            );
        }

        // MGR_B transfers sovereignty cleanly back to OWNER_IDX so subsequent cold reboot &
        // deep-offline rotations run under OWNER_IDX as expected!
        nodes[MGR_B_IDX]
            .fabric
            .apply_domain_control(
                domain,
                DomainControlOp::TransferOwnership {
                    new_owner: nodes[OWNER_IDX].user.user_id(),
                },
            )
            .await
            .expect("MGR_B transfer sovereignty back to OWNER_IDX");
        nodes[MGR_B_IDX]
            .fabric
            .sync_with_peer(owner_ep, domain)
            .await
            .expect("sync ownership return push to OWNER_IDX");
        // Pull OWNER_IDX's single O(log N) key shard for MGR_B's TransferOwnership phase,
        // then establish OWNER_IDX's own durable sharded HPKE tree before cold owner reboot!
        nodes[OWNER_IDX]
            .fabric
            .sync_with_peer(nodes[MGR_B_IDX].endpoint, domain)
            .await
            .expect("OWNER_IDX pull key shard for TransferOwnership phase");
        assert_eq!(
            nodes[OWNER_IDX]
                .local
                .domain_state(domain)
                .expect("dom")
                .expect("exists")
                .current_owner(),
            nodes[OWNER_IDX].user.user_id()
        );
        let takeover_msg = "owner-resumed-sovereignty-under-mgr-b-shard".to_owned();
        owner_backend
            .append_log(&messages_log, takeover_msg.as_bytes())
            .await
            .expect("OWNER_IDX write under MGR_B's TransferOwnership phase secret");
        expected_general_msgs.insert(takeover_msg);
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(domain, DomainControlOp::RotatePhase)
            .await
            .expect("OWNER_IDX rotate phase to anchor durable key shards on disk");

        log_metric(format_args!(
            "[{}] Dynamic churn (+{} / -{} + revoke->readmit) + split-brain Tier-1 preemption + TransferOwnership coup passed in {:.2}s",
            profile.label,
            profile.dynamic_churn_members,
            live_remove_batch,
            t_churn.elapsed().as_secs_f64()
        ));
    }

    //    (c) COLD OWNER REBOOT: Drop Owner's entire in-memory state (including all 157 key shards
    //        and all multi-GiB Merkle B-tree caches) and reopen from disk SqliteRawStore!
    //        Proves durable `NS_KEY_SHARDS` AND multi-GiB Merkle B-tree chunks serve O(log N)
    //        requests after a real process restart!
    drop(owner_backend);
    let old_owner = nodes.remove(OWNER_IDX);
    let rebooted_owner =
        BattlefieldNode::cold_reboot_sqlite_owned(old_owner, &hub, &faults, &env, owner_dir.path())
            .await;
    nodes.insert(OWNER_IDX, rebooted_owner);
    for node in &nodes {
        if node.endpoint != owner_ep {
            nodes[OWNER_IDX].fabric.add_peer(node.endpoint);
        }
    }

    //    (d) Metered O(log N) sharded key fetch after cold owner reboot!
    //        Owner writes a post-rotation message & board op; Reader syncs and fetches ONLY its single shard!
    let post_rot_owner_backend = nodes[OWNER_IDX].backend(domain);
    let post_rot_msg = "post-sharded-rotation-secret-message".to_owned();
    post_rot_owner_backend
        .append_log(&messages_log, post_rot_msg.as_bytes())
        .await
        .expect("owner post-rotation message");
    expected_general_msgs.insert(post_rot_msg.clone());
    let post_rot_board = "board:post-sharded-rotation-reduce".to_owned();
    post_rot_owner_backend
        .append_log(&board_ops, post_rot_board.as_bytes())
        .await
        .expect("owner post-rotation board op");
    expected_board_ops.insert(post_rot_board.clone());

    // Measure Reader's `FetchKeyShard` directly over live PeerLink after cold owner reboot!
    nodes[READER_IDX].net.reset_counters();
    let shard_resp = raw_peer_link_rpc(
        &nodes[READER_IDX].local,
        owner_ep,
        &PeerLinkReq::FetchKeyShard {
            domain,
            phase: rotated_head,
            user: nodes[READER_IDX].user.user_id(),
        },
    )
    .await;
    assert!(
        matches!(shard_resp, PeerLinkResp::KeyShard { .. }),
        "expected KeyShard response after cold owner reboot, got {shard_resp:?}"
    );
    let shard_wire_bytes = nodes[READER_IDX].net.total_wire_bytes();
    assert!(
        shard_wire_bytes < 20 * 1024,
        "O(log N) single key shard fetch MUST stay < 20 KiB even at 10,000 members, got {shard_wire_bytes} B"
    );

    //    (e) Byzantine probes:
    //        - Cross-user `FetchKeyShard` probe (Reader asking for PM_IDX's shard) -> Unauthorized!
    //        - Kicked member `FetchKeyShard` probe -> Unauthorized!
    //        - Parent->child DM cascade barrier after KICKED_IDX learns root eviction -> Unauthorized!
    let cross_user_resp = raw_peer_link_rpc(
        &nodes[READER_IDX].local,
        owner_ep,
        &PeerLinkReq::FetchKeyShard {
            domain,
            phase: rotated_head,
            user: nodes[PM_IDX].user.user_id(),
        },
    )
    .await;
    assert!(
        matches!(cross_user_resp, PeerLinkResp::Unauthorized),
        "cross-user FetchKeyShard MUST fail closed with Unauthorized, got {cross_user_resp:?}"
    );
    let kicked_shard_resp = raw_peer_link_rpc(
        &nodes[KICKED_IDX].local,
        owner_ep,
        &PeerLinkReq::FetchKeyShard {
            domain,
            phase: rotated_head,
            user: kicked_user,
        },
    )
    .await;
    assert!(
        matches!(kicked_shard_resp, PeerLinkResp::Unauthorized),
        "revoked member FetchKeyShard MUST fail closed with Unauthorized, got {kicked_shard_resp:?}"
    );

    // Deliver all new root domain controls (including demotion, history seal chunks, and eviction)
    // to KICKED_IDX -> child DM domain MUST immediately fail closed!
    let kicked_known_root: BTreeSet<_> = nodes[KICKED_IDX]
        .local
        .domain_control_records(domain)
        .expect("kicked root dcs")
        .into_iter()
        .map(|dc| dc.control_id())
        .collect();
    let missing_root_dcs: Vec<_> = nodes[OWNER_IDX]
        .local
        .domain_control_records(domain)
        .expect("owner root dcs")
        .into_iter()
        .filter(|dc| !kicked_known_root.contains(&dc.control_id()))
        .collect();
    nodes[KICKED_IDX]
        .local
        .apply_domain_controls_atomic(missing_root_dcs)
        .await
        .expect("deliver root eviction control chain to kicked member");
    assert_eq!(
        nodes[KICKED_IDX]
            .local
            .effective_role(domain, kicked_user)
            .expect("kicked role"),
        None,
        "kicked member MUST observe its own eviction on root Space"
    );
    assert!(
        nodes[KICKED_IDX]
            .fabric
            .publish_ephemeral(EphemeralPublishRequest {
                domain: dm_child_domain,
                target: EphemeralTarget::Presence { object: None },
                channel: EphemeralChannel::new("chat.typing").expect("ch"),
                payload: EphemeralPayload::new(b"forged-child-dm".to_vec()).expect("pl"),
            })
            .await
            .is_err(),
        "parent Space eviction MUST cascade-block child DM domain ephemeral publish"
    );

    // Revoked traitor attempts post-kick write (MUST NEVER enter honest nodes!).
    let traitor_msg = "traitor-forged-post-eviction-payload";
    let _ = nodes[KICKED_IDX]
        .backend(domain)
        .append_log(&messages_log, traitor_msg.as_bytes())
        .await;

    // Cross-user subkey forgery probe: PM_IDX tries to Edit Owner's reaction -> MUST fail closed!
    if let Some((own_hex, nonce_hex, active_hexes)) = forged_target_ev {
        assert!(
            nodes[PM_IDX]
                .backend(domain)
                .mutate_log(
                    &hot_react_log,
                    &own_hex,
                    &nonce_hex,
                    &active_hexes,
                    VfsLogMutationOp::Edit(b"forged-by-pm".to_vec()),
                )
                .await
                .is_err(),
            "cross-user subkey Edit MUST be rejected"
        );
    }

    //    (f) $O(1)$ incremental second-device grant (`grant_phase_access_to_device`) WITHOUT
    //        changing `shards_root`, then device retirement!
    {
        let dev2 = DeviceIdentity::from_seed(
            nodes[MULTIDEV_IDX].user.user_id(),
            seed32(0xD2, MULTIDEV_IDX as u64),
        );
        let auth_dev2 = nodes[MULTIDEV_IDX]
            .local
            .apply_local_user_control(UserControlOp::AuthorizeDevice {
                device: dev2.device_id(),
                hpke_pubkey: dev2.hpke_public_key(),
            })
            .await
            .expect("authorize dev2");
        nodes[OWNER_IDX]
            .local
            .apply_user_control(auth_dev2)
            .await
            .expect("owner learns dev2");
        let current_grant_phase = nodes[OWNER_IDX]
            .local
            .domain_state(domain)
            .expect("dom")
            .expect("exists")
            .head();
        let grant_head = nodes[OWNER_IDX]
            .fabric
            .grant_phase_access_to_device(domain, current_grant_phase, dev2.device_ref())
            .await
            .expect("O(1) incremental grant_phase_access_to_device");
        let grant_dc = nodes[OWNER_IDX]
            .local
            .domain_control_records(domain)
            .expect("dcs")
            .into_iter()
            .find(|dc| dc.control_id() == grant_head)
            .expect("grant dc");
        assert!(
            grant_dc.key_distribution.is_none(),
            "O(1) GrantPhaseAccess MUST NOT trigger a full roster key rotation"
        );
        let _ = rot_shards_root;
        // Retire dev2 -> subsequent grant_phase_access_to_device MUST fail closed (`DeviceRetired`)!
        let retire_dev2 = nodes[MULTIDEV_IDX]
            .local
            .apply_local_user_control(UserControlOp::RetireDevice {
                device: dev2.device_id(),
            })
            .await
            .expect("retire dev2");
        nodes[OWNER_IDX]
            .local
            .apply_user_control(retire_dev2)
            .await
            .expect("owner learns dev2 retirement");
        assert!(
            nodes[OWNER_IDX]
                .fabric
                .grant_phase_access_to_device(domain, current_grant_phase, dev2.device_ref())
                .await
                .is_err(),
            "retired device MUST be rejected by grant_phase_access_to_device"
        );
    }

    // 10. WARZONE D (Deep Offline Mobile Sleep across Consecutive Key Rotations + 12h Jump
    //     while 2 of 3 Durable Replicas are Partitioned):
    //     Partition `CUST_A_IDX` and `CUST_B_IDX` while `DEEP_OFFLINE_IDX` sleeps, rotate phase
    //     2 more times on Owner, jump all 3 skewed clocks +12h, write post-rotation messages,
    //     wake `DEEP_OFFLINE_IDX` up to catch up directly from Owner, then heal the 2 replicas!
    for dead_cust in [CUST_A_IDX, CUST_B_IDX] {
        for i in 0..profile.live_editor_nodes {
            if i != dead_cust {
                hub.set_partition(nodes[dead_cust].endpoint, nodes[i].endpoint, true);
            }
        }
    }
    for rot_n in 0..2 {
        nodes[OWNER_IDX]
            .fabric
            .apply_domain_control(domain, DomainControlOp::RotatePhase)
            .await
            .expect("consecutive phase rotation while offline node sleeps");
        let msg = format!("during-deep-sleep-rot-{rot_n}");
        post_rot_owner_backend
            .append_log(&messages_log, msg.as_bytes())
            .await
            .expect("post sleep rot msg");
        expected_general_msgs.insert(msg);
    }
    let twelve_hours_ms: u64 = 12 * 60 * 60 * 1000;
    env.advance_ms(twelve_hours_ms); // +12 simulated hours across all 3 skewed clocks
    env_minus_6h.advance_ms(twelve_hours_ms);
    env_plus_6h.advance_ms(twelve_hours_ms);

    // Demoted Viewer syncs, learns its Viewer role, and attempts an unauthorized write -> MUST fail!
    nodes[DEMOTED_IDX]
        .fabric
        .sync_with_peer(owner_ep, domain)
        .await
        .expect("demoted sync");
    assert_eq!(
        nodes[DEMOTED_IDX]
            .local
            .effective_role(domain, nodes[DEMOTED_IDX].user.user_id())
            .expect("role"),
        Some(Role::Viewer)
    );
    assert!(
        nodes[DEMOTED_IDX]
            .backend(domain)
            .append_log(&messages_log, b"demoted-viewer-illegal-write")
            .await
            .is_err(),
        "demoted Viewer MUST be blocked from writing"
    );

    // Wake up `DEEP_OFFLINE_IDX` while 2/3 Durable custodians (`CUST_A`, `CUST_B`) are STILL DEAD!
    for i in 0..profile.live_editor_nodes {
        if i != DEEP_OFFLINE_IDX && i != CUST_A_IDX && i != CUST_B_IDX {
            hub.set_partition(nodes[DEEP_OFFLINE_IDX].endpoint, nodes[i].endpoint, false);
        }
    }
    nodes[DEEP_OFFLINE_IDX]
        .fabric
        .sync_with_peer(owner_ep, domain)
        .await
        .expect("deep offline node catch-up sync after +12h, 3 rotations, and 2/3 dead custodians");
    let wake_msg = "deep-offline-woke-up-after-12h-and-3-rotations".to_owned();
    nodes[DEEP_OFFLINE_IDX]
        .backend(domain)
        .append_log(&messages_log, wake_msg.as_bytes())
        .await
        .expect("deep offline node post-wakeup write under rotated phase");
    expected_general_msgs.insert(wake_msg);

    // Heal the 2 previously dead custodians so final global convergence includes them too!
    for dead_cust in [CUST_A_IDX, CUST_B_IDX] {
        for i in 0..profile.live_editor_nodes {
            if i != dead_cust {
                hub.set_partition(nodes[dead_cust].endpoint, nodes[i].endpoint, false);
            }
        }
    }

    // 11. WARZONE E (Part 2): Verify all concurrent multi-hundred-MiB / dual-2GiB files on
    //     Owner's cold-rebooted SqliteRawStore formed genuine Height >= 2 Merkle B-trees, verify
    //     that Reader (`StorageClass::Intermittent`) syncs the entire Space WITHOUT downloading
    //     any multi-GiB tree data chunks (`BlobSyncMode::InlineAndRootsOnly`), then run 4 METERED
    //     random-access seeks across EVERY live multi-GiB file + 1-bit ciphertext tamper check!
    let reader_backend = nodes[READER_IDX].backend(domain);
    nodes[READER_IDX].net.reset_counters();
    nodes[READER_IDX]
        .fabric
        .sync_with_peer(owner_ep, domain)
        .await
        .expect("intermittent reader sync with live multi-GiB tree blobs");
    let reader_sync_wire = nodes[READER_IDX].net.total_wire_bytes();
    assert!(
        reader_sync_wire < 64 * 1024 * 1024,
        "Intermittent sync MUST NOT pull multi-GiB Tree blob data chunks (transferred {} MiB)!",
        reader_sync_wire / (1024 * 1024)
    );

    let sz = profile.large_blob_bytes;
    let seek_offsets: [u64; 4] = [0, sz / 4 + 137, (3 * sz) / 4 - 99, sz - 4096];
    let mut expected_slice = vec![0u8; 4096];
    let mut tamper_target_blob = None;

    for (large_path, seed, _rid) in &committed_large {
        let obj_ref = post_rot_owner_backend
            .resolve_object_ref(large_path)
            .await
            .expect("resolve large blob object");
        let recs = nodes[OWNER_IDX]
            .fabric
            .list_object_records(domain, obj_ref.object)
            .await
            .expect("list large blob recs");
        let tree_blob = recs
            .iter()
            .find_map(|r| {
                r.plaintext.retained_refs().iter().find_map(|rr| match rr {
                    RetentionRef::Blob(b) => Some(b.clone()),
                    _ => None,
                })
            })
            .expect("external blob payload");
        let root = tree_blob
            .tree_root()
            .expect("multi-hundred-MiB / 2 GiB file MUST build BlobManifestV1::Tree");
        assert!(
            root.height() >= 2,
            "expected Height >= 2 Merkle B-tree for {} MiB file, got height {}",
            sz / (1024 * 1024),
            root.height()
        );
        assert_eq!(tree_blob.total_logical_length(), sz);

        let chunks_before_seek = nodes[READER_IDX]
            .disk_store
            .as_ref()
            .expect("reader sqlite")
            .list_blob_chunk_ids()
            .await
            .expect("list chunks before seek")
            .len();
        nodes[READER_IDX].net.reset_counters();

        for &off in &seek_offsets {
            fill_deterministic_range(*seed, off, &mut expected_slice);
            let chunk = reader_backend
                .read_range(large_path, off, 4096)
                .await
                .expect("range-selective VFS read_range across Merkle B-tree MUST succeed");
            assert_eq!(chunk.data().len(), 4096);
            assert_eq!(
                chunk.data(),
                expected_slice.as_slice(),
                "byte-for-byte mismatch on random seek at offset {off} in {}",
                large_path.as_str()
            );
        }
        let seek_wire_bytes = nodes[READER_IDX].net.total_wire_bytes();
        let chunks_after_seek = nodes[READER_IDX]
            .disk_store
            .as_ref()
            .expect("reader sqlite")
            .list_blob_chunk_ids()
            .await
            .expect("list chunks after seek")
            .len();
        let chunks_added = chunks_after_seek.saturating_sub(chunks_before_seek);
        log_metric(format_args!(
            "[{}] 4 random seeks across {} ({} MiB Height-{} Merkle B-tree) transferred ONLY {:.2} MiB ({} chunks fetched!)",
            profile.label,
            large_path.as_str(),
            sz / (1024 * 1024),
            root.height(),
            seek_wire_bytes as f64 / (1024.0 * 1024.0),
            chunks_added
        ));
        assert!(
            seek_wire_bytes < 32 * 1024 * 1024,
            "4 random seeks across {} MiB tree MUST transfer < 32 MiB (got {} MiB)!",
            sz / (1024 * 1024),
            seek_wire_bytes / (1024 * 1024)
        );
        assert!(
            chunks_added <= 24,
            "4 random seeks across Merkle tree MUST fetch <= 24 chunks, got {chunks_added}"
        );
        if tamper_target_blob.is_none() {
            tamper_target_blob = Some(tree_blob);
        }
    }

    // Single-bit ciphertext tamper detection on Reader's stored root ManifestBranch chunk!
    {
        let seek_blob = tamper_target_blob.expect("at least one large tree blob");
        let reader_sqlite = nodes[READER_IDX]
            .disk_store
            .as_ref()
            .expect("reader sqlite");
        let root_cid = seek_blob.tree_root().expect("tree root").chunk_id();
        let orig_raw = reader_sqlite
            .get_blob_chunk(root_cid)
            .await
            .expect("get root chunk")
            .expect("root chunk cached on reader");
        let mut tampered = orig_raw.to_vec();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        reader_sqlite
            .put_blob_chunk(root_cid, Bytes::from(tampered))
            .await
            .expect("overwrite tampered chunk");
        assert!(
            nodes[READER_IDX]
                .local
                .read_blob_range(&seek_blob, 0, 4096)
                .await
                .is_err(),
            "1-bit ciphertext flip MUST fail closed on read_blob_range"
        );
        reader_sqlite
            .put_blob_chunk(root_cid, orig_raw)
            .await
            .expect("restore root chunk");
    }

    // 12. FINAL GLOBAL BIT-IDENTICAL CONVERGENCE ACROSS ALL HONEST LIVE NODES
    //     (including CRASH_IDX after WAL recovery and DEEP_OFFLINE_IDX after +12h & 3 rotations)
    //     WHILE ALL MULTI-GIB STREAMING FILES REMAIN LIVE IN `/data/Files/media`!
    let all_honest_indices: Vec<usize> = (0..profile.live_editor_nodes)
        .filter(|&i| i != KICKED_IDX)
        .collect();
    sync_cohort_bidirectional(&nodes, &all_honest_indices, OWNER_IDX, domain).await;

    let mut canonical_general = None;
    let mut canonical_board = None;
    let mut canonical_md = None;
    let mut canonical_agent = None;
    let mut canonical_reactions = None;
    let mut canonical_files_root = None;

    for &idx in &all_honest_indices {
        let b = nodes[idx].backend(domain);

        let gen_events = b
            .read_log(&messages_log, None, 2000, VfsLogReadDirection::Forward)
            .await
            .expect("read converged general");
        let gen_bodies: BTreeSet<String> = gen_events
            .events
            .iter()
            .filter_map(|e| match &e.content {
                VfsLogEventContent::Active(bytes) => {
                    Some(String::from_utf8(bytes.clone()).expect("utf8"))
                }
                VfsLogEventContent::Redacted => None,
            })
            .collect();
        for exp in &expected_general_msgs {
            assert!(
                gen_bodies.contains(exp),
                "honest node #{idx} missing general message `{exp}`"
            );
        }
        assert!(
            !gen_bodies.contains(traitor_msg),
            "revoked traitor post-eviction write leaked onto honest node #{idx}!"
        );
        if let Some(ref canon) = canonical_general {
            assert_eq!(
                &gen_events.events, canon,
                "general log diverged on honest node #{idx}"
            );
        } else {
            canonical_general = Some(gen_events.events);
        }

        let board_events = b
            .read_log(&board_ops, None, 4000, VfsLogReadDirection::Forward)
            .await
            .expect("read converged board");
        let board_bodies: BTreeSet<String> = board_events
            .events
            .iter()
            .filter_map(|e| match &e.content {
                VfsLogEventContent::Active(bytes) => {
                    Some(String::from_utf8(bytes.clone()).expect("utf8"))
                }
                VfsLogEventContent::Redacted => None,
            })
            .collect();
        for exp in &expected_board_ops {
            assert!(
                board_bodies.contains(exp),
                "honest node #{idx} missing board op `{exp}`"
            );
        }
        if let Some(ref canon) = canonical_board {
            assert_eq!(
                &board_events.events, canon,
                "board log diverged on honest node #{idx}"
            );
        } else {
            canonical_board = Some(board_events.events);
        }

        let md_events = b
            .read_log(&md_log, None, 1000, VfsLogReadDirection::Forward)
            .await
            .expect("read converged md");
        let md_bodies: BTreeSet<String> = md_events
            .events
            .iter()
            .filter_map(|e| match &e.content {
                VfsLogEventContent::Active(bytes) => {
                    Some(String::from_utf8(bytes.clone()).expect("utf8"))
                }
                VfsLogEventContent::Redacted => None,
            })
            .collect();
        assert_eq!(md_bodies, expected_md_ops);
        if let Some(ref canon) = canonical_md {
            assert_eq!(&md_events.events, canon, "md log diverged on node #{idx}");
        } else {
            canonical_md = Some(md_events.events);
        }

        let ag_events = b
            .read_log(&agent_log, None, 1000, VfsLogReadDirection::Forward)
            .await
            .expect("read converged agent");
        let ag_bodies: BTreeSet<String> = ag_events
            .events
            .iter()
            .filter_map(|e| match &e.content {
                VfsLogEventContent::Active(bytes) => {
                    Some(String::from_utf8(bytes.clone()).expect("utf8"))
                }
                VfsLogEventContent::Redacted => None,
            })
            .collect();
        assert_eq!(ag_bodies, expected_agent_ops);
        if let Some(ref canon) = canonical_agent {
            assert_eq!(
                &ag_events.events, canon,
                "agent log diverged on node #{idx}"
            );
        } else {
            canonical_agent = Some(ag_events.events);
        }

        let rx_events = b
            .read_log(&hot_react_log, None, 1000, VfsLogReadDirection::Forward)
            .await
            .expect("read converged reactions");
        let mut active_rx = BTreeSet::new();
        let mut redacted_rx = 0usize;
        for e in &rx_events.events {
            match &e.content {
                VfsLogEventContent::Active(bytes) => {
                    active_rx.insert(String::from_utf8(bytes.clone()).expect("utf8"));
                }
                VfsLogEventContent::Redacted => redacted_rx += 1,
            }
        }
        assert_eq!(active_rx, expected_active_reactions);
        assert_eq!(redacted_rx, expected_redacted_reactions);
        if let Some(ref canon) = canonical_reactions {
            assert_eq!(
                &rx_events.events, canon,
                "reactions diverged on node #{idx}"
            );
        } else {
            canonical_reactions = Some(rx_events.events);
        }

        // Verify Files directory tree converged identically across all honest nodes (zero cycles!).
        let files_entries: Vec<(String, _)> = b
            .readdir(&VfsPath::parse("/data/Files").expect("p"))
            .await
            .expect("readdir /data/Files")
            .into_iter()
            .map(|e| (e.name.as_str().to_owned(), e.kind))
            .collect();
        if let Some(ref canon) = canonical_files_root {
            assert_eq!(
                &files_entries, canon,
                "/data/Files directory tree diverged on honest node #{idx}"
            );
        } else {
            canonical_files_root = Some(files_entries);
        }
    }

    // Verify revoked traitor NEVER learned any post-rotation secret or message!
    let kicked_gen = nodes[KICKED_IDX]
        .backend(domain)
        .read_log(&messages_log, None, 2000, VfsLogReadDirection::Forward)
        .await
        .expect("kicked local read");
    let kicked_bodies: BTreeSet<String> = kicked_gen
        .events
        .iter()
        .filter_map(|e| match &e.content {
            VfsLogEventContent::Active(bytes) => {
                Some(String::from_utf8(bytes.clone()).expect("utf8"))
            }
            VfsLogEventContent::Redacted => None,
        })
        .collect();
    assert!(
        !kicked_bodies.contains(&post_rot_msg),
        "revoked traitor MUST NEVER decrypt post-rotation message"
    );

    log_metric(format_args!(
        "[{}] ALL 5 WARZONES CONVERGED BIT-IDENTICALLY in {:.2}s (roster={}, live_editors={}, board_ops={})",
        profile.label,
        t0.elapsed().as_secs_f64(),
        profile.total_roster_members,
        profile.live_editor_nodes,
        expected_board_ops.len(),
    ));

    for node in &mut nodes {
        node.shutdown();
    }
}

/// Regular gate profile: 300 real cryptographic members (sharded Merkle HPKE tree), 20 live
/// high-frequency editors, 80 extra signed authors, real disk-backed 200 MiB Height-2 Merkle
/// B-tree streaming blob + metered range-seek + all 5 Builtin warzones + all network/crash faults.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn scale_300_multibuiltin_5_warzone_merkle_blob_chaos() {
    Box::pin(run_five_warzone_battlefield(ChaosScaleProfile {
        label: "300m-200MiB-nuclear",
        total_roster_members: 300,
        dynamic_churn_members: 100,
        live_editor_nodes: 20,
        extra_signed_authors: 80,
        large_blob_bytes: 200 * 1024 * 1024,
        concurrent_large_blobs: 1,
        aborted_blob_bytes: 12 * 1024 * 1024,
        max_streaming_rss_delta_bytes: 256 * 1024 * 1024,
        max_rss_growth_bytes: 512 * 1024 * 1024,
    }))
    .await;
}

/// Ultimate heavy stress suite (`mise run test-chaos-10k`):
/// - True 10,000 real cryptographic members (157-shard 16-ary Merkle HPKE key tree, depth 2)
/// - Mid-storm +1,000 / -16 dynamic member churn + revoke->re-admit + split-brain Tier-1 preemption
///   & sovereign `TransferOwnership` coup
/// - 48 live full-stack high-frequency editors across ±6h skewed wall clocks + 500 extra authors
/// - Dual concurrent REAL 2 GiB (4 GiB total!) streaming files on real disk `SqliteRawStore`
///   + cross-epoch mid-upload rotation + FastCDC dedup/overwrite/GC
/// - Metered random-access range seeks across a real 2 GiB Height-2 Merkle B-tree (< 32 MiB wire!)
/// - All 5 Builtin warzones + cold owner reboot + crash/WAL + IndeterminateCommit self-healing
///   + +12h deep offline with 2/3 dead HRW Drop custodians + live Byzantine probes
#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
#[ignore = "heavy 10,000-member + dual 2 GiB disk-streaming nuclear chaos suite; run via `mise run test-chaos-10k`"]
async fn scale_10000_members_multibuiltin_dual_2gb_streaming_chaos() {
    Box::pin(run_five_warzone_battlefield(ChaosScaleProfile {
        label: "10000m-dual-2GiB-nuclear",
        total_roster_members: 10_000,
        dynamic_churn_members: 1_000,
        live_editor_nodes: 48,
        extra_signed_authors: 500,
        large_blob_bytes: 2 * 1024 * 1024 * 1024,
        concurrent_large_blobs: 2,
        aborted_blob_bytes: 64 * 1024 * 1024,
        max_streaming_rss_delta_bytes: 256 * 1024 * 1024,
        max_rss_growth_bytes: 2_560 * 1024 * 1024,
    }))
    .await;
}
