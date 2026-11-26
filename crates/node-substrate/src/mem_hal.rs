//! Deterministic in-memory HAL implementations (`InMemoryRawNet`, `InMemoryRawStore`,
//! `InMemoryKey`, `DeterministicEnv`) enabling Stage 2A vertical-slice tests and DST chaos
//! (including silent Gossip drops with zero `Lagged`, network partitions, and crash/restart).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use replica_kernel::{BlobChunkId, EndpointId, TopicId};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use zeroize::Zeroizing;

use crate::hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, InboundRawStream, KeyHostSecurityTier,
    KeyPort, KeyRange, KvNamespace, KvPage, KvWriteOp, MeshEvent, PageCursor, RawNetPort,
    RawStorePort,
};

// ==================== In-Memory ByteStream Pair ====================

struct ChannelByteStream {
    tx: mpsc::UnboundedSender<Bytes>,
    rx: AsyncMutex<mpsc::UnboundedReceiver<Bytes>>,
    closed: Mutex<bool>,
}

impl ChannelByteStream {
    fn pair() -> (Box<dyn ByteStream>, Box<dyn ByteStream>) {
        let (tx_a, rx_b) = mpsc::unbounded_channel();
        let (tx_b, rx_a) = mpsc::unbounded_channel();
        let a = Self {
            tx: tx_a,
            rx: AsyncMutex::new(rx_a),
            closed: Mutex::new(false),
        };
        let b = Self {
            tx: tx_b,
            rx: AsyncMutex::new(rx_b),
            closed: Mutex::new(false),
        };
        (Box::new(a), Box::new(b))
    }
}

impl ByteStream for ChannelByteStream {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let is_closed = self.closed.lock().map(|g| *g).unwrap_or(true);
            if is_closed {
                return Err(HalError::Closed);
            }
            self.tx.send(frame).map_err(|_| HalError::Closed)
        })
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            Ok(rx.recv().await)
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.closed.lock() {
                *g = true;
            }
        })
    }
}

// ==================== In-Memory Raw Network Hub ====================

struct HubNode {
    mesh_tx: mpsc::UnboundedSender<MeshEvent>,
    inbound_stream_tx: mpsc::UnboundedSender<InboundRawStream>,
    topics: BTreeSet<TopicId>,
}

#[derive(Default)]
struct HubState {
    nodes: BTreeMap<EndpointId, HubNode>,
    /// Directed pairs `(from, to)` that are currently network-partitioned (blocks streams & gossip).
    partitioned: BTreeSet<(EndpointId, EndpointId)>,
    /// When true for `(from, to)`, Gossip messages are SILENTLY dropped with ZERO `Lagged` event!
    silent_gossip_drop: BTreeSet<(EndpointId, EndpointId)>,
    /// Counters for assertions (e.g. verifying zero redundant Sync streams!).
    streams_opened: BTreeMap<(EndpointId, EndpointId), u64>,
    gossip_dropped_count: u64,
}

#[derive(Clone, Default)]
pub struct InMemoryNetHub {
    state: Arc<Mutex<HubState>>,
}

impl InMemoryNetHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_endpoint(&self, endpoint: EndpointId) -> Arc<InMemoryRawNet> {
        let (mesh_tx, mesh_rx) = mpsc::unbounded_channel();
        let (stream_tx, stream_rx) = mpsc::unbounded_channel();
        if let Ok(mut st) = self.state.lock() {
            st.nodes.insert(
                endpoint,
                HubNode {
                    mesh_tx,
                    inbound_stream_tx: stream_tx,
                    topics: BTreeSet::new(),
                },
            );
        }
        Arc::new(InMemoryRawNet {
            endpoint,
            hub: self.clone(),
            mesh_rx: AsyncMutex::new(mesh_rx),
            stream_rx: AsyncMutex::new(stream_rx),
            max_frame_bytes: 48 * 1024,
        })
    }

    /// Simulates bidirectional network partition between `a` and `b`.
    pub fn set_partition(&self, a: EndpointId, b: EndpointId, partitioned: bool) {
        if let Ok(mut st) = self.state.lock() {
            if partitioned {
                st.partitioned.insert((a, b));
                st.partitioned.insert((b, a));
            } else {
                st.partitioned.remove(&(a, b));
                st.partitioned.remove(&(b, a));
            }
        }
    }

    /// Injects silent Gossip frame drops between `a` and `b` with ZERO `Lagged` notification!
    pub fn set_silent_gossip_drop(&self, a: EndpointId, b: EndpointId, drop: bool) {
        if let Ok(mut st) = self.state.lock() {
            if drop {
                st.silent_gossip_drop.insert((a, b));
                st.silent_gossip_drop.insert((b, a));
            } else {
                st.silent_gossip_drop.remove(&(a, b));
                st.silent_gossip_drop.remove(&(b, a));
            }
        }
    }

    pub fn silent_gossip_dropped_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.gossip_dropped_count)
            .unwrap_or(0)
    }

    pub fn streams_opened_count(&self, from: EndpointId, to: EndpointId) -> u64 {
        self.state
            .lock()
            .map(|st| st.streams_opened.get(&(from, to)).copied().unwrap_or(0))
            .unwrap_or(0)
    }
}

pub struct InMemoryRawNet {
    endpoint: EndpointId,
    hub: InMemoryNetHub,
    mesh_rx: AsyncMutex<mpsc::UnboundedReceiver<MeshEvent>>,
    stream_rx: AsyncMutex<mpsc::UnboundedReceiver<InboundRawStream>>,
    max_frame_bytes: usize,
}

impl InMemoryRawNet {
    /// Non-blocking pop of the next queued mesh event for deterministic DST event scheduling.
    pub fn try_pop_mesh_event(&self) -> Option<MeshEvent> {
        self.mesh_rx
            .try_lock()
            .ok()
            .and_then(|mut rx| rx.try_recv().ok())
    }
}

impl RawNetPort for InMemoryRawNet {
    fn local_endpoint_id(&self) -> EndpointId {
        self.endpoint
    }

    fn max_mesh_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    fn join_topic(
        &self,
        topic: TopicId,
        _bootstrap_peers: Vec<EndpointId>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut notify = Vec::new();
            if let Ok(mut st) = self.hub.state.lock() {
                if let Some(me) = st.nodes.get_mut(&self.endpoint) {
                    me.topics.insert(topic);
                }
                let peers: Vec<EndpointId> = st
                    .nodes
                    .iter()
                    .filter(|(id, n)| **id != self.endpoint && n.topics.contains(&topic))
                    .map(|(id, _)| *id)
                    .collect();
                for peer in peers {
                    if st.partitioned.contains(&(self.endpoint, peer)) {
                        continue;
                    }
                    if let Some(p) = st.nodes.get(&peer) {
                        notify.push((
                            p.mesh_tx.clone(),
                            MeshEvent::NeighborUp {
                                topic,
                                peer: self.endpoint,
                            },
                        ));
                    }
                    if let Some(me) = st.nodes.get(&self.endpoint) {
                        notify.push((me.mesh_tx.clone(), MeshEvent::NeighborUp { topic, peer }));
                    }
                }
            }
            for (tx, ev) in notify {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "peer receiver may have shut down in test harness"
                )]
                let _ = tx.send(ev);
            }
            Ok(())
        })
    }

    fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if let Ok(mut st) = self.hub.state.lock()
                && let Some(me) = st.nodes.get_mut(&self.endpoint)
            {
                me.topics.remove(&topic);
            }
            Ok(())
        })
    }

    fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if frame.len() > self.max_frame_bytes {
                return Err(HalError::Net(
                    "gossip frame exceeds max_mesh_frame_bytes".into(),
                ));
            }
            let mut deliveries = Vec::new();
            if let Ok(mut st) = self.hub.state.lock() {
                let peers: Vec<EndpointId> = st
                    .nodes
                    .iter()
                    .filter(|(id, n)| **id != self.endpoint && n.topics.contains(&topic))
                    .map(|(id, _)| *id)
                    .collect();
                for peer in peers {
                    if st.partitioned.contains(&(self.endpoint, peer)) {
                        continue;
                    }
                    if st.silent_gossip_drop.contains(&(self.endpoint, peer)) {
                        // Silently drop with ZERO Lagged event!
                        st.gossip_dropped_count = st.gossip_dropped_count.saturating_add(1);
                        continue;
                    }
                    if let Some(node) = st.nodes.get(&peer) {
                        deliveries.push((
                            node.mesh_tx.clone(),
                            MeshEvent::Message {
                                topic,
                                from: self.endpoint,
                                frame: frame.clone(),
                            },
                        ));
                    }
                }
            }
            for (tx, ev) in deliveries {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort gossip delivery"
                )]
                let _ = tx.send(ev);
            }
            Ok(())
        })
    }

    fn next_mesh_event(&self) -> HalFuture<'_, Option<MeshEvent>> {
        Box::pin(async move {
            let mut rx = self.mesh_rx.lock().await;
            rx.recv().await
        })
    }

    fn open_raw_stream(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        Box::pin(async move {
            let (client_stream, server_stream) = ChannelByteStream::pair();
            let inbound_tx = {
                let mut st = self
                    .hub
                    .state
                    .lock()
                    .map_err(|_| HalError::Net("hub lock poisoned".into()))?;
                if st.partitioned.contains(&(self.endpoint, peer)) {
                    return Err(HalError::Net("network partitioned".into()));
                }
                let tx = st
                    .nodes
                    .get(&peer)
                    .ok_or_else(|| HalError::Net("peer offline".into()))?
                    .inbound_stream_tx
                    .clone();
                let count = st.streams_opened.entry((self.endpoint, peer)).or_insert(0);
                *count = count.saturating_add(1);
                tx
            };
            inbound_tx
                .send(InboundRawStream {
                    peer: self.endpoint,
                    alpn,
                    stream: server_stream,
                })
                .map_err(|_| HalError::Closed)?;
            Ok(client_stream)
        })
    }

    fn accept_raw_stream(&self) -> HalFuture<'_, Option<InboundRawStream>> {
        Box::pin(async move {
            let mut rx = self.stream_rx.lock().await;
            rx.recv().await
        })
    }

    fn disconnect_endpoint(&self, _peer: EndpointId) -> HalFuture<'_, ()> {
        Box::pin(async {})
    }
}

// ==================== In-Memory ACID RawStorePort with Crash/Restart ====================

#[derive(Clone, Default)]
struct StoreData {
    kv: BTreeMap<(KvNamespace, Vec<u8>), Bytes>,
    blobs: BTreeMap<BlobChunkId, Bytes>,
}

#[derive(Default)]
struct InMemoryStoreInner {
    live: StoreData,
    durable: StoreData,
    fail_next_commit: bool,
    fail_next_flush: bool,
}

#[derive(Clone, Default)]
pub struct InMemoryRawStore {
    inner: Arc<Mutex<InMemoryStoreInner>>,
}

impl InMemoryRawStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fault injection: makes the next `commit_batch` fail atomically without modifying `live` (P1-4.4).
    pub fn set_fail_next_commit(&self, fail: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.fail_next_commit = fail;
        }
    }

    /// Fault injection: makes the next `flush_durable` fail before updating `durable` (P1-4.4).
    pub fn set_fail_next_flush(&self, fail: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.fail_next_flush = fail;
        }
    }

    /// Simulates sudden power-loss crash: discards any unflushed writes and returns a fresh store
    /// handle initialized strictly from the last `flush_durable()` durable snapshot!
    pub fn crash_and_recover(&self) -> Self {
        let recovered = self
            .inner
            .lock()
            .map(|st| st.durable.clone())
            .unwrap_or_default();
        Self {
            inner: Arc::new(Mutex::new(InMemoryStoreInner {
                live: recovered.clone(),
                durable: recovered,
                fail_next_commit: false,
                fail_next_flush: false,
            })),
        }
    }
}

impl RawStorePort for InMemoryRawStore {
    fn commit_batch(&self, ops: Vec<KvWriteOp>) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            if st.fail_next_commit {
                st.fail_next_commit = false;
                return Err(HalError::Store("injected commit_batch I/O failure".into()));
            }
            let mut next = st.live.kv.clone();
            for op in ops {
                match op {
                    KvWriteOp::Put { ns, key, value } => {
                        next.insert((ns, key), value);
                    }
                    KvWriteOp::Delete { ns, key } => {
                        next.remove(&(ns, key));
                    }
                }
            }
            st.live.kv = next;
            Ok(())
        })
    }

    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            if st.fail_next_flush {
                st.fail_next_flush = false;
                return Err(HalError::Store("injected flush_durable I/O failure".into()));
            }
            st.durable = st.live.clone();
            Ok(())
        })
    }

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let owned_key = key.to_vec();
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            Ok(st.live.kv.get(&(ns, owned_key)).cloned())
        })
    }

    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        let keys = keys.to_vec();
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            let out = keys
                .into_iter()
                .map(|k| st.live.kv.get(&(ns, k)).cloned())
                .collect();
            Ok(out)
        })
    }

    fn scan_range(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        cursor: Option<PageCursor>,
        limit: u32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            let max_items = usize::try_from(limit.max(1)).unwrap_or(1);
            let mut entries = Vec::new();
            let mut has_more = false;
            for ((entry_ns, key), val) in &st.live.kv {
                if *entry_ns != ns || !key.starts_with(&range.prefix) {
                    continue;
                }
                if let Some(ref cur) = cursor
                    && key <= &cur.0
                {
                    continue;
                }
                if entries.len() == max_items {
                    has_more = true;
                    break;
                }
                entries.push((key.clone(), val.clone()));
            }
            let next_cursor = if has_more {
                entries.last().map(|(k, _)| PageCursor(k.clone()))
            } else {
                None
            };
            Ok(KvPage {
                entries,
                next_cursor,
            })
        })
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            st.live.blobs.insert(id, bytes);
            Ok(())
        })
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            Ok(st.live.blobs.get(&id).cloned())
        })
    }

    fn has_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<Vec<bool>, HalError>> {
        let ids = ids.to_vec();
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            Ok(ids
                .into_iter()
                .map(|id| st.live.blobs.contains_key(&id))
                .collect())
        })
    }

    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        let ids = ids.to_vec();
        Box::pin(async move {
            let mut st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            for id in ids {
                st.live.blobs.remove(&id);
            }
            Ok(())
        })
    }

    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            Ok(st.live.blobs.keys().copied().collect())
        })
    }
}

// ==================== In-Memory KeyPort & DeterministicEnv ====================

pub struct InMemoryKey {
    key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    seed: [u8; 32],
}

impl InMemoryKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: Mutex::new(None),
            seed,
        }
    }
}

impl KeyPort for InMemoryKey {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::SoftwareMemory
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let mut guard = self
                .key
                .lock()
                .map_err(|_| HalError::Key("key lock poisoned".into()))?;
            if let Some(k) = guard.as_ref() {
                return Ok(k.clone());
            }
            let k = Zeroizing::new(self.seed);
            *guard = Some(k.clone());
            Ok(k)
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut guard = self
                .key
                .lock()
                .map_err(|_| HalError::Key("key lock poisoned".into()))?;
            *guard = None;
            Ok(())
        })
    }
}

struct DetEnvState {
    monotonic_ms: u64,
    wall_clock_ms: u64,
    rng_state: u64,
}

pub struct DeterministicEnv {
    state: Mutex<DetEnvState>,
}

impl DeterministicEnv {
    pub fn new(seed: u64, initial_wall_ms: u64) -> Self {
        Self {
            state: Mutex::new(DetEnvState {
                monotonic_ms: 1_000,
                wall_clock_ms: initial_wall_ms,
                rng_state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15),
            }),
        }
    }

    /// Advances BOTH monotonic and wall-clock time together (normal uptime progression).
    pub fn advance_ms(&self, delta_ms: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.monotonic_ms = st.monotonic_ms.saturating_add(delta_ms);
            st.wall_clock_ms = st.wall_clock_ms.saturating_add(delta_ms);
        }
    }

    /// Jumps ONLY the untrusted wall clock (forward or backward) without touching `monotonic_ms` (P1-4.2).
    pub fn jump_wall_clock_ms(&self, new_wall_ms: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.wall_clock_ms = new_wall_ms;
        }
    }
}

impl EnvPort for DeterministicEnv {
    fn monotonic_ms(&self) -> u64 {
        self.state.lock().map(|st| st.monotonic_ms).unwrap_or(0)
    }

    fn wall_clock_ms(&self) -> u64 {
        self.state.lock().map(|st| st.wall_clock_ms).unwrap_or(0)
    }

    fn fill_random(&self, dst: &mut [u8]) {
        if let Ok(mut st) = self.state.lock() {
            for chunk in dst.chunks_mut(8) {
                // SplitMix64 deterministic PRNG
                st.rng_state = st.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = st.rng_state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                for (d, s) in chunk.iter_mut().zip(bytes.iter()) {
                    *d = *s;
                }
            }
        }
    }

    fn sleep_ms(&self, ms: u64) -> HalFuture<'_, ()> {
        Box::pin(async move {
            self.advance_ms(ms);
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
        })
    }
}
