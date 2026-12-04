//! Deterministic in-memory HAL implementations (`InMemoryRawNet`, `InMemoryRawStore`,
//! `InMemoryKey`, `DeterministicEnv`) enabling end-to-end vertical-slice tests and DST chaos
//! (including silent Gossip drops with zero `Lagged`, network partitions, and crash/restart).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use replica_kernel::{BlobChunkId, EndpointId, TopicId, domain_separated_hash};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use zeroize::Zeroizing;

use crate::hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, KeyHostSecurityTier, KeyPort, KeyRange,
    KvNamespace, KvPage, KvWriteOp, MeshEvent, PageCursor, RawConnection, RawNetPort, RawStorePort,
    ScanDirection,
};

fn mem_prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    if prefix.is_empty() {
        return None;
    }
    let mut upper = prefix.to_vec();
    for i in (0..upper.len()).rev() {
        if upper[i] < 0xFF {
            upper[i] += 1;
            upper.truncate(i + 1);
            return Some(upper);
        }
    }
    None
}

const fn next_kv_namespace(ns: KvNamespace) -> Option<KvNamespace> {
    match ns {
        KvNamespace::Kernel(b) if b < u8::MAX => Some(KvNamespace::Kernel(b + 1)),
        KvNamespace::Kernel(_) => Some(KvNamespace::Fabric(0)),
        KvNamespace::Fabric(b) if b < u8::MAX => Some(KvNamespace::Fabric(b + 1)),
        KvNamespace::Fabric(_) => Some(KvNamespace::TransportSecret),
        KvNamespace::TransportSecret => Some(KvNamespace::Service(0)),
        KvNamespace::Service(b) if b < u8::MAX => Some(KvNamespace::Service(b + 1)),
        KvNamespace::Service(_) => None,
    }
}

// ==================== In-Memory ByteStream Pair & Bidirectional RawConnection ====================

type SharedTxSlot = Arc<Mutex<Option<mpsc::UnboundedSender<Bytes>>>>;
type WeakTxSlot = Weak<Mutex<Option<mpsc::UnboundedSender<Bytes>>>>;

struct ChannelByteStream {
    tx: SharedTxSlot,
    rx: AsyncMutex<Option<mpsc::UnboundedReceiver<Bytes>>>,
}

impl Drop for ChannelByteStream {
    fn drop(&mut self) {
        if let Ok(mut tx_guard) = self.tx.lock() {
            *tx_guard = None;
        }
    }
}

impl ChannelByteStream {
    fn pair() -> (
        Box<dyn ByteStream>,
        Box<dyn ByteStream>,
        SharedTxSlot,
        SharedTxSlot,
    ) {
        let (tx_a, rx_b) = mpsc::unbounded_channel();
        let (tx_b, rx_a) = mpsc::unbounded_channel();
        let tx_a_slot = Arc::new(Mutex::new(Some(tx_a)));
        let tx_b_slot = Arc::new(Mutex::new(Some(tx_b)));
        let a = Self {
            tx: Arc::clone(&tx_a_slot),
            rx: AsyncMutex::new(Some(rx_a)),
        };
        let b = Self {
            tx: Arc::clone(&tx_b_slot),
            rx: AsyncMutex::new(Some(rx_b)),
        };
        (Box::new(a), Box::new(b), tx_a_slot, tx_b_slot)
    }
}

impl ByteStream for ChannelByteStream {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let guard = self.tx.lock().map_err(|_| HalError::Closed)?;
            let Some(tx) = guard.as_ref() else {
                return Err(HalError::Closed);
            };
            tx.send(frame).map_err(|_| HalError::Closed)
        })
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let mut rx_guard = self.rx.lock().await;
            let Some(rx) = rx_guard.as_mut() else {
                return Ok(None);
            };
            let item = rx.recv().await;
            if item.is_none() {
                *rx_guard = None;
            }
            Ok(item)
        })
    }

    fn recv_frame_bounded(
        &self,
        max_bytes: usize,
    ) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let mut rx_guard = self.rx.lock().await;
            let Some(rx) = rx_guard.as_mut() else {
                return Ok(None);
            };
            let item = rx.recv().await;
            match item {
                None => {
                    *rx_guard = None;
                    Ok(None)
                }
                Some(frame) if frame.len() > max_bytes => {
                    if let Some(mut closed_rx) = rx_guard.take() {
                        closed_rx.close();
                    }
                    Err(HalError::Corrupt(format!(
                        "frame length {} exceeds limit {max_bytes}",
                        frame.len()
                    )))
                }
                Some(frame) => Ok(Some(frame)),
            }
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut tx_guard) = self.tx.lock() {
                // Dropping `tx` immediately unblocks the remote peer's `recv_frame()` with `Ok(None)`.
                *tx_guard = None;
            }
            let mut rx_guard = self.rx.lock().await;
            if let Some(mut rx) = rx_guard.take() {
                rx.close();
            }
        })
    }
}

type StreamAcceptSender = Arc<Mutex<Option<mpsc::UnboundedSender<Box<dyn ByteStream>>>>>;

struct InMemoryConnShared {
    closed: AtomicBool,
    a_to_b: StreamAcceptSender,
    b_to_a: StreamAcceptSender,
    active_stream_txs: Mutex<Vec<WeakTxSlot>>,
}

impl InMemoryConnShared {
    fn force_close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut g) = self.a_to_b.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.b_to_a.lock() {
            *g = None;
        }
        if let Ok(mut list) = self.active_stream_txs.lock() {
            for weak in list.drain(..) {
                if let Some(slot) = weak.upgrade()
                    && let Ok(mut tx) = slot.lock()
                {
                    *tx = None;
                }
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

struct InMemoryRawConnection {
    local: EndpointId,
    peer: EndpointId,
    alpn: AlpnId,
    hub: InMemoryNetHub,
    shared: Arc<InMemoryConnShared>,
    open_tx: StreamAcceptSender,
    accept_rx: AsyncMutex<mpsc::UnboundedReceiver<Box<dyn ByteStream>>>,
}

impl InMemoryRawConnection {
    fn pair(
        a_ep: EndpointId,
        b_ep: EndpointId,
        alpn: AlpnId,
        hub: InMemoryNetHub,
    ) -> (
        Arc<dyn RawConnection>,
        Arc<dyn RawConnection>,
        Arc<InMemoryConnShared>,
    ) {
        let (a_tx, b_rx) = mpsc::unbounded_channel();
        let (b_tx, a_rx) = mpsc::unbounded_channel();
        let a_to_b = Arc::new(Mutex::new(Some(a_tx)));
        let b_to_a = Arc::new(Mutex::new(Some(b_tx)));
        let shared = Arc::new(InMemoryConnShared {
            closed: AtomicBool::new(false),
            a_to_b: Arc::clone(&a_to_b),
            b_to_a: Arc::clone(&b_to_a),
            active_stream_txs: Mutex::new(Vec::new()),
        });
        let conn_a = Arc::new(Self {
            local: a_ep,
            peer: b_ep,
            alpn: alpn.clone(),
            hub: hub.clone(),
            shared: Arc::clone(&shared),
            open_tx: a_to_b,
            accept_rx: AsyncMutex::new(a_rx),
        });
        let conn_b = Arc::new(Self {
            local: b_ep,
            peer: a_ep,
            alpn,
            hub,
            shared: Arc::clone(&shared),
            open_tx: b_to_a,
            accept_rx: AsyncMutex::new(b_rx),
        });
        (conn_a, conn_b, shared)
    }
}

impl Drop for InMemoryRawConnection {
    fn drop(&mut self) {
        self.shared.force_close();
    }
}

impl RawConnection for InMemoryRawConnection {
    fn peer(&self) -> EndpointId {
        self.peer
    }

    fn alpn(&self) -> &AlpnId {
        &self.alpn
    }

    fn open_bi(&self) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        Box::pin(async move {
            if self.shared.is_closed() {
                return Err(HalError::Closed);
            }
            {
                let mut st = self
                    .hub
                    .state
                    .lock()
                    .map_err(|_| HalError::Net("hub lock poisoned".into()))?;
                if st
                    .partitioned
                    .contains(&UnorderedEndpointPair::new(self.local, self.peer))
                {
                    return Err(HalError::Net("network partitioned".into()));
                }
                let count = st
                    .streams_opened
                    .entry((self.local, self.peer))
                    .or_insert(0);
                *count = count.saturating_add(1);
            }
            let (local_stream, remote_stream, tx_a, tx_b) = ChannelByteStream::pair();
            if let Ok(mut list) = self.shared.active_stream_txs.lock() {
                if list.len() >= 128 {
                    list.retain(|weak| {
                        weak.upgrade()
                            .is_some_and(|slot| slot.lock().is_ok_and(|g| g.is_some()))
                    });
                }
                list.push(Arc::downgrade(&tx_a));
                list.push(Arc::downgrade(&tx_b));
            }
            let send_res = {
                let guard = self.open_tx.lock().map_err(|_| HalError::Closed)?;
                let Some(tx) = guard.as_ref() else {
                    return Err(HalError::Closed);
                };
                tx.send(remote_stream)
            };
            send_res.map_err(|_| HalError::Closed)?;
            Ok(local_stream)
        })
    }

    fn accept_bi(&self) -> HalFuture<'_, Option<Box<dyn ByteStream>>> {
        Box::pin(async move {
            let mut rx = self.accept_rx.lock().await;
            rx.recv().await
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        Box::pin(async move {
            self.shared.force_close();
        })
    }

    fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    fn remote_ip(&self) -> Option<std::net::IpAddr> {
        self.hub.endpoint_ip(self.peer)
    }
}

// ==================== In-Memory Raw Network Hub ====================

/// Symmetric canonical pair of endpoints, making asymmetric partitions/drops unrepresentable.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct UnorderedEndpointPair(EndpointId, EndpointId);

impl UnorderedEndpointPair {
    fn new(a: EndpointId, b: EndpointId) -> Self {
        if a <= b { Self(a, b) } else { Self(b, a) }
    }
}

struct HubNode {
    mesh_tx: mpsc::UnboundedSender<MeshEvent>,
    inbound_conn_tx: mpsc::UnboundedSender<Arc<dyn RawConnection>>,
    topics: BTreeSet<TopicId>,
}

#[derive(Default)]
struct HubState {
    nodes: BTreeMap<EndpointId, HubNode>,
    active_conns: BTreeMap<UnorderedEndpointPair, Vec<Arc<InMemoryConnShared>>>,
    /// Symmetric endpoint pairs that are currently network-partitioned (blocks streams & gossip).
    partitioned: BTreeSet<UnorderedEndpointPair>,
    /// When present, Gossip messages between the pair are SILENTLY dropped with ZERO `Lagged` event!
    silent_gossip_drop: BTreeSet<UnorderedEndpointPair>,
    /// Counters for assertions (e.g. verifying zero redundant Sync streams!).
    streams_opened: BTreeMap<(EndpointId, EndpointId), u64>,
    gossip_dropped_count: u64,
    /// Simulated observed remote IP per endpoint for subnet diversity and eclipse tests.
    endpoint_ips: BTreeMap<EndpointId, std::net::IpAddr>,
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
        let (conn_tx, conn_rx) = mpsc::unbounded_channel();
        let mut stale_conns = Vec::new();
        if let Ok(mut st) = self.state.lock() {
            let matching_pairs: Vec<UnorderedEndpointPair> = st
                .active_conns
                .keys()
                .filter(|pair| pair.0 == endpoint || pair.1 == endpoint)
                .copied()
                .collect();
            for pair in matching_pairs {
                if let Some(conns) = st.active_conns.remove(&pair) {
                    stale_conns.extend(conns);
                }
            }
            st.nodes.insert(
                endpoint,
                HubNode {
                    mesh_tx,
                    inbound_conn_tx: conn_tx,
                    topics: BTreeSet::new(),
                },
            );
        }
        for conn in stale_conns {
            conn.force_close();
        }
        Arc::new(InMemoryRawNet {
            endpoint,
            hub: self.clone(),
            mesh_rx: AsyncMutex::new(mesh_rx),
            conn_rx: AsyncMutex::new(conn_rx),
            max_frame_bytes: 48 * 1024,
        })
    }

    /// Simulates bidirectional network partition between `a` and `b`.
    pub fn set_partition(&self, a: EndpointId, b: EndpointId, partitioned: bool) {
        let to_close = if let Ok(mut st) = self.state.lock() {
            let pair = UnorderedEndpointPair::new(a, b);
            if partitioned {
                st.partitioned.insert(pair);
                st.active_conns.remove(&pair).unwrap_or_default()
            } else {
                st.partitioned.remove(&pair);
                Vec::new()
            }
        } else {
            Vec::new()
        };
        for conn in to_close {
            conn.force_close();
        }
    }

    /// Injects silent Gossip frame drops between `a` and `b` with ZERO `Lagged` notification!
    pub fn set_silent_gossip_drop(&self, a: EndpointId, b: EndpointId, drop: bool) {
        if let Ok(mut st) = self.state.lock() {
            let pair = UnorderedEndpointPair::new(a, b);
            if drop {
                st.silent_gossip_drop.insert(pair);
            } else {
                st.silent_gossip_drop.remove(&pair);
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

    /// Assigns a simulated remote IP address to `endpoint` for subnet diversity testing.
    pub fn set_endpoint_ip(&self, endpoint: EndpointId, ip: std::net::IpAddr) {
        if let Ok(mut st) = self.state.lock() {
            st.endpoint_ips.insert(endpoint, ip);
        }
    }

    /// Returns the simulated remote IP address assigned to `endpoint`, if any.
    pub fn endpoint_ip(&self, endpoint: EndpointId) -> Option<std::net::IpAddr> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.endpoint_ips.get(&endpoint).copied())
    }
}

pub struct InMemoryRawNet {
    endpoint: EndpointId,
    hub: InMemoryNetHub,
    mesh_rx: AsyncMutex<mpsc::UnboundedReceiver<MeshEvent>>,
    conn_rx: AsyncMutex<mpsc::UnboundedReceiver<Arc<dyn RawConnection>>>,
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

    fn local_addrs(&self) -> Vec<String> {
        match self.hub.endpoint_ip(self.endpoint) {
            Some(ip) => vec![std::net::SocketAddr::new(ip, 4433).to_string()],
            None => Vec::new(),
        }
    }

    fn join_topic(
        &self,
        topic: TopicId,
        _bootstrap_peers: Vec<EndpointId>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut notify = Vec::new();
            if let Ok(mut st) = self.hub.state.lock() {
                let newly_joined = st
                    .nodes
                    .get_mut(&self.endpoint)
                    .is_some_and(|me| me.topics.insert(topic));
                if newly_joined {
                    let peers: Vec<EndpointId> = st
                        .nodes
                        .iter()
                        .filter(|(id, n)| **id != self.endpoint && n.topics.contains(&topic))
                        .map(|(id, _)| *id)
                        .collect();
                    for peer in peers {
                        if st
                            .partitioned
                            .contains(&UnorderedEndpointPair::new(self.endpoint, peer))
                        {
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
                            notify
                                .push((me.mesh_tx.clone(), MeshEvent::NeighborUp { topic, peer }));
                        }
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
            {
                let mut st = self
                    .hub
                    .state
                    .lock()
                    .map_err(|_| HalError::Net("hub lock poisoned".into()))?;
                let joined = st
                    .nodes
                    .get(&self.endpoint)
                    .is_some_and(|me| me.topics.contains(&topic));
                if !joined {
                    return Err(HalError::Net("topic not joined".into()));
                }
                let peers: Vec<EndpointId> = st
                    .nodes
                    .iter()
                    .filter(|(id, n)| **id != self.endpoint && n.topics.contains(&topic))
                    .map(|(id, _)| *id)
                    .collect();
                for peer in peers {
                    let pair = UnorderedEndpointPair::new(self.endpoint, peer);
                    if st.partitioned.contains(&pair) {
                        continue;
                    }
                    if st.silent_gossip_drop.contains(&pair) {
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

    fn connect(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Arc<dyn RawConnection>, HalError>> {
        Box::pin(async move {
            let (client_conn, server_conn, shared) =
                InMemoryRawConnection::pair(self.endpoint, peer, alpn, self.hub.clone());
            let inbound_tx = {
                let mut st = self
                    .hub
                    .state
                    .lock()
                    .map_err(|_| HalError::Net("hub lock poisoned".into()))?;
                let pair = UnorderedEndpointPair::new(self.endpoint, peer);
                if st.partitioned.contains(&pair) {
                    return Err(HalError::Net("network partitioned".into()));
                }
                let tx = st
                    .nodes
                    .get(&peer)
                    .ok_or_else(|| HalError::Net("peer offline".into()))?
                    .inbound_conn_tx
                    .clone();
                let list = st.active_conns.entry(pair).or_default();
                list.retain(|c| !c.is_closed());
                list.push(Arc::clone(&shared));
                tx
            };
            if inbound_tx.send(server_conn).is_err() {
                shared.force_close();
                return Err(HalError::Closed);
            }
            Ok(client_conn)
        })
    }

    fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>> {
        Box::pin(async move {
            let mut rx = self.conn_rx.lock().await;
            rx.recv().await
        })
    }

    fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()> {
        Box::pin(async move {
            let to_close = if let Ok(mut st) = self.hub.state.lock() {
                let pair = UnorderedEndpointPair::new(self.endpoint, peer);
                st.active_conns.remove(&pair).unwrap_or_default()
            } else {
                Vec::new()
            };
            for conn in to_close {
                conn.force_close();
            }
        })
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
    durable: StoreData,
    /// Sparse WAL overlay of uncommitted KV mutations (`Some(bytes)` = put, `None` = delete).
    /// Always empty immediately after `flush_durable()`, avoiding duplicate copies of `durable`.
    unflushed_kv: BTreeMap<(KvNamespace, Vec<u8>), Option<Bytes>>,
    /// Sparse WAL overlay of uncommitted blob mutations (`Some(bytes)` = put, `None` = delete).
    unflushed_blobs: BTreeMap<BlobChunkId, Option<Bytes>>,
    fail_next_commit: bool,
    fail_next_flush: bool,
    fail_next_flush_after_durable: bool,
}

impl InMemoryStoreInner {
    fn get_kv(&self, key: &(KvNamespace, Vec<u8>)) -> Option<Bytes> {
        if let Some(overlay) = self.unflushed_kv.get(key) {
            return overlay.clone();
        }
        self.durable.kv.get(key).cloned()
    }

    fn get_blob(&self, id: &BlobChunkId) -> Option<Bytes> {
        if let Some(overlay) = self.unflushed_blobs.get(id) {
            return overlay.clone();
        }
        self.durable.blobs.get(id).cloned()
    }

    fn contains_blob(&self, id: &BlobChunkId) -> bool {
        if let Some(overlay) = self.unflushed_blobs.get(id) {
            return overlay.is_some();
        }
        self.durable.blobs.contains_key(id)
    }

    fn has_any_blobs(&self) -> bool {
        if self.unflushed_blobs.is_empty() {
            return !self.durable.blobs.is_empty();
        }
        if self.unflushed_blobs.values().any(Option::is_some) {
            return true;
        }
        self.durable
            .blobs
            .keys()
            .any(|id| !matches!(self.unflushed_blobs.get(id), Some(None)))
    }
}

#[derive(Clone, Default)]
pub struct InMemoryRawStore {
    inner: Arc<Mutex<InMemoryStoreInner>>,
}

impl InMemoryRawStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fault injection: makes the next `commit_batch` fail atomically without modifying live state.
    pub fn set_fail_next_commit(&self, fail: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.fail_next_commit = fail;
        }
    }

    /// Fault injection: makes the next `flush_durable` fail before updating `durable`.
    pub fn set_fail_next_flush(&self, fail: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.fail_next_flush = fail;
        }
    }

    /// Fault injection: persists unflushed writes to `durable` FIRST and THEN returns an I/O error.
    pub fn set_fail_next_flush_after_durable(&self, fail: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.fail_next_flush_after_durable = fail;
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
                durable: recovered,
                unflushed_kv: BTreeMap::new(),
                unflushed_blobs: BTreeMap::new(),
                fail_next_commit: false,
                fail_next_flush: false,
                fail_next_flush_after_durable: false,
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
            for op in ops {
                match op {
                    KvWriteOp::Put { ns, key, value } => {
                        st.unflushed_kv.insert((ns, key), Some(value));
                    }
                    KvWriteOp::Delete { ns, key } => {
                        st.unflushed_kv.insert((ns, key), None);
                    }
                }
            }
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
            let pending_kv = std::mem::take(&mut st.unflushed_kv);
            for (k, val_opt) in pending_kv {
                match val_opt {
                    Some(v) => {
                        st.durable.kv.insert(k, v);
                    }
                    None => {
                        st.durable.kv.remove(&k);
                    }
                }
            }
            let pending_blobs = std::mem::take(&mut st.unflushed_blobs);
            for (id, val_opt) in pending_blobs {
                match val_opt {
                    Some(v) => {
                        st.durable.blobs.insert(id, v);
                    }
                    None => {
                        st.durable.blobs.remove(&id);
                    }
                }
            }
            if st.fail_next_flush_after_durable {
                st.fail_next_flush_after_durable = false;
                return Err(HalError::Store(
                    "injected post-durable flush_durable I/O error".into(),
                ));
            }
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
            Ok(st.get_kv(&(ns, owned_key)))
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
            let out = keys.into_iter().map(|k| st.get_kv(&(ns, k))).collect();
            Ok(out)
        })
    }

    fn scan_range_dir(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        direction: ScanDirection,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            let max_items = usize::try_from(limit.get()).unwrap_or(usize::MAX);
            let prefix_upper = mem_prefix_upper_bound(&range.prefix);
            let default_upper = match &prefix_upper {
                Some(hi) => std::ops::Bound::Excluded((ns, hi.clone())),
                None => match next_kv_namespace(ns) {
                    Some(next_ns) => std::ops::Bound::Excluded((next_ns, Vec::new())),
                    None => std::ops::Bound::Unbounded,
                },
            };
            let (lower, upper) = match direction {
                ScanDirection::Forward => {
                    let start = match &cursor {
                        Some(c) if c.0.as_slice() >= range.prefix.as_slice() => {
                            if !c.0.starts_with(&range.prefix) {
                                return Ok(KvPage::new(Vec::new(), false));
                            }
                            std::ops::Bound::Excluded((ns, c.0.clone()))
                        }
                        _ => std::ops::Bound::Included((ns, range.prefix.clone())),
                    };
                    (start, default_upper)
                }
                ScanDirection::Backward => {
                    let end = match &cursor {
                        Some(c) => {
                            if c.0.as_slice() <= range.prefix.as_slice() {
                                return Ok(KvPage::new(Vec::new(), false));
                            }
                            match &prefix_upper {
                                Some(hi) if c.0.as_slice() >= hi.as_slice() => default_upper,
                                _ => std::ops::Bound::Excluded((ns, c.0.clone())),
                            }
                        }
                        None => default_upper,
                    };
                    (std::ops::Bound::Included((ns, range.prefix.clone())), end)
                }
            };
            let mut entries = Vec::new();
            let mut has_more = false;
            if st.unflushed_kv.is_empty() {
                match direction {
                    ScanDirection::Forward => {
                        for ((entry_ns, key), val) in st.durable.kv.range((lower, upper)) {
                            if *entry_ns != ns || !key.starts_with(&range.prefix) {
                                break;
                            }
                            if entries.len() == max_items {
                                has_more = true;
                                break;
                            }
                            entries.push((key.clone(), val.clone()));
                        }
                    }
                    ScanDirection::Backward => {
                        for ((entry_ns, key), val) in st.durable.kv.range((lower, upper)).rev() {
                            if *entry_ns != ns || !key.starts_with(&range.prefix) {
                                break;
                            }
                            if entries.len() == max_items {
                                has_more = true;
                                break;
                            }
                            entries.push((key.clone(), val.clone()));
                        }
                    }
                }
            } else {
                match direction {
                    ScanDirection::Forward => {
                        let mut base = st
                            .durable
                            .kv
                            .range((lower.clone(), upper.clone()))
                            .take_while(|((entry_ns, key), _)| {
                                *entry_ns == ns && key.starts_with(&range.prefix)
                            })
                            .peekable();
                        let mut ov = st
                            .unflushed_kv
                            .range((lower, upper))
                            .take_while(|((entry_ns, key), _)| {
                                *entry_ns == ns && key.starts_with(&range.prefix)
                            })
                            .peekable();
                        loop {
                            let next_item: Option<(&Vec<u8>, Option<&Bytes>)> =
                                match (base.peek(), ov.peek()) {
                                    (Some((bk, bv)), Some((ok, ov_val))) => match bk.cmp(ok) {
                                        std::cmp::Ordering::Less => {
                                            let ((_, k), v) = (*bk, *bv);
                                            base.next();
                                            Some((k, Some(v)))
                                        }
                                        std::cmp::Ordering::Greater => {
                                            let ((_, k), v) = (*ok, ov_val.as_ref());
                                            ov.next();
                                            Some((k, v))
                                        }
                                        std::cmp::Ordering::Equal => {
                                            let ((_, k), v) = (*ok, ov_val.as_ref());
                                            base.next();
                                            ov.next();
                                            Some((k, v))
                                        }
                                    },
                                    (Some((bk, bv)), None) => {
                                        let ((_, k), v) = (*bk, *bv);
                                        base.next();
                                        Some((k, Some(v)))
                                    }
                                    (None, Some((ok, ov_val))) => {
                                        let ((_, k), v) = (*ok, ov_val.as_ref());
                                        ov.next();
                                        Some((k, v))
                                    }
                                    (None, None) => None,
                                };
                            let Some((k, v_opt)) = next_item else {
                                break;
                            };
                            let Some(v) = v_opt else {
                                continue;
                            };
                            if entries.len() == max_items {
                                has_more = true;
                                break;
                            }
                            entries.push((k.clone(), v.clone()));
                        }
                    }
                    ScanDirection::Backward => {
                        let mut base = st
                            .durable
                            .kv
                            .range((lower.clone(), upper.clone()))
                            .rev()
                            .take_while(|((entry_ns, key), _)| {
                                *entry_ns == ns && key.starts_with(&range.prefix)
                            })
                            .peekable();
                        let mut ov = st
                            .unflushed_kv
                            .range((lower, upper))
                            .rev()
                            .take_while(|((entry_ns, key), _)| {
                                *entry_ns == ns && key.starts_with(&range.prefix)
                            })
                            .peekable();
                        loop {
                            let next_item: Option<(&Vec<u8>, Option<&Bytes>)> =
                                match (base.peek(), ov.peek()) {
                                    (Some((bk, bv)), Some((ok, ov_val))) => match bk.cmp(ok) {
                                        std::cmp::Ordering::Greater => {
                                            let ((_, k), v) = (*bk, *bv);
                                            base.next();
                                            Some((k, Some(v)))
                                        }
                                        std::cmp::Ordering::Less => {
                                            let ((_, k), v) = (*ok, ov_val.as_ref());
                                            ov.next();
                                            Some((k, v))
                                        }
                                        std::cmp::Ordering::Equal => {
                                            let ((_, k), v) = (*ok, ov_val.as_ref());
                                            base.next();
                                            ov.next();
                                            Some((k, v))
                                        }
                                    },
                                    (Some((bk, bv)), None) => {
                                        let ((_, k), v) = (*bk, *bv);
                                        base.next();
                                        Some((k, Some(v)))
                                    }
                                    (None, Some((ok, ov_val))) => {
                                        let ((_, k), v) = (*ok, ov_val.as_ref());
                                        ov.next();
                                        Some((k, v))
                                    }
                                    (None, None) => None,
                                };
                            let Some((k, v_opt)) = next_item else {
                                break;
                            };
                            let Some(v) = v_opt else {
                                continue;
                            };
                            if entries.len() == max_items {
                                has_more = true;
                                break;
                            }
                            entries.push((k.clone(), v.clone()));
                        }
                    }
                }
            }
            Ok(KvPage::new(entries, has_more))
        })
    }

    fn delete_range(
        &self,
        ns: KvNamespace,
        start_inclusive: Vec<u8>,
        end_inclusive: Vec<u8>,
    ) -> HalFuture<'_, Result<u64, HalError>> {
        Box::pin(async move {
            if start_inclusive > end_inclusive {
                return Ok(0);
            }
            let mut st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            if st.fail_next_commit {
                st.fail_next_commit = false;
                return Err(HalError::Store("injected delete_range I/O failure".into()));
            }
            let mut live_keys: BTreeSet<(KvNamespace, Vec<u8>)> = st
                .durable
                .kv
                .range((ns, start_inclusive.clone())..=(ns, end_inclusive.clone()))
                .map(|(k, _)| k.clone())
                .collect();
            for (k, v_opt) in st
                .unflushed_kv
                .range((ns, start_inclusive)..=(ns, end_inclusive))
            {
                if v_opt.is_some() {
                    live_keys.insert(k.clone());
                } else {
                    live_keys.remove(k);
                }
            }
            let count = live_keys.len() as u64;
            for k in live_keys {
                st.unflushed_kv.insert(k, None);
            }
            Ok(count)
        })
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            st.unflushed_blobs.insert(id, Some(bytes));
            Ok(())
        })
    }

    fn put_blob_chunks(
        &self,
        chunks: Vec<(BlobChunkId, Bytes)>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if chunks.is_empty() {
                return Ok(());
            }
            let mut st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            for (id, bytes) in chunks {
                st.unflushed_blobs.insert(id, Some(bytes));
            }
            Ok(())
        })
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            Ok(st.get_blob(&id))
        })
    }

    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>> {
        let ids = ids.to_vec();
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            let present = ids.into_iter().filter(|id| st.contains_blob(id)).collect();
            Ok(present)
        })
    }

    fn blob_chunk_sizes(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeMap<BlobChunkId, u64>, HalError>> {
        let ids = ids.to_vec();
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            let mut out = BTreeMap::new();
            for id in ids {
                if let Some(raw) = st.get_blob(&id) {
                    out.insert(id, raw.len() as u64);
                }
            }
            Ok(out)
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
                st.unflushed_blobs.insert(id, None);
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
            if st.unflushed_blobs.is_empty() {
                return Ok(st.durable.blobs.keys().copied().collect());
            }
            let mut ids: BTreeSet<BlobChunkId> = st.durable.blobs.keys().copied().collect();
            for (&id, v_opt) in &st.unflushed_blobs {
                if v_opt.is_some() {
                    ids.insert(id);
                } else {
                    ids.remove(&id);
                }
            }
            Ok(ids.into_iter().collect())
        })
    }

    fn list_blob_chunk_sizes(&self) -> HalFuture<'_, Result<Vec<(BlobChunkId, u64)>, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            if st.unflushed_blobs.is_empty() {
                return Ok(st
                    .durable
                    .blobs
                    .iter()
                    .map(|(&id, bytes)| (id, bytes.len() as u64))
                    .collect());
            }
            let mut sizes: BTreeMap<BlobChunkId, u64> = st
                .durable
                .blobs
                .iter()
                .map(|(&id, bytes)| (id, bytes.len() as u64))
                .collect();
            for (&id, v_opt) in &st.unflushed_blobs {
                match v_opt {
                    Some(bytes) => {
                        sizes.insert(id, bytes.len() as u64);
                    }
                    None => {
                        sizes.remove(&id);
                    }
                }
            }
            Ok(sizes.into_iter().collect())
        })
    }

    fn list_blob_chunks_page(
        &self,
        cursor: Option<BlobChunkId>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<crate::hal::BlobChunkPage, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            let max = usize::try_from(limit.get()).unwrap_or(usize::MAX);
            let mut entries = Vec::with_capacity(max.min(st.durable.blobs.len()));
            let mut has_more = false;
            if st.unflushed_blobs.is_empty() {
                let iter: Box<dyn Iterator<Item = (&BlobChunkId, &Bytes)>> = match cursor {
                    Some(after) => Box::new(
                        st.durable
                            .blobs
                            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded)),
                    ),
                    None => Box::new(st.durable.blobs.iter()),
                };
                for (&id, bytes) in iter {
                    if entries.len() < max {
                        entries.push((id, bytes.len() as u64));
                    } else {
                        has_more = true;
                        break;
                    }
                }
            } else {
                let mut merged: BTreeMap<BlobChunkId, u64> = st
                    .durable
                    .blobs
                    .iter()
                    .map(|(&id, bytes)| (id, bytes.len() as u64))
                    .collect();
                for (&id, v_opt) in &st.unflushed_blobs {
                    match v_opt {
                        Some(bytes) => {
                            merged.insert(id, bytes.len() as u64);
                        }
                        None => {
                            merged.remove(&id);
                        }
                    }
                }
                let iter: Box<dyn Iterator<Item = (&BlobChunkId, &u64)>> = match cursor {
                    Some(after) => Box::new(
                        merged
                            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded)),
                    ),
                    None => Box::new(merged.iter()),
                };
                for (&id, &sz) in iter {
                    if entries.len() < max {
                        entries.push((id, sz));
                    } else {
                        has_more = true;
                        break;
                    }
                }
            }
            Ok(crate::hal::BlobChunkPage::new(entries, has_more))
        })
    }

    fn has_any_blob_chunks(&self) -> HalFuture<'_, Result<bool, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            Ok(st.has_any_blobs())
        })
    }
}

// ==================== In-Memory KeyPort & DeterministicEnv ====================

enum InMemoryKeyState {
    Initial(Zeroizing<[u8; 32]>),
    Active {
        key: Zeroizing<[u8; 32]>,
        epoch: u64,
    },
    Wiped {
        seed_commitment: [u8; 32],
        epoch: u64,
    },
}

pub struct InMemoryKey {
    state: Mutex<InMemoryKeyState>,
}

impl InMemoryKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            state: Mutex::new(InMemoryKeyState::Initial(Zeroizing::new(seed))),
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
                .state
                .lock()
                .map_err(|_| HalError::Key("key lock poisoned".into()))?;
            let (out, next_state) = match &*guard {
                InMemoryKeyState::Initial(seed) => (
                    seed.clone(),
                    Some(InMemoryKeyState::Active {
                        key: seed.clone(),
                        epoch: 0,
                    }),
                ),
                InMemoryKeyState::Active { key, .. } => (key.clone(), None),
                InMemoryKeyState::Wiped {
                    seed_commitment,
                    epoch,
                } => {
                    let next_epoch = epoch.saturating_add(1);
                    let rotated = Zeroizing::new(domain_separated_hash(
                        b"spacekernel/in-memory-key-rotated/v1",
                        &[seed_commitment, &next_epoch.to_be_bytes()],
                    ));
                    (
                        rotated.clone(),
                        Some(InMemoryKeyState::Active {
                            key: rotated,
                            epoch: next_epoch,
                        }),
                    )
                }
            };
            if let Some(next) = next_state {
                *guard = next;
            }
            Ok(out)
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| HalError::Key("key lock poisoned".into()))?;
            let next = match &*guard {
                InMemoryKeyState::Initial(seed) => InMemoryKeyState::Wiped {
                    seed_commitment: domain_separated_hash(
                        b"spacekernel/in-memory-key-wipe/v1",
                        &[&**seed],
                    ),
                    epoch: 0,
                },
                InMemoryKeyState::Active { key, epoch } => InMemoryKeyState::Wiped {
                    seed_commitment: domain_separated_hash(
                        b"spacekernel/in-memory-key-wipe/v1",
                        &[&**key],
                    ),
                    epoch: *epoch,
                },
                InMemoryKeyState::Wiped {
                    seed_commitment,
                    epoch,
                } => InMemoryKeyState::Wiped {
                    seed_commitment: *seed_commitment,
                    epoch: epoch.saturating_add(1),
                },
            };
            *guard = next;
            Ok(())
        })
    }
}

struct DetEnvState {
    monotonic_ms: u64,
    wall_clock_ms: u64,
    rng_state: u64,
    next_timer_seq: u64,
    /// Discrete-event timer queue keyed by `(deadline_monotonic_ms, registration_seq)`.
    timers: BTreeMap<(u64, u64), Waker>,
}

impl DetEnvState {
    fn drain_due_wakers(&mut self) -> Vec<Waker> {
        let now = self.monotonic_ms;
        let mut due_keys = Vec::new();
        for &(deadline, seq) in self.timers.keys() {
            if deadline <= now {
                due_keys.push((deadline, seq));
            } else {
                break;
            }
        }
        let mut wakers = Vec::with_capacity(due_keys.len());
        for key in due_keys {
            if let Some(w) = self.timers.remove(&key) {
                wakers.push(w);
            }
        }
        wakers
    }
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
                next_timer_seq: 1,
                timers: BTreeMap::new(),
            }),
        }
    }

    /// Advances BOTH monotonic and wall-clock time together (normal uptime progression)
    /// and wakes every queued timer whose deadline is now `<= monotonic_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        let wakers = if let Ok(mut st) = self.state.lock() {
            st.monotonic_ms = st.monotonic_ms.saturating_add(delta_ms);
            st.wall_clock_ms = st.wall_clock_ms.saturating_add(delta_ms);
            st.drain_due_wakers()
        } else {
            Vec::new()
        };
        for w in wakers {
            w.wake();
        }
    }

    /// Advances simulated time to the earliest pending discrete-event timer deadline (if any)
    /// and wakes all timers due at that instant. Returns the new `monotonic_ms`.
    pub fn advance_to_next_timer(&self) -> Option<u64> {
        let (next_now, wakers) = if let Ok(mut st) = self.state.lock() {
            let &(deadline, _) = st.timers.keys().next()?;
            let delta = deadline.saturating_sub(st.monotonic_ms);
            st.monotonic_ms = st.monotonic_ms.saturating_add(delta);
            st.wall_clock_ms = st.wall_clock_ms.saturating_add(delta);
            let due = st.drain_due_wakers();
            (Some(st.monotonic_ms), due)
        } else {
            (None, Vec::new())
        };
        for w in wakers {
            w.wake();
        }
        next_now
    }

    /// Returns the number of currently queued pending sleep timers.
    pub fn pending_timer_count(&self) -> usize {
        self.state.lock().map(|st| st.timers.len()).unwrap_or(0)
    }

    /// Returns the earliest queued timer deadline in `monotonic_ms`, if any.
    pub fn next_timer_deadline_ms(&self) -> Option<u64> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.timers.keys().next().map(|(deadline, _)| *deadline))
    }

    /// Jumps ONLY the untrusted wall clock (forward or backward) without touching `monotonic_ms`.
    pub fn jump_wall_clock_ms(&self, new_wall_ms: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.wall_clock_ms = new_wall_ms;
        }
    }
}

struct DeterministicSleep<'a> {
    env: &'a DeterministicEnv,
    deadline: u64,
    seq: u64,
    registered: bool,
}

impl Future for DeterministicSleep<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Ok(mut st) = self.env.state.lock() else {
            return Poll::Ready(());
        };
        if st.monotonic_ms >= self.deadline {
            if self.registered {
                st.timers.remove(&(self.deadline, self.seq));
                self.registered = false;
            }
            return Poll::Ready(());
        }
        st.timers
            .insert((self.deadline, self.seq), cx.waker().clone());
        self.registered = true;
        Poll::Pending
    }
}

impl Drop for DeterministicSleep<'_> {
    fn drop(&mut self) {
        if self.registered
            && let Ok(mut st) = self.env.state.lock()
        {
            st.timers.remove(&(self.deadline, self.seq));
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
        let (deadline, seq) = if let Ok(mut st) = self.state.lock() {
            let seq = st.next_timer_seq;
            st.next_timer_seq = st.next_timer_seq.saturating_add(1);
            (st.monotonic_ms.saturating_add(ms), seq)
        } else {
            (0, 0)
        };
        Box::pin(DeterministicSleep {
            env: self,
            deadline,
            seq,
            registered: false,
        })
    }
}

#[cfg(test)]
mod deterministic_timer_tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use super::*;

    struct CountWaker(AtomicUsize);

    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn deterministic_env_sleep_uses_discrete_event_queue_and_cancels_on_drop() {
        let env = DeterministicEnv::new(42, 1_700_000_000_000);
        let t0 = env.monotonic_ms();
        let w1 = Arc::new(CountWaker(AtomicUsize::new(0)));
        let w2 = Arc::new(CountWaker(AtomicUsize::new(0)));
        let w3 = Arc::new(CountWaker(AtomicUsize::new(0)));

        let mut f_late = env.sleep_ms(500);
        let mut f_early = env.sleep_ms(100);
        let mut f_drop = env.sleep_ms(250);

        let waker1 = Waker::from(Arc::clone(&w1));
        let waker2 = Waker::from(Arc::clone(&w2));
        let waker3 = Waker::from(Arc::clone(&w3));
        let mut cx1 = Context::from_waker(&waker1);
        let mut cx2 = Context::from_waker(&waker2);
        let mut cx3 = Context::from_waker(&waker3);

        assert!(matches!(
            Pin::new(&mut f_late).poll(&mut cx1),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut f_early).poll(&mut cx2),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut f_drop).poll(&mut cx3),
            Poll::Pending
        ));
        assert_eq!(env.pending_timer_count(), 3);
        assert_eq!(env.next_timer_deadline_ms(), Some(t0 + 100));

        // Dropping a pending timer future removes it cleanly from the queue.
        drop(f_drop);
        assert_eq!(env.pending_timer_count(), 2);

        // Advancing to the next timer wakes ONLY the earliest timer without warping further.
        assert_eq!(env.advance_to_next_timer(), Some(t0 + 100));
        assert_eq!(w2.0.load(Ordering::SeqCst), 1);
        assert_eq!(w1.0.load(Ordering::SeqCst), 0);
        assert!(matches!(
            Pin::new(&mut f_early).poll(&mut cx2),
            Poll::Ready(())
        ));
        assert!(matches!(
            Pin::new(&mut f_late).poll(&mut cx1),
            Poll::Pending
        ));
        assert_eq!(env.pending_timer_count(), 1);
        assert_eq!(env.next_timer_deadline_ms(), Some(t0 + 500));

        // Advancing by 400ms completes the remaining timer at t0 + 500ms.
        env.advance_ms(400);
        assert_eq!(w1.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            Pin::new(&mut f_late).poll(&mut cx1),
            Poll::Ready(())
        ));
        assert_eq!(env.pending_timer_count(), 0);
        assert_eq!(env.advance_to_next_timer(), None);
    }
}
