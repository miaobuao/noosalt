//! Deterministic in-memory HAL implementations (`InMemoryRawNet`, `InMemoryRawStore`,
//! `InMemoryKey`, `DeterministicEnv`) enabling end-to-end vertical-slice tests and DST chaos
//! (including silent Gossip drops with zero `Lagged`, network partitions, and crash/restart).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use replica_kernel::{BlobChunkId, EndpointId, TopicId, domain_separated_hash};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use zeroize::Zeroizing;

use crate::hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, InboundRawStream, KeyHostSecurityTier,
    KeyPort, KeyRange, KvNamespace, KvPage, KvWriteOp, MeshEvent, PageCursor, RawNetPort,
    RawStorePort,
};

// ==================== In-Memory ByteStream Pair ====================

struct ChannelByteStream {
    tx: Mutex<Option<mpsc::UnboundedSender<Bytes>>>,
    rx: AsyncMutex<Option<mpsc::UnboundedReceiver<Bytes>>>,
}

impl ChannelByteStream {
    fn pair() -> (Box<dyn ByteStream>, Box<dyn ByteStream>) {
        let (tx_a, rx_b) = mpsc::unbounded_channel();
        let (tx_b, rx_a) = mpsc::unbounded_channel();
        let a = Self {
            tx: Mutex::new(Some(tx_a)),
            rx: AsyncMutex::new(Some(rx_a)),
        };
        let b = Self {
            tx: Mutex::new(Some(tx_b)),
            rx: AsyncMutex::new(Some(rx_b)),
        };
        (Box::new(a), Box::new(b))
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
    inbound_stream_tx: mpsc::UnboundedSender<InboundRawStream>,
    topics: BTreeSet<TopicId>,
}

#[derive(Default)]
struct HubState {
    nodes: BTreeMap<EndpointId, HubNode>,
    /// Symmetric endpoint pairs that are currently network-partitioned (blocks streams & gossip).
    partitioned: BTreeSet<UnorderedEndpointPair>,
    /// When present, Gossip messages between the pair are SILENTLY dropped with ZERO `Lagged` event!
    silent_gossip_drop: BTreeSet<UnorderedEndpointPair>,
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
            let pair = UnorderedEndpointPair::new(a, b);
            if partitioned {
                st.partitioned.insert(pair);
            } else {
                st.partitioned.remove(&pair);
            }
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
                if st
                    .partitioned
                    .contains(&UnorderedEndpointPair::new(self.endpoint, peer))
                {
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
    dirty_kv: BTreeSet<(KvNamespace, Vec<u8>)>,
    dirty_blobs: BTreeSet<BlobChunkId>,
    fail_next_commit: bool,
    fail_next_flush: bool,
    fail_next_flush_after_durable: bool,
}

#[derive(Clone, Default)]
pub struct InMemoryRawStore {
    inner: Arc<Mutex<InMemoryStoreInner>>,
}

impl InMemoryRawStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fault injection: makes the next `commit_batch` fail atomically without modifying `live`.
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

    /// Fault injection: persists `live` to `durable` FIRST and THEN returns an I/O error.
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
                live: recovered.clone(),
                durable: recovered,
                dirty_kv: BTreeSet::new(),
                dirty_blobs: BTreeSet::new(),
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
                        let k = (ns, key);
                        st.dirty_kv.insert(k.clone());
                        st.live.kv.insert(k, value);
                    }
                    KvWriteOp::Delete { ns, key } => {
                        let k = (ns, key);
                        st.live.kv.remove(&k);
                        st.dirty_kv.insert(k);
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
            let dirty_kv = std::mem::take(&mut st.dirty_kv);
            for k in dirty_kv {
                if let Some(v) = st.live.kv.get(&k).cloned() {
                    st.durable.kv.insert(k, v);
                } else {
                    st.durable.kv.remove(&k);
                }
            }
            let dirty_blobs = std::mem::take(&mut st.dirty_blobs);
            for id in dirty_blobs {
                if let Some(v) = st.live.blobs.get(&id).cloned() {
                    st.durable.blobs.insert(id, v);
                } else {
                    st.durable.blobs.remove(&id);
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
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            let max_items = usize::try_from(limit.get()).unwrap_or(usize::MAX);
            let start = match &cursor {
                Some(c) if c.0.as_slice() >= range.prefix.as_slice() => {
                    std::ops::Bound::Excluded((ns, c.0.clone()))
                }
                _ => std::ops::Bound::Included((ns, range.prefix.clone())),
            };
            let mut entries = Vec::new();
            let mut has_more = false;
            for ((entry_ns, key), val) in st.live.kv.range((start, std::ops::Bound::Unbounded)) {
                if *entry_ns != ns || !key.starts_with(&range.prefix) {
                    break;
                }
                if entries.len() == max_items {
                    has_more = true;
                    break;
                }
                entries.push((key.clone(), val.clone()));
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
            let keys: Vec<(KvNamespace, Vec<u8>)> = st
                .live
                .kv
                .range((ns, start_inclusive)..=(ns, end_inclusive))
                .map(|(k, _)| k.clone())
                .collect();
            let count = keys.len() as u64;
            for k in keys {
                st.live.kv.remove(&k);
                st.dirty_kv.insert(k);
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
            st.live.blobs.insert(id, bytes);
            st.dirty_blobs.insert(id);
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
                st.live.blobs.insert(id, bytes);
                st.dirty_blobs.insert(id);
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
            Ok(st.live.blobs.get(&id).cloned())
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
            let present = ids
                .into_iter()
                .filter(|id| st.live.blobs.contains_key(id))
                .collect();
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
                if let Some(raw) = st.live.blobs.get(&id) {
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
                st.live.blobs.remove(&id);
                st.dirty_blobs.insert(id);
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

    fn list_blob_chunk_sizes(&self) -> HalFuture<'_, Result<Vec<(BlobChunkId, u64)>, HalError>> {
        Box::pin(async move {
            let st = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("store lock poisoned".into()))?;
            Ok(st
                .live
                .blobs
                .iter()
                .map(|(&id, bytes)| (id, bytes.len() as u64))
                .collect())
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
            let mut entries = Vec::with_capacity(max.min(st.live.blobs.len()));
            let mut has_more = false;
            let iter: Box<dyn Iterator<Item = (&BlobChunkId, &Bytes)>> = match cursor {
                Some(after) => Box::new(
                    st.live
                        .blobs
                        .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded)),
                ),
                None => Box::new(st.live.blobs.iter()),
            };
            for (&id, bytes) in iter {
                if entries.len() < max {
                    entries.push((id, bytes.len() as u64));
                } else {
                    has_more = true;
                    break;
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
            Ok(!st.live.blobs.is_empty())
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

    /// Jumps ONLY the untrusted wall clock (forward or backward) without touching `monotonic_ms`.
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
