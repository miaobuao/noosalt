//! Core event-driven Fabric engine (`FabricNode`):
//! - Durable storage version gate + `FabricKv` boot & crash recovery
//! - Single ALPN (`spacekernel/1`) symmetric bidirectional `PeerSession` pool with per-connection
//!   mutual Ed25519 handshakes (zero identity oracle on locked/unknown peers)
//! - Separate concurrency pools (`Ceremony`, `ControlRpc`, `BulkTransfer`, `LongStream`)
//! - Real-time 3-tier cancellation registry (domain revocation, device retirement, node lock)
//! - Multi-topic E2EE Gossip registry (`DomainRoot` + `Object(ObjectId)`) with 2s retiring drain

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use bytes::Bytes;
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::{
    AccessDomainId, AlpnId, BlobChunkId, ContentHash, DecodeError, DeviceRef, DomainControlId,
    DomainReconcileStore, Ed25519Signature, EndpointId, EnvPort, FabricKvOp, GcStepOutcome,
    HalError, KernelError, LeaseId, LocalNode, LocalWorkEntry, LocalWorkReason, NodeError,
    ObjectId, RawConnection, RecordId, STORAGE_VERSION_V1, StorageGateAction, SymmetricKey,
    TopicId, TopicScope, WireValue, encode_storage_version, evaluate_storage_gate,
    storage_gate_error_to_hal,
};
use tokio::sync::{
    Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock, Semaphore, broadcast, watch,
};

use crate::ceremonies::CeremonyRuntimeState;
use crate::control_sync::CachedControlSyncUsers;
use crate::direct::DirectStreamRegistry;
use crate::drop::{
    BlindDropCustodianMode, BlindDropStreamKind, BlindDropSubControlCmd, DropBucketId,
    DropSubsystemState,
};
use crate::facade::{FabricEvent, FabricFuture};
use crate::hot_cold::{
    DEFAULT_HOT_DOMAIN_LIMIT, HotColdDomainState, MAX_CONCURRENT_COLD_PATROLS,
    load_domain_activity_from_kv,
};
pub use crate::obligations::SyncObligationEntry;
use crate::wire::{
    CeremonyKindV1, ConnectionPreambleV1, ObjectScope, PeerCaps, PeerLinkReq, PeerLinkResp,
    PeerLinkServerHandshake, PeerQueryTargetV1, ProtocolMismatch, SPACEKERNEL_ALPN,
    ServiceChannelName, SessionHandshakeAckV1, StreamOpenHeaderV1, VerifiedFabricPeerLink,
};

/// Exclusive `FabricKv` bucket partition IDs (prevents numeric collisions across subsystems).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum FabricBucket {
    Meta = 0,
    Obligations = 1,
    DropItems = 2,
    DropSeq = 3,
    DropCursors = 4,
    PendingDeps = 5,
    OfflineObl = 6,
    DropGapSync = 7,
    DhtRoutingTable = 8,
    BlindChunks = 9,
    DomainActivity = 10,
}

const FABRIC_META_KEY_STORE_VERSION: &[u8] = b"fabric_store_version";

pub(crate) const SCAN_PAGE_LIMIT: NonZeroU32 = match NonZeroU32::new(256) {
    Some(v) => v,
    None => unreachable!(),
};
pub(crate) const DEFAULT_SYNC_PIN_TTL_MS: NonZeroU64 = match NonZeroU64::new(3_600_000) {
    Some(v) => v,
    None => unreachable!(),
};

pub(crate) const PURPOSE_SYNC_PHASE_SECRET_INFO: &[u8] = b"spacekernel/sync-phase-secret-info/v1";
pub(crate) const PURPOSE_SYNC_PHASE_SECRET_AAD: &[u8] = b"spacekernel/sync-phase-secret-aad/v1";
pub(crate) const PURPOSE_SYNC_PIN_ID: &[u8] = b"spacekernel/sync-retention-pin/v1";

/// Tight pre-classification timeout for Stream #0 preamble/handshake (blocks slowloris attacks).
pub(crate) const PREAMBLE_TIMEOUT_MS: u64 = 5_000;
/// Bounded wait for a ceremony or version-mismatch client to read the final response frame and
/// close its side before emitting QUIC `CONNECTION_CLOSE` (prevents aborting in-flight frames
/// over high-latency relay paths while capping slot hold time for stalled peers).
const CEREMONY_DRAIN_TIMEOUT_MS: u64 = 5_000;
const STREAM_IO_TIMEOUT_MS: u64 = 15_000;
/// Maximum concurrent pre-classification Stream #0 handshakes.
const MAX_CONCURRENT_PREAUTH_CONNS: usize = 64;
/// Dedicated pool for unauthenticated ceremonies (never shares authenticated RPC slots).
const MAX_CONCURRENT_CEREMONY_STREAMS: usize = 16;
const MAX_CONCURRENT_CEREMONY_STREAMS_PER_PEER: usize = 2;
/// Pool for short-lived control/sync/DropPut RPC streams.
const MAX_CONCURRENT_CONTROL_RPC_STREAMS: usize = 256;
const MAX_CONCURRENT_CONTROL_RPC_PER_PEER: usize = 16;
/// Pool for pipelined bulk blob chunk transfer streams.
const MAX_CONCURRENT_BULK_TRANSFER_STREAMS: usize = 64;
const MAX_CONCURRENT_BULK_TRANSFER_PER_PEER: usize = 8;
/// Pool for long-lived multiplexed `DropSubscribe` and `Direct` streams.
const MAX_CONCURRENT_LONG_STREAMS: usize = 128;
const MAX_CONCURRENT_LONG_STREAMS_PER_PEER: usize = 8;
/// Bounded concurrency for jittered `PeerOffer` gossip replies (blocks `PeerQuery` flood spawn exhaustion).
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_PEER_OFFER_REPLIES: usize = 16;

pub(crate) const MAX_CONCURRENT_MESH_SYNCS: usize = 32;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_CONCURRENT_MESH_SYNCS_PER_DOMAIN: usize = 8;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_MESH_BLOB_FETCHES: usize = 8;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_CONCURRENT_MESH_BLOB_FETCHES_PER_DOMAIN: usize = 2;

/// Retiring gossip topic drain window on benign phase rotation (2 seconds).
pub(crate) const RETIRING_TOPIC_DRAIN_MS: u64 = 2_000;
/// Hard cap on bootstrap peers passed to `join_topic` for large domains.
pub(crate) const MAX_GOSSIP_BOOTSTRAP_PEERS: usize = 8;
/// Hard cap on simultaneously active per-object gossip sub-topics per node.
pub(crate) const MAX_ACTIVE_OBJECT_SUBTOPICS: usize = 256;
/// Bounded LRU capacity for untrusted `PeerOffer` sparse-peer routing hints.
pub(crate) const MAX_SPARSE_PEER_ENTRIES: usize = 1_024;
pub(crate) const MAX_PEERS_PER_SPARSE_TARGET: usize = 8;
/// Suppression window for duplicate `PeerOffer` gossip replies.
pub(crate) const OFFER_SUPPRESSION_WINDOW_MS: u64 = 3_000;
/// Minimum outbound cooldown per `(domain, target)` between `PeerQuery` broadcasts.
pub(crate) const PEER_QUERY_COOLDOWN_MS: u64 = 1_000;
pub(crate) const MAX_RECENT_PEER_QUERIES: usize = 512;

pub(crate) const MAX_SYNC_RECORDS_PER_ROUND: usize = 256;
pub(crate) const MAX_SYNC_RECORDS_BYTES: usize = 3 * 1024 * 1024;
pub(crate) const MAX_RBSR_ROUNDS: usize = 64;
pub(crate) const MAX_CONTROL_SYNC_PAGES: usize = 512;
const MAX_FRAMES_PER_PEER_STREAM: usize = 65_536;
pub(crate) const MAX_FETCH_CHUNKS_RESP_BYTES: usize = 6 * 1024 * 1024;
pub(crate) const FETCH_CHUNKS_BATCH_SIZE: usize = 16;

#[cfg(target_arch = "wasm32")]
pub(crate) async fn drive_concurrent_tasks<Item, NextFut, MakeTask>(
    mut next_item: impl FnMut() -> NextFut,
    mut make_task: MakeTask,
    max_concurrent: usize,
) where
    NextFut: std::future::Future<Output = Option<Item>>,
    MakeTask: FnMut(Item) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
{
    let mut active: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>> = Vec::new();
    let mut pending_next: Option<std::pin::Pin<Box<NextFut>>> = Some(Box::pin(next_item()));
    let mut source_done = false;

    std::future::poll_fn(|cx| {
        loop {
            let mut progressed = false;
            let mut i = 0;
            while i < active.len() {
                if active[i].as_mut().poll(cx).is_ready() {
                    drop(active.swap_remove(i));
                    progressed = true;
                } else {
                    i += 1;
                }
            }
            if !source_done && active.len() < max_concurrent {
                if pending_next.is_none() {
                    pending_next = Some(Box::pin(next_item()));
                }
                if let Some(fut) = pending_next.as_mut()
                    && let std::task::Poll::Ready(opt) = fut.as_mut().poll(cx)
                {
                    pending_next = None;
                    match opt {
                        Some(item) => {
                            active.push(make_task(item));
                            progressed = true;
                        }
                        None => {
                            source_done = true;
                            progressed = true;
                        }
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        if source_done && active.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FabricError {
    Node(NodeError),
    Transport(String),
    Rejected(KernelError),
    RoutedToLocalWork(LocalWorkReason),
    Unauthorized,
    VersionMismatch(ProtocolMismatch),
}

impl From<NodeError> for FabricError {
    fn from(value: NodeError) -> Self {
        Self::Node(value)
    }
}

impl From<KernelError> for FabricError {
    fn from(value: KernelError) -> Self {
        Self::Node(NodeError::Kernel(value))
    }
}

impl fmt::Display for FabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for FabricError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ConvergedSharedCache {
    pub(crate) shared_scope_hash: ContentHash,
    pub(crate) shared_objects: ObjectScope,
    pub(crate) peer_control_head: DomainControlId,
    pub(crate) peer_aoi_version: u64,
    pub(crate) local_aoi_version: u64,
    pub(crate) peer_digest: ContentHash,
    pub(crate) converged_shared_root: ContentHash,
}

#[derive(Debug)]
pub(crate) enum MeshFollowupAction {
    Sync {
        peer: EndpointId,
        domain: AccessDomainId,
    },
    FetchChunks {
        peer: EndpointId,
        domain: AccessDomainId,
        object: ObjectId,
        record_id: RecordId,
        chunk_ids: Vec<BlobChunkId>,
    },
    ReplyPeerOffer {
        domain: AccessDomainId,
        requester: EndpointId,
        targets: Vec<PeerQueryTargetV1>,
        jitter_ms: u64,
    },
    JoinObjectSubtopicPeers {
        domain: AccessDomainId,
        object: ObjectId,
        peers: Vec<EndpointId>,
    },
    RefreshActiveObjectSubtopics,
}

/// Multi-topic gossip registry maintaining `(AccessDomainId, TopicScope) <-> TopicId`,
/// ref-counted per-object sub-topics, and a 2-second retiring-topic drain window on benign rotation.
#[derive(Default)]
pub(crate) struct TopicRegistry {
    active_by_scope:
        BTreeMap<(AccessDomainId, TopicScope), (TopicId, DomainControlId, SymmetricKey)>,
    by_topic: BTreeMap<TopicId, (AccessDomainId, TopicScope, DomainControlId, SymmetricKey)>,
    retiring: BTreeMap<TopicId, (AccessDomainId, TopicScope, u64)>,
    object_sub_refcounts: BTreeMap<(AccessDomainId, ObjectId), usize>,
    domain_root_ephemeral_refcounts: BTreeMap<AccessDomainId, usize>,
}

impl TopicRegistry {
    /// Registers or rotates `(domain, scope)` to `(topic, phase, key)`.
    /// When `drain_until_ms` is `Some(deadline)` and a previous topic is displaced, the old topic
    /// stays decryptable in `retiring` until `deadline` (returns `None`). Otherwise the old topic
    /// is evicted immediately and returned for immediate `leave_topic`.
    pub(crate) fn set_scope(
        &mut self,
        domain: AccessDomainId,
        scope: TopicScope,
        topic: TopicId,
        phase: DomainControlId,
        key: SymmetricKey,
        drain_until_ms: Option<u64>,
    ) -> Option<TopicId> {
        let displaced = self
            .active_by_scope
            .get(&(domain, scope))
            .map(|(t, _, _)| *t);
        self.retiring.remove(&topic);
        self.active_by_scope
            .insert((domain, scope), (topic, phase, key.clone()));
        self.by_topic.insert(topic, (domain, scope, phase, key));

        if let Some(old_t) = displaced
            && old_t != topic
        {
            if let Some(deadline) = drain_until_ms {
                self.retiring.insert(old_t, (domain, scope, deadline));
                return None;
            }
            self.retiring.remove(&old_t);
            self.by_topic.remove(&old_t);
            return Some(old_t);
        }
        None
    }

    /// Removes ALL active & retiring topics and sub-topic refcounts belonging to `domain` (0ms drain).
    pub(crate) fn remove_domain_all(&mut self, domain: AccessDomainId) -> Vec<TopicId> {
        let mut removed = Vec::new();
        let active_keys: Vec<(AccessDomainId, TopicScope)> = self
            .active_by_scope
            .keys()
            .filter(|(d, _)| *d == domain)
            .copied()
            .collect();
        for key in active_keys {
            if let Some((t, _, _)) = self.active_by_scope.remove(&key) {
                self.by_topic.remove(&t);
                self.retiring.remove(&t);
                removed.push(t);
            }
        }
        let retiring_topics: Vec<TopicId> = self
            .retiring
            .iter()
            .filter(|(_, (d, _, _))| *d == domain)
            .map(|(t, _)| *t)
            .collect();
        for t in retiring_topics {
            self.retiring.remove(&t);
            self.by_topic.remove(&t);
            removed.push(t);
        }
        self.object_sub_refcounts.retain(|(d, _), _| *d != domain);
        self.domain_root_ephemeral_refcounts.remove(&domain);
        removed
    }

    pub(crate) fn remove_scope(
        &mut self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> Option<TopicId> {
        let (topic, _, _) = self.active_by_scope.remove(&(domain, scope))?;
        self.retiring.remove(&topic);
        self.by_topic.remove(&topic);
        Some(topic)
    }

    pub(crate) fn prune_expired_retiring(&mut self, now_ms: u64) -> Vec<TopicId> {
        let expired: Vec<TopicId> = self
            .retiring
            .iter()
            .filter(|(_, (_, _, exp))| now_ms >= *exp)
            .map(|(t, _)| *t)
            .collect();
        let mut to_leave = Vec::new();
        for t in expired {
            if let Some((dom, scope, _)) = self.retiring.remove(&t) {
                let is_unreferenced_object = matches!(scope, TopicScope::Object(oid) if !self.object_sub_refcounts.contains_key(&(dom, oid)));
                let still_active = self
                    .active_by_scope
                    .get(&(dom, scope))
                    .is_some_and(|(cur, _, _)| *cur == t);
                if still_active && is_unreferenced_object {
                    self.active_by_scope.remove(&(dom, scope));
                    self.by_topic.remove(&t);
                    to_leave.push(t);
                } else if !still_active {
                    self.by_topic.remove(&t);
                    to_leave.push(t);
                }
            }
        }
        to_leave
    }

    pub(crate) fn active_object_subtopic_count(&self) -> usize {
        self.active_by_scope
            .keys()
            .filter(|(_, scope)| matches!(scope, TopicScope::Object(_)))
            .count()
    }

    pub(crate) fn has_object_subscribers(&self, domain: AccessDomainId, object: ObjectId) -> bool {
        self.object_sub_refcounts
            .get(&(domain, object))
            .is_some_and(|&c| c > 0)
    }

    pub(crate) fn mark_unreferenced_object_retiring(
        &mut self,
        domain: AccessDomainId,
        object: ObjectId,
        deadline_ms: u64,
    ) -> bool {
        if self.has_object_subscribers(domain, object) {
            return false;
        }
        if let Some((topic, _, _)) = self
            .active_by_scope
            .get(&(domain, TopicScope::Object(object)))
        {
            self.retiring
                .insert(*topic, (domain, TopicScope::Object(object), deadline_ms));
            return true;
        }
        false
    }

    pub(crate) fn active_object_scopes(&self, domain: AccessDomainId) -> Vec<ObjectId> {
        self.active_by_scope
            .keys()
            .filter_map(|(d, scope)| match scope {
                TopicScope::Object(oid) if *d == domain => Some(*oid),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn active_subscribed_objects(&self) -> Vec<(AccessDomainId, ObjectId)> {
        self.object_sub_refcounts
            .iter()
            .filter_map(|(&(d, oid), &count)| (count > 0).then_some((d, oid)))
            .collect()
    }

    pub(crate) fn inc_object_sub(
        &mut self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<usize, FabricError> {
        let already_counted = self.object_sub_refcounts.contains_key(&(domain, object))
            || self
                .active_by_scope
                .contains_key(&(domain, TopicScope::Object(object)));
        if !already_counted && self.active_object_subtopic_count() >= MAX_ACTIVE_OBJECT_SUBTOPICS {
            return Err(FabricError::Transport(
                "active object sub-topic limit reached".into(),
            ));
        }
        if let Some((topic, _, _)) = self
            .active_by_scope
            .get(&(domain, TopicScope::Object(object)))
        {
            self.retiring.remove(topic);
        }
        let count = self
            .object_sub_refcounts
            .entry((domain, object))
            .or_insert(0);
        *count = count.saturating_add(1);
        Ok(*count)
    }

    pub(crate) fn dec_object_sub(&mut self, domain: AccessDomainId, object: ObjectId) -> usize {
        if let Some(count) = self.object_sub_refcounts.get_mut(&(domain, object)) {
            *count = count.saturating_sub(1);
            let rem = *count;
            if rem == 0 {
                self.object_sub_refcounts.remove(&(domain, object));
            }
            return rem;
        }
        0
    }

    pub(crate) fn get_by_scope(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> Option<(TopicId, DomainControlId, SymmetricKey)> {
        self.active_by_scope.get(&(domain, scope)).cloned()
    }

    pub(crate) fn get_by_topic(
        &self,
        topic: TopicId,
    ) -> Option<(AccessDomainId, TopicScope, DomainControlId, SymmetricKey)> {
        self.by_topic.get(&topic).cloned()
    }

    pub(crate) fn inc_domain_root_ephemeral(&mut self, domain: AccessDomainId) -> usize {
        let count = self
            .domain_root_ephemeral_refcounts
            .entry(domain)
            .or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    pub(crate) fn dec_domain_root_ephemeral(&mut self, domain: AccessDomainId) -> usize {
        if let Some(count) = self.domain_root_ephemeral_refcounts.get_mut(&domain) {
            *count = count.saturating_sub(1);
            let rem = *count;
            if rem == 0 {
                self.domain_root_ephemeral_refcounts.remove(&domain);
            }
            return rem;
        }
        0
    }

    pub(crate) fn has_domain_ephemeral_subscribers(&self, domain: AccessDomainId) -> bool {
        self.domain_root_ephemeral_refcounts
            .get(&domain)
            .is_some_and(|&c| c > 0)
            || self
                .object_sub_refcounts
                .iter()
                .any(|(&(d, _), &c)| d == domain && c > 0)
    }

    pub(crate) fn ephemeral_pinned_domains(&self) -> BTreeSet<AccessDomainId> {
        let mut pinned = BTreeSet::new();
        for (&d, &count) in &self.domain_root_ephemeral_refcounts {
            if count > 0 {
                pinned.insert(d);
            }
        }
        for (&(d, _), &count) in &self.object_sub_refcounts {
            if count > 0 {
                pinned.insert(d);
            }
        }
        pinned
    }

    pub(crate) fn active_domain_roots(&self) -> BTreeSet<AccessDomainId> {
        self.active_by_scope
            .keys()
            .filter_map(|&(d, scope)| matches!(scope, TopicScope::DomainRoot).then_some(d))
            .collect()
    }

    pub(crate) fn active_scope_count(&self) -> usize {
        self.active_by_scope.len()
    }

    pub(crate) fn tracked_domains(&self) -> BTreeSet<AccessDomainId> {
        let mut out = BTreeSet::new();
        for &(d, _) in self.active_by_scope.keys() {
            out.insert(d);
        }
        for &(d, _, _) in self.retiring.values() {
            out.insert(d);
        }
        out
    }

    pub(crate) fn clear_returning_topics(&mut self) -> Vec<TopicId> {
        let topics: Vec<TopicId> = self.by_topic.keys().copied().collect();
        self.active_by_scope.clear();
        self.by_topic.clear();
        self.retiring.clear();
        self.object_sub_refcounts.clear();
        self.domain_root_ephemeral_refcounts.clear();
        topics
    }
}

/// Bounded LRU-ish routing hint cache populated from untrusted `PeerOffer` / `PeerQuery` /
/// `NeighborUp` observations across all sparse discovery targets (`BlobChunk`, `ObjectSubtopic`,
/// and `DirectListener`).
#[derive(Default)]
pub(crate) struct SparsePeerCache {
    peers: BTreeMap<(AccessDomainId, PeerQueryTargetV1), Vec<EndpointId>>,
    order: VecDeque<(AccessDomainId, PeerQueryTargetV1)>,
}

impl SparsePeerCache {
    pub(crate) fn record(
        &mut self,
        domain: AccessDomainId,
        target: PeerQueryTargetV1,
        peer: EndpointId,
    ) {
        let key = (domain, target);
        if let Some(list) = self.peers.get_mut(&key) {
            if !list.contains(&peer) {
                if list.len() >= MAX_PEERS_PER_SPARSE_TARGET {
                    list.remove(0);
                }
                list.push(peer);
            }
            return;
        }
        while self.peers.len() >= MAX_SPARSE_PEER_ENTRIES {
            let Some(evict) = self.order.pop_front() else {
                break;
            };
            self.peers.remove(&evict);
        }
        self.order.push_back(key.clone());
        self.peers.insert(key, vec![peer]);
    }

    pub(crate) fn get(
        &self,
        domain: AccessDomainId,
        target: &PeerQueryTargetV1,
    ) -> Vec<EndpointId> {
        self.peers
            .get(&(domain, target.clone()))
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn remove_domain(&mut self, domain: AccessDomainId) {
        self.peers.retain(|(d, _), _| *d != domain);
        self.order.retain(|(d, _)| *d != domain);
    }

    pub(crate) fn clear(&mut self) {
        self.peers.clear();
        self.order.clear();
    }
}

/// Symmetric authenticated `spacekernel/1` connection session shared across outbound & inbound
/// multiplexed streams (both endpoints symmetrically call `open_bi` and `accept_bi`).
pub(crate) struct PeerSession {
    pub(crate) id: u64,
    pub(crate) endpoint: EndpointId,
    pub(crate) verified: VerifiedFabricPeerLink,
    pub(crate) conn: Arc<dyn RawConnection>,
}

impl PeerSession {
    pub(crate) fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum InboundPoolKind {
    Ceremony,
    ControlRpc,
    BulkTransfer,
    LongStream,
}

impl InboundPoolKind {
    const fn per_peer_cap(self) -> usize {
        match self {
            Self::Ceremony => MAX_CONCURRENT_CEREMONY_STREAMS_PER_PEER,
            Self::ControlRpc => MAX_CONCURRENT_CONTROL_RPC_PER_PEER,
            Self::BulkTransfer => MAX_CONCURRENT_BULK_TRANSFER_PER_PEER,
            Self::LongStream => MAX_CONCURRENT_LONG_STREAMS_PER_PEER,
        }
    }
}

/// RAII guard decrementing per-peer inbound stream concurrency for one `TrafficClass` pool.
/// Holds only `Weak<FabricNode>` so buffered `DirectStreamHandle`s never create an `Arc` cycle.
pub(crate) struct InboundPoolPeerGuard {
    fabric: Weak<FabricNode>,
    pool: InboundPoolKind,
    peer: EndpointId,
}

impl Drop for InboundPoolPeerGuard {
    fn drop(&mut self) {
        if let Some(fabric) = self.fabric.upgrade()
            && let Ok(mut st) = fabric.state.lock()
            && let Some(count) = st.inbound_streams_per_peer.get_mut(&(self.pool, self.peer))
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.inbound_streams_per_peer.remove(&(self.pool, self.peer));
            }
        }
    }
}

/// Real-time cancellation handle registered for any long-lived domain/device stream.
struct CancelRegistration {
    peer: DeviceRef,
    domains: Vec<AccessDomainId>,
    object: Option<ObjectId>,
    peer_requires_write: bool,
    local_requires_write: bool,
    tx: watch::Sender<bool>,
}

#[derive(Default)]
pub(crate) struct StreamCancellationRegistry {
    next_id: u64,
    entries: BTreeMap<u64, CancelRegistration>,
}

struct CancelEntrySnapshot {
    id: u64,
    peer: DeviceRef,
    domains: Vec<AccessDomainId>,
    object: Option<ObjectId>,
    peer_requires_write: bool,
    local_requires_write: bool,
}

impl StreamCancellationRegistry {
    fn register(
        &mut self,
        peer: DeviceRef,
        domains: Vec<AccessDomainId>,
        object: Option<ObjectId>,
        peer_requires_write: bool,
        local_requires_write: bool,
    ) -> (u64, watch::Receiver<bool>) {
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        let (tx, rx) = watch::channel(false);
        self.entries.insert(
            id,
            CancelRegistration {
                peer,
                domains,
                object,
                peer_requires_write,
                local_requires_write,
                tx,
            },
        );
        (id, rx)
    }

    fn remove(&mut self, id: u64) {
        self.entries.remove(&id);
    }

    fn cancel_ids(&self, ids: &[u64]) {
        for id in ids {
            if let Some(entry) = self.entries.get(id) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel receiver may already have dropped"
                )]
                let _ = entry.tx.send(true);
            }
        }
    }

    fn snapshot_for_domains(
        &self,
        affected_domains: &BTreeSet<AccessDomainId>,
    ) -> Vec<CancelEntrySnapshot> {
        self.entries
            .iter()
            .filter(|(_, e)| e.domains.iter().any(|d| affected_domains.contains(d)))
            .map(|(&id, e)| CancelEntrySnapshot {
                id,
                peer: e.peer,
                domains: e.domains.clone(),
                object: e.object,
                peer_requires_write: e.peer_requires_write,
                local_requires_write: e.local_requires_write,
            })
            .collect()
    }

    fn cancel_matching(&self, mut predicate: impl FnMut(&CancelRegistration) -> bool) {
        for entry in self.entries.values() {
            if predicate(entry) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel receiver may already have dropped"
                )]
                let _ = entry.tx.send(true);
            }
        }
    }

    fn cancel_all(&self) {
        for entry in self.entries.values() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel receiver may already have dropped"
            )]
            let _ = entry.tx.send(true);
        }
    }
}

/// RAII guard removing a stream cancellation entry when its stream terminates.
pub(crate) struct StreamCancelGuard {
    registry: Arc<Mutex<StreamCancellationRegistry>>,
    id: u64,
}

impl Drop for StreamCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.remove(self.id);
        }
    }
}

/// RAII guard removing `(peer, domain)` from `in_flight_syncs` and decrementing per-domain
/// sync concurrency even if a task panics or aborts.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct InFlightSyncGuard {
    pub(crate) fabric: Arc<FabricNode>,
    pub(crate) key: (EndpointId, AccessDomainId),
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for InFlightSyncGuard {
    fn drop(&mut self) {
        let mut became_idle = false;
        if let Ok(mut st) = self.fabric.state.lock() {
            st.in_flight_syncs.remove(&self.key);
            if let Some(count) = st.in_flight_syncs_per_domain.get_mut(&self.key.1) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    st.in_flight_syncs_per_domain.remove(&self.key.1);
                    became_idle = true;
                }
            }
        }
        if became_idle {
            self.fabric.emit_network_state_changed();
        }
    }
}

/// RAII guard decrementing per-domain background blob-fetch concurrency even on panic/abort.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct InFlightBlobFetchGuard {
    pub(crate) fabric: Arc<FabricNode>,
    pub(crate) domain: AccessDomainId,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for InFlightBlobFetchGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fabric.state.lock()
            && let Some(count) = st.in_flight_blob_fetches_per_domain.get_mut(&self.domain)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.in_flight_blob_fetches_per_domain.remove(&self.domain);
            }
        }
    }
}

/// One multiplexed custodian `BlindDrop::Subscribe` stream covering all active mailboxes on a
/// single custodian endpoint.
pub(crate) struct ActiveDropSubscription {
    pub(crate) buckets: BTreeSet<DropBucketId>,
    pub(crate) alive: Arc<AtomicBool>,
    pub(crate) control_tx: tokio::sync::mpsc::Sender<BlindDropSubControlCmd>,
    pub(crate) _handle: AbortOnDropHandle<()>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EmittedDigestStamp {
    pub(crate) control_head: DomainControlId,
    pub(crate) aoi_version: u64,
    pub(crate) aoi_scope_hash: ContentHash,
    pub(crate) scoped_sync_root: ContentHash,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CompletedObligationStats {
    pub(crate) meta_done: u64,
    pub(crate) files_done: u64,
    pub(crate) bytes_done: u64,
}

pub(crate) struct FabricRuntimeState {
    pub(crate) known_peers: BTreeSet<EndpointId>,
    pub(crate) peer_caps: BTreeMap<EndpointId, (DeviceRef, PeerCaps)>,
    pub(crate) topics: TopicRegistry,
    pub(crate) hot_cold: HotColdDomainState,
    pub(crate) topic_bootstrapped_peers: BTreeMap<TopicId, BTreeSet<EndpointId>>,
    pub(crate) sparse_peers: SparsePeerCache,
    /// Tracks `(window_start_ms, distinct_sender_endpoints)` for `PeerOffer` storm suppression.
    pub(crate) recent_peer_offers:
        BTreeMap<(AccessDomainId, PeerQueryTargetV1), (u64, Vec<EndpointId>)>,
    /// Tracks last outbound `PeerQuery` monotonic timestamp per `(domain, target)` for cooldown.
    pub(crate) recent_peer_queries: BTreeMap<(AccessDomainId, PeerQueryTargetV1), u64>,
    pub(crate) aoi: BTreeMap<AccessDomainId, (u64, ObjectScope)>,
    pub(crate) converged_shared: BTreeMap<(EndpointId, AccessDomainId), ConvergedSharedCache>,
    pub(crate) full_uc_synced_head: BTreeMap<(EndpointId, AccessDomainId), Option<DomainControlId>>,
    pub(crate) last_emitted_digest: BTreeMap<AccessDomainId, EmittedDigestStamp>,
    pub(crate) obligations: BTreeMap<RecordId, SyncObligationEntry>,
    pub(crate) completed_obligations: BTreeMap<AccessDomainId, CompletedObligationStats>,
    pub(crate) required_sync_replicas: NonZeroU8,
    pub(crate) pending_blob_leases: BTreeMap<Vec<BlobChunkId>, Vec<LeaseId>>,
    pub(crate) pending_object_leases: BTreeMap<(AccessDomainId, ObjectId), LeaseId>,
    pub(crate) next_session_id: u64,
    pub(crate) preferred_sessions: BTreeMap<EndpointId, Arc<PeerSession>>,
    pub(crate) all_sessions: BTreeMap<EndpointId, Vec<Arc<PeerSession>>>,
    pub(crate) inbound_streams_per_peer: BTreeMap<(InboundPoolKind, EndpointId), usize>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) in_flight_syncs: BTreeSet<(EndpointId, AccessDomainId)>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) in_flight_syncs_per_domain: BTreeMap<AccessDomainId, usize>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) in_flight_blob_fetches_per_domain: BTreeMap<AccessDomainId, usize>,
}

impl Default for FabricRuntimeState {
    fn default() -> Self {
        Self {
            known_peers: BTreeSet::new(),
            peer_caps: BTreeMap::new(),
            topics: TopicRegistry::default(),
            hot_cold: HotColdDomainState::default(),
            topic_bootstrapped_peers: BTreeMap::new(),
            sparse_peers: SparsePeerCache::default(),
            recent_peer_offers: BTreeMap::new(),
            recent_peer_queries: BTreeMap::new(),
            aoi: BTreeMap::new(),
            converged_shared: BTreeMap::new(),
            full_uc_synced_head: BTreeMap::new(),
            last_emitted_digest: BTreeMap::new(),
            obligations: BTreeMap::new(),
            completed_obligations: BTreeMap::new(),
            required_sync_replicas: NonZeroU8::MIN,
            pending_blob_leases: BTreeMap::new(),
            pending_object_leases: BTreeMap::new(),
            next_session_id: 0,
            preferred_sessions: BTreeMap::new(),
            all_sessions: BTreeMap::new(),
            inbound_streams_per_peer: BTreeMap::new(),
            #[cfg(not(target_arch = "wasm32"))]
            in_flight_syncs: BTreeSet::new(),
            #[cfg(not(target_arch = "wasm32"))]
            in_flight_syncs_per_domain: BTreeMap::new(),
            #[cfg(not(target_arch = "wasm32"))]
            in_flight_blob_fetches_per_domain: BTreeMap::new(),
        }
    }
}

/// Hard ceiling on per-frame payload size enforced for any pluggable `NodeServiceHandler` (256 KiB).
pub const MAX_SERVICE_FRAME_BYTES_CEILING: usize = 256 * 1024;

/// Inbound concurrency pool chosen by a pluggable [`NodeServiceHandler`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceInboundPool {
    ControlRpc,
    LongStream,
}

pub(crate) async fn wait_watch_change<T: Copy>(
    rx: &mut watch::Receiver<T>,
    pred: impl Fn(T) -> bool,
) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "channel closure or predicate match both signal wait completion"
    )]
    let _ = rx.wait_for(|v| pred(*v)).await;
}

/// Bounded framed stream context passed to [`NodeServiceHandler::handle_stream`] on
/// `ConnectionPreambleV1::Service(name)` under the single `SPACEKERNEL_ALPN`.
pub struct ServiceStreamContext {
    peer_endpoint: EndpointId,
    remote_ip: Option<IpAddr>,
    stream: Box<dyn node_substrate::ByteStream>,
    max_frame_bytes: usize,
    env: Arc<dyn EnvPort>,
    shutdown_rx: watch::Receiver<u64>,
    start_shutdown_gen: u64,
}

impl ServiceStreamContext {
    pub const fn peer_endpoint(&self) -> EndpointId {
        self.peer_endpoint
    }

    pub const fn remote_ip(&self) -> Option<IpAddr> {
        self.remote_ip
    }

    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    pub fn env(&self) -> &Arc<dyn EnvPort> {
        &self.env
    }

    pub fn shutdown_rx(&self) -> watch::Receiver<u64> {
        self.shutdown_rx.clone()
    }

    pub fn is_shutdown(&self) -> bool {
        *self.shutdown_rx.borrow() != self.start_shutdown_gen
    }

    pub async fn recv_frame_timed_ms(&self, timeout_ms: u64) -> Result<Option<Bytes>, FabricError> {
        if self.is_shutdown() {
            return Err(FabricError::Transport("service stream cancelled".into()));
        }
        let mut shutdown_rx = self.shutdown_rx.clone();
        let start_gen = self.start_shutdown_gen;
        let map_hal = |err: HalError| match err {
            HalError::Corrupt(_) => {
                FabricError::Rejected(KernelError::Decode(DecodeError::LimitExceeded))
            }
            other => FabricError::Transport(other.to_string()),
        };
        let received = {
            #[cfg(not(target_arch = "wasm32"))]
            {
                tokio::select! {
                    biased;
                    _ = wait_watch_change(&mut shutdown_rx, |g| g != start_gen) => {
                        return Err(FabricError::Transport("service stream cancelled".into()));
                    }
                    res = tokio::time::timeout(
                        Duration::from_millis(timeout_ms),
                        self.stream.recv_frame_bounded(self.max_frame_bytes),
                    ) => {
                        match res {
                            Ok(inner) => inner.map_err(map_hal)?,
                            Err(_) => {
                                return Err(FabricError::Transport(
                                    "service stream recv timed out".into(),
                                ));
                            }
                        }
                    }
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                tokio::select! {
                    biased;
                    _ = wait_watch_change(&mut shutdown_rx, |g| g != start_gen) => {
                        return Err(FabricError::Transport("service stream cancelled".into()));
                    }
                    res = self.stream.recv_frame_bounded(self.max_frame_bytes) => {
                        res.map_err(map_hal)?
                    }
                    () = self.env.sleep_ms(timeout_ms) => {
                        return Err(FabricError::Transport(
                            "service stream recv timed out".into(),
                        ));
                    }
                }
            }
        };
        if let Some(ref frame) = received
            && frame.len() > self.max_frame_bytes
        {
            return Err(FabricError::Rejected(KernelError::Decode(
                DecodeError::LimitExceeded,
            )));
        }
        Ok(received)
    }

    pub async fn recv_frame(&self) -> Result<Option<Bytes>, FabricError> {
        self.recv_frame_timed_ms(STREAM_IO_TIMEOUT_MS).await
    }

    pub async fn send_frame_timed_ms(
        &self,
        frame: Bytes,
        timeout_ms: u64,
    ) -> Result<(), FabricError> {
        if frame.len() > self.max_frame_bytes {
            return Err(FabricError::Rejected(KernelError::Decode(
                DecodeError::LimitExceeded,
            )));
        }
        if self.is_shutdown() {
            return Err(FabricError::Transport("service stream cancelled".into()));
        }
        let mut shutdown_rx = self.shutdown_rx.clone();
        let start_gen = self.start_shutdown_gen;
        #[cfg(not(target_arch = "wasm32"))]
        {
            tokio::select! {
                biased;
                _ = wait_watch_change(&mut shutdown_rx, |g| g != start_gen) => {
                    Err(FabricError::Transport("service stream cancelled".into()))
                }
                res = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    self.stream.send_frame(frame),
                ) => {
                    match res {
                        Ok(inner) => inner.map_err(|e| FabricError::Transport(e.to_string())),
                        Err(_) => Err(FabricError::Transport("service stream send timed out".into())),
                    }
                }
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            tokio::select! {
                biased;
                _ = wait_watch_change(&mut shutdown_rx, |g| g != start_gen) => {
                    Err(FabricError::Transport("service stream cancelled".into()))
                }
                res = self.stream.send_frame(frame) => {
                    res.map_err(|e| FabricError::Transport(e.to_string()))
                }
                () = self.env.sleep_ms(timeout_ms) => {
                    Err(FabricError::Transport("service stream send timed out".into()))
                }
            }
        }
    }

    pub async fn send_frame(&self, frame: Bytes) -> Result<(), FabricError> {
        self.send_frame_timed_ms(frame, STREAM_IO_TIMEOUT_MS).await
    }

    /// Waits briefly for the remote peer to finish reading our final response frame and close its
    /// stream before closing locally (bounded by `CEREMONY_DRAIN_TIMEOUT_MS` and shutdown watch).
    pub async fn drain_and_close(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort peer close drain before service stream close"
        )]
        let _ = self.recv_frame_timed_ms(CEREMONY_DRAIN_TIMEOUT_MS).await;
        self.stream.close().await;
    }

    pub async fn close(&self) {
        self.stream.close().await;
    }
}

/// Pluggable node service handler dispatched via `ConnectionPreambleV1::Service(name)` under the
/// single `SPACEKERNEL_ALPN`. Registered via `Weak` + [`ServiceRegistrationGuard`] to prevent
/// reference cycles with [`FabricNode`].
pub trait NodeServiceHandler: Send + Sync {
    fn inbound_pool(&self) -> ServiceInboundPool;
    fn max_frame_bytes(&self) -> usize;
    fn handle_stream(&self, ctx: ServiceStreamContext) -> FabricFuture<'_, ()>;
    fn on_lock(&self) {}
    fn on_unlock(&self) {}
    fn on_access_revoked(&self) {}
}

struct RegisteredServiceEntry {
    id: u64,
    handler: Weak<dyn NodeServiceHandler>,
}

#[derive(Default)]
struct ServiceHandlerRegistry {
    next_id: u64,
    handlers: BTreeMap<ServiceChannelName, RegisteredServiceEntry>,
}

/// RAII guard unregistering a [`NodeServiceHandler`] from [`FabricNode`] when dropped.
pub struct ServiceRegistrationGuard {
    fabric: Weak<FabricNode>,
    name: ServiceChannelName,
    registration_id: u64,
}

impl ServiceRegistrationGuard {
    pub fn name(&self) -> &ServiceChannelName {
        &self.name
    }
}

impl Drop for ServiceRegistrationGuard {
    fn drop(&mut self) {
        if let Some(fabric) = self.fabric.upgrade()
            && let Ok(mut reg) = fabric.service_handlers.lock()
            && reg
                .handlers
                .get(&self.name)
                .is_some_and(|e| e.id == self.registration_id)
        {
            reg.handlers.remove(&self.name);
        }
    }
}

/// RAII guard cancelling all live sessions, streams, and spawned stream child tasks when
/// `run_stream_accept_loop` is aborted.
pub(crate) struct AcceptLoopShutdownGuard {
    session_shutdown_tx: watch::Sender<u64>,
    stream_cancellations: Arc<Mutex<StreamCancellationRegistry>>,
    #[cfg(not(target_arch = "wasm32"))]
    stream_task_aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
    #[cfg(not(target_arch = "wasm32"))]
    service_stream_aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Drop for AcceptLoopShutdownGuard {
    fn drop(&mut self) {
        self.session_shutdown_tx
            .send_modify(|g| *g = g.wrapping_add(1));
        if let Ok(reg) = self.stream_cancellations.lock() {
            reg.cancel_all();
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(mut list) = self.service_stream_aborts.lock() {
            for h in list.drain(..) {
                h.abort();
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(mut list) = self.stream_task_aborts.lock() {
            for h in list.drain(..) {
                h.abort();
            }
        }
    }
}

/// Independent RAII guard aborting spawned mesh followup tasks when `run_mesh_event_loop` stops
/// without tearing down unrelated active `PeerSession`s.
pub(crate) struct MeshLoopShutdownGuard {
    #[cfg(not(target_arch = "wasm32"))]
    mesh_task_aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Drop for MeshLoopShutdownGuard {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(mut list) = self.mesh_task_aborts.lock() {
            for h in list.drain(..) {
                h.abort();
            }
        }
    }
}

pub struct FabricNode {
    self_weak: Weak<Self>,
    pub(crate) node: Arc<LocalNode>,
    pub(crate) caps: PeerCaps,
    pub(crate) state: Mutex<FabricRuntimeState>,
    pub(crate) drop: Mutex<DropSubsystemState>,
    pub(crate) ceremonies: Mutex<CeremonyRuntimeState>,
    pub(crate) direct_listeners: Arc<Mutex<DirectStreamRegistry>>,
    service_handlers: Mutex<ServiceHandlerRegistry>,
    pub(crate) stream_cancellations: Arc<Mutex<StreamCancellationRegistry>>,
    pub(crate) session_shutdown_tx: watch::Sender<u64>,
    pub(crate) blind_drop_mode_tx: watch::Sender<BlindDropCustodianMode>,
    pub(crate) blind_access_rev_tx: watch::Sender<u64>,
    #[cfg(not(target_arch = "wasm32"))]
    stream_task_aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
    #[cfg(not(target_arch = "wasm32"))]
    service_stream_aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
    #[cfg(not(target_arch = "wasm32"))]
    mesh_task_aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
    pub(crate) peer_offer_notify: Arc<Notify>,
    pub(crate) domain_control_gates: Mutex<BTreeMap<AccessDomainId, Arc<AsyncRwLock<()>>>>,
    peer_dial_locks: Mutex<BTreeMap<EndpointId, Arc<AsyncMutex<()>>>>,
    pub(crate) drop_write_gate: AsyncMutex<()>,
    pub(crate) blind_chunk_write_gate: AsyncMutex<()>,
    pub(crate) blind_token_gate: AsyncMutex<()>,
    pub(crate) drop_recv_gate: AsyncMutex<()>,
    pub(crate) dht_card_build_gate: AsyncMutex<()>,
    pub(crate) hot_reconcile_gate: AsyncMutex<()>,
    pub(crate) drop_reconcile_gate: AsyncMutex<()>,
    /// Keyed strictly by custodian `EndpointId`: 1 multiplexed DropSubscribe stream per custodian.
    pub(crate) drop_subscriptions: AsyncMutex<BTreeMap<EndpointId, ActiveDropSubscription>>,
    pub(crate) cold_patrol_semaphore: Arc<Semaphore>,
    pub(crate) blind_chunk_upload_sem: Arc<Semaphore>,
    preauth_semaphore: Arc<Semaphore>,
    ceremony_semaphore: Arc<Semaphore>,
    control_rpc_semaphore: Arc<Semaphore>,
    bulk_transfer_semaphore: Arc<Semaphore>,
    long_stream_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) mesh_sync_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) mesh_blob_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) peer_offer_semaphore: Arc<Semaphore>,
    pub(crate) events_tx: broadcast::Sender<FabricEvent>,
}

impl FabricNode {
    /// Boots `FabricNode` over a `LocalNode`, checking the linear storage version gate and
    /// recovering durable `SyncObligation`s and isolated `Drop` subsystem state from `FabricKv`.
    pub async fn boot(node: Arc<LocalNode>, caps: PeerCaps) -> Result<Arc<Self>, FabricError> {
        let default_mode = if caps.storage_class == crate::wire::StorageClass::Ephemeral {
            BlindDropCustodianMode::Off
        } else {
            BlindDropCustodianMode::Active
        };
        Self::boot_with_drop_mode(node, caps, default_mode).await
    }

    /// Boots `FabricNode` with an explicit initial [`BlindDropCustodianMode`] so client-only
    /// platforms (Web/WASM, Mobile, opt-out Desktop) hydrate directly into `ClientDhtCache`
    /// without ever exposing an `Active` DHT server boot window.
    pub async fn boot_with_drop_mode(
        node: Arc<LocalNode>,
        caps: PeerCaps,
        initial_drop_mode: BlindDropCustodianMode,
    ) -> Result<Arc<Self>, FabricError> {
        Self::boot_with_hot_domain_limit(node, caps, initial_drop_mode, DEFAULT_HOT_DOMAIN_LIMIT)
            .await
    }

    /// Boots `FabricNode` with explicit initial [`BlindDropCustodianMode`] and non-pinned LRU
    /// `hot_domain_limit` (enforced from the very first topic reconciliation on boot).
    pub async fn boot_with_hot_domain_limit(
        node: Arc<LocalNode>,
        caps: PeerCaps,
        initial_drop_mode: BlindDropCustodianMode,
        hot_domain_limit: usize,
    ) -> Result<Arc<Self>, FabricError> {
        let (events_tx, _) = broadcast::channel(512);
        let mut st = FabricRuntimeState {
            hot_cold: HotColdDomainState::with_limit(hot_domain_limit),
            ..FabricRuntimeState::default()
        };

        let kv = node.fabric_kv();
        let stored_fabric_ver = kv
            .get(FabricBucket::Meta as u8, FABRIC_META_KEY_STORE_VERSION)
            .await?;
        let is_fabric_store_empty = if stored_fabric_ver.is_none() {
            let one = NonZeroU32::MIN;
            let mut empty = true;
            for bucket in [
                FabricBucket::Meta,
                FabricBucket::Obligations,
                FabricBucket::DropItems,
                FabricBucket::DropSeq,
                FabricBucket::DropCursors,
                FabricBucket::PendingDeps,
                FabricBucket::OfflineObl,
                FabricBucket::DropGapSync,
                FabricBucket::DhtRoutingTable,
                FabricBucket::BlindChunks,
                FabricBucket::DomainActivity,
            ] {
                let (entries, _) = kv
                    .scan_prefix(bucket as u8, Vec::new(), None, one)
                    .await?
                    .into_parts();
                if !entries.is_empty() {
                    empty = false;
                    break;
                }
            }
            empty
        } else {
            false
        };
        match evaluate_storage_gate(
            stored_fabric_ver.as_deref(),
            is_fabric_store_empty,
            STORAGE_VERSION_V1,
        )
        .map_err(|err| {
            FabricError::Node(NodeError::Hal(storage_gate_error_to_hal(
                "fabric store",
                err,
            )))
        })? {
            StorageGateAction::Bootstrap(ver) => {
                kv.commit(vec![FabricKvOp::Put {
                    bucket: FabricBucket::Meta as u8,
                    key: FABRIC_META_KEY_STORE_VERSION.to_vec(),
                    value: Bytes::copy_from_slice(&encode_storage_version(ver)),
                }])
                .await?;
            }
            StorageGateAction::Ready => {}
            StorageGateAction::Upgrade { from, to } => {
                return Err(FabricError::Node(NodeError::Hal(HalError::Store(format!(
                    "unsupported fabric store version {from} (expected {to})"
                )))));
            }
        }

        let mut cursor = None;
        let mut stale_satisfied_ops = Vec::new();
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::Obligations as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                let entry = SyncObligationEntry::from_canonical_bytes(&val).map_err(|e| {
                    FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                        "corrupt sync obligation row during boot: {e:?}"
                    ))))
                })?;
                if entry.is_satisfied() {
                    stale_satisfied_ops.push(FabricKvOp::Delete {
                        bucket: FabricBucket::Obligations as u8,
                        key: entry.record_id.as_bytes().to_vec(),
                    });
                } else {
                    st.obligations.insert(entry.record_id, entry);
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        if !stale_satisfied_ops.is_empty() {
            kv.commit(stale_satisfied_ops).await?;
        }

        let (activity_ticks, activity_clock) = load_domain_activity_from_kv(&kv).await?;
        st.hot_cold.activity_ticks = activity_ticks;
        st.hot_cold.activity_clock = activity_clock;

        let (session_shutdown_tx, _) = watch::channel(0u64);
        let effective_drop_mode = if caps.storage_class == crate::wire::StorageClass::Ephemeral {
            BlindDropCustodianMode::Off
        } else {
            initial_drop_mode
        };
        let (blind_drop_mode_tx, _) = watch::channel(effective_drop_mode);
        let (blind_access_rev_tx, _) = watch::channel(0u64);
        let fabric = Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            node,
            caps,
            state: Mutex::new(st),
            drop: Mutex::new(DropSubsystemState::new_with_mode(
                caps.storage_class,
                effective_drop_mode,
            )),
            ceremonies: Mutex::new(CeremonyRuntimeState::default()),
            direct_listeners: Arc::new(Mutex::new(DirectStreamRegistry::default())),
            service_handlers: Mutex::new(ServiceHandlerRegistry::default()),
            stream_cancellations: Arc::new(Mutex::new(StreamCancellationRegistry::default())),
            session_shutdown_tx,
            blind_drop_mode_tx,
            blind_access_rev_tx,
            #[cfg(not(target_arch = "wasm32"))]
            stream_task_aborts: Arc::new(Mutex::new(Vec::new())),
            #[cfg(not(target_arch = "wasm32"))]
            service_stream_aborts: Arc::new(Mutex::new(Vec::new())),
            #[cfg(not(target_arch = "wasm32"))]
            mesh_task_aborts: Arc::new(Mutex::new(Vec::new())),
            peer_offer_notify: Arc::new(Notify::new()),
            domain_control_gates: Mutex::new(BTreeMap::new()),
            peer_dial_locks: Mutex::new(BTreeMap::new()),
            drop_write_gate: AsyncMutex::new(()),
            blind_chunk_write_gate: AsyncMutex::new(()),
            blind_token_gate: AsyncMutex::new(()),
            drop_recv_gate: AsyncMutex::new(()),
            dht_card_build_gate: AsyncMutex::new(()),
            hot_reconcile_gate: AsyncMutex::new(()),
            drop_reconcile_gate: AsyncMutex::new(()),
            drop_subscriptions: AsyncMutex::new(BTreeMap::new()),
            cold_patrol_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_COLD_PATROLS)),
            blind_chunk_upload_sem: Arc::new(Semaphore::new(
                crate::drop::MAX_CONCURRENT_BLIND_CHUNK_UPLOADS,
            )),
            preauth_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PREAUTH_CONNS)),
            ceremony_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CEREMONY_STREAMS)),
            control_rpc_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CONTROL_RPC_STREAMS)),
            bulk_transfer_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_BULK_TRANSFER_STREAMS)),
            long_stream_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_LONG_STREAMS)),
            #[cfg(not(target_arch = "wasm32"))]
            mesh_sync_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_MESH_SYNCS)),
            #[cfg(not(target_arch = "wasm32"))]
            mesh_blob_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_MESH_BLOB_FETCHES)),
            #[cfg(not(target_arch = "wasm32"))]
            peer_offer_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PEER_OFFER_REPLIES)),
            events_tx,
        });

        fabric.boot_drop_subsystem().await?;

        #[expect(
            clippy::let_underscore_must_use,
            reason = "store may boot locked/uninitialized; unlock() hydrates secrets once unlocked"
        )]
        let _ = fabric.hydrate_issued_invitation_secrets().await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "store may boot locked/uninitialized; unlock() hydrates pending invitations once unlocked"
        )]
        let _ = fabric.hydrate_pending_invitations().await;

        fabric.reconcile_hot_domains().await?;
        Ok(fabric)
    }

    /// Reconciles `LocalNode` and `FabricNode` in-memory state with authoritative persisted
    /// `RawStorePort` state after an `IndeterminateCommit` I/O failure.
    pub async fn recover_from_store(&self) -> Result<(), FabricError> {
        self.node.recover_from_store().await?;

        let mut recovered_obligations = BTreeMap::new();
        let mut stale_satisfied_ops = Vec::new();
        let kv = self.node.fabric_kv();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::Obligations as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                let entry = SyncObligationEntry::from_canonical_bytes(&val).map_err(|e| {
                    FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                        "corrupt sync obligation row during store recovery: {e:?}"
                    ))))
                })?;
                if entry.is_satisfied() {
                    stale_satisfied_ops.push(FabricKvOp::Delete {
                        bucket: FabricBucket::Obligations as u8,
                        key: entry.record_id.as_bytes().to_vec(),
                    });
                } else {
                    recovered_obligations.insert(entry.record_id, entry);
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        if !stale_satisfied_ops.is_empty() {
            kv.commit(stale_satisfied_ops).await?;
        }

        let (recovered_activity_ticks, recovered_activity_clock) =
            load_domain_activity_from_kv(&kv).await?;

        let stale_leases = {
            let mut st = self.lock_state()?;
            let mut leases: Vec<LeaseId> = st
                .pending_blob_leases
                .values()
                .flat_map(|v| v.iter().copied())
                .collect();
            leases.extend(st.pending_object_leases.values().copied());
            st.pending_blob_leases.clear();
            st.pending_object_leases.clear();
            st.converged_shared.clear();
            st.obligations = recovered_obligations;
            st.hot_cold.activity_ticks = recovered_activity_ticks;
            st.hot_cold.activity_clock = recovered_activity_clock;
            st.hot_cold.clear_runtime_patrols();
            leases
        };
        for lid in stale_leases {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort release of stale runtime leases during store recovery"
            )]
            let _ = self.node.release_object_lease(lid);
        }

        self.boot_drop_subsystem().await?;
        self.reconcile_hot_domains().await?;
        Ok(())
    }

    pub(crate) fn known_peers_snapshot(&self) -> Vec<EndpointId> {
        self.state
            .lock()
            .map(|st| st.known_peers.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(crate) fn lock_state(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, FabricRuntimeState>, FabricError> {
        self.state.lock().map_err(|_| {
            FabricError::Node(NodeError::Hal(HalError::Store(
                "fabric state lock poisoned".into(),
            )))
        })
    }

    pub(crate) fn lock_drop(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, DropSubsystemState>, FabricError> {
        self.drop.lock().map_err(|_| {
            FabricError::Node(NodeError::Hal(HalError::Store(
                "drop subsystem lock poisoned".into(),
            )))
        })
    }

    pub(crate) fn domain_control_gate(
        &self,
        domain: AccessDomainId,
    ) -> Result<Arc<AsyncRwLock<()>>, FabricError> {
        let mut map = self.domain_control_gates.lock().map_err(|_| {
            FabricError::Node(NodeError::Hal(HalError::Store(
                "domain control gate map lock poisoned".into(),
            )))
        })?;
        Ok(Arc::clone(
            map.entry(domain)
                .or_insert_with(|| Arc::new(AsyncRwLock::new(()))),
        ))
    }

    fn peer_dial_lock(&self, peer: EndpointId) -> Result<Arc<AsyncMutex<()>>, FabricError> {
        let mut map = self.peer_dial_locks.lock().map_err(|_| {
            FabricError::Node(NodeError::Hal(HalError::Store(
                "peer dial lock map poisoned".into(),
            )))
        })?;
        Ok(Arc::clone(
            map.entry(peer)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        ))
    }

    pub(crate) fn weak_self(&self) -> Weak<Self> {
        self.self_weak.clone()
    }

    pub(crate) fn make_shutdown_guard(&self) -> AcceptLoopShutdownGuard {
        AcceptLoopShutdownGuard {
            session_shutdown_tx: self.session_shutdown_tx.clone(),
            stream_cancellations: Arc::clone(&self.stream_cancellations),
            #[cfg(not(target_arch = "wasm32"))]
            stream_task_aborts: Arc::clone(&self.stream_task_aborts),
            #[cfg(not(target_arch = "wasm32"))]
            service_stream_aborts: Arc::clone(&self.service_stream_aborts),
        }
    }

    pub(crate) fn make_mesh_shutdown_guard(&self) -> MeshLoopShutdownGuard {
        MeshLoopShutdownGuard {
            #[cfg(not(target_arch = "wasm32"))]
            mesh_task_aborts: Arc::clone(&self.mesh_task_aborts),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn register_stream_task(&self, handle: tokio::task::AbortHandle) {
        if let Ok(mut list) = self.stream_task_aborts.lock() {
            if list.len() >= 64 {
                list.retain(|h| !h.is_finished());
            }
            list.push(handle);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn register_service_stream_task(&self, handle: tokio::task::AbortHandle) {
        if let Ok(mut list) = self.service_stream_aborts.lock() {
            if list.len() >= 64 {
                list.retain(|h| !h.is_finished());
            }
            list.push(handle);
        }
    }

    pub(crate) fn abort_service_stream_tasks(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(mut list) = self.service_stream_aborts.lock() {
            for h in list.drain(..) {
                h.abort();
            }
        }
    }

    /// Registers a pluggable [`NodeServiceHandler`] for `ConnectionPreambleV1::Service(name)`.
    /// Stores only a `Weak` reference and returns an RAII [`ServiceRegistrationGuard`] that
    /// unregisters `name` on drop (preventing reference cycles with [`FabricNode`]).
    pub fn register_service_handler(
        &self,
        name: ServiceChannelName,
        handler: Weak<dyn NodeServiceHandler>,
    ) -> Result<ServiceRegistrationGuard, FabricError> {
        if handler.strong_count() == 0 {
            return Err(FabricError::Transport(
                "cannot register already-dropped service handler".into(),
            ));
        }
        let mut reg = self.service_handlers.lock().map_err(|_| {
            FabricError::Node(NodeError::Hal(HalError::Store(
                "service handler registry lock poisoned".into(),
            )))
        })?;
        reg.handlers.retain(|_, e| e.handler.strong_count() > 0);
        if reg.handlers.contains_key(&name) {
            return Err(FabricError::Transport(format!(
                "service handler already registered for channel '{name}'"
            )));
        }
        reg.next_id = reg.next_id.saturating_add(1);
        let registration_id = reg.next_id;
        reg.handlers.insert(
            name.clone(),
            RegisteredServiceEntry {
                id: registration_id,
                handler,
            },
        );
        Ok(ServiceRegistrationGuard {
            fabric: self.self_weak.clone(),
            name,
            registration_id,
        })
    }

    fn lookup_service_handler(
        &self,
        name: &ServiceChannelName,
    ) -> Option<Arc<dyn NodeServiceHandler>> {
        let mut reg = self.service_handlers.lock().ok()?;
        let upgraded = reg.handlers.get(name).and_then(|e| e.handler.upgrade());
        if upgraded.is_none() {
            reg.handlers.remove(name);
        }
        upgraded
    }

    fn snapshot_service_handlers(&self) -> Vec<Arc<dyn NodeServiceHandler>> {
        let Ok(mut reg) = self.service_handlers.lock() else {
            return Vec::new();
        };
        let mut live = Vec::with_capacity(reg.handlers.len());
        reg.handlers
            .retain(|_, entry| match entry.handler.upgrade() {
                Some(arc) => {
                    live.push(arc);
                    true
                }
                None => false,
            });
        live
    }

    pub(crate) fn notify_service_handlers_lock(&self) {
        for handler in self.snapshot_service_handlers() {
            handler.on_lock();
        }
    }

    pub(crate) fn notify_service_handlers_unlock(&self) {
        for handler in self.snapshot_service_handlers() {
            handler.on_unlock();
        }
    }

    pub(crate) fn notify_service_handlers_access_revoked(&self) {
        for handler in self.snapshot_service_handlers() {
            handler.on_access_revoked();
        }
    }

    /// Opens an outbound single-ALPN `ConnectionPreambleV1::Service(name)` stream on Stream #0.
    ///
    /// Dials explicit service endpoints independently of blind-custodian `dedicated_only` routing
    /// policy (higher-layer service components enforce their own endpoint selection policy).
    /// Fails closed when the local node is locked or retired, including if lock races during connect.
    pub async fn open_service_stream(
        &self,
        peer: EndpointId,
        name: &ServiceChannelName,
    ) -> Result<(Arc<dyn RawConnection>, Box<dyn node_substrate::ByteStream>), FabricError> {
        let start_gen = *self.session_shutdown_tx.borrow();
        if !self.is_local_device_unlocked_and_active() {
            return Err(FabricError::Unauthorized);
        }
        let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN)
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let conn = self
            .node
            .raw_net()
            .connect(peer, alpn)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            conn.close().await;
            return Err(FabricError::Unauthorized);
        }
        let stream = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                conn.close().await;
                return Err(FabricError::Transport(e.to_string()));
            }
        };
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            stream.close().await;
            conn.close().await;
            return Err(FabricError::Unauthorized);
        }
        let preamble = ConnectionPreambleV1::Service(name.clone());
        if let Err(e) = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(preamble.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(e);
        }
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            stream.close().await;
            conn.close().await;
            return Err(FabricError::Unauthorized);
        }
        Ok((conn, stream))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn register_mesh_task(&self, handle: tokio::task::AbortHandle) {
        if let Ok(mut list) = self.mesh_task_aborts.lock() {
            if list.len() >= 64 {
                list.retain(|h| !h.is_finished());
            }
            list.push(handle);
        }
    }

    /// Returns `true` strictly when this node is unlocked AND its local device is still active.
    pub(crate) fn is_local_device_unlocked_and_active(&self) -> bool {
        let Ok(local_dev) = self.node.local_device() else {
            return false;
        };
        self.node
            .is_device_active(local_dev.device_ref())
            .unwrap_or(false)
    }

    pub fn local_node(&self) -> &Arc<LocalNode> {
        &self.node
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.node.raw_net().local_endpoint_id()
    }

    pub fn add_peer(&self, peer: EndpointId) {
        if let Ok(mut st) = self.state.lock() {
            st.known_peers.insert(peer);
        }
    }

    /// Registers a single-domain stream cancellation handle (optionally bound to an `ObjectId`).
    pub(crate) fn register_domain_stream_cancel(
        &self,
        peer: DeviceRef,
        domain: AccessDomainId,
        object: Option<ObjectId>,
        peer_requires_write: bool,
        local_requires_write: bool,
    ) -> (watch::Receiver<bool>, StreamCancelGuard) {
        self.register_stream_cancel_inner(
            peer,
            vec![domain],
            object,
            peer_requires_write,
            local_requires_write,
        )
    }

    fn register_stream_cancel_inner(
        &self,
        peer: DeviceRef,
        domains: Vec<AccessDomainId>,
        object: Option<ObjectId>,
        peer_requires_write: bool,
        local_requires_write: bool,
    ) -> (watch::Receiver<bool>, StreamCancelGuard) {
        let (id, rx) = self
            .stream_cancellations
            .lock()
            .map(|mut reg| {
                reg.register(
                    peer,
                    domains,
                    object,
                    peer_requires_write,
                    local_requires_write,
                )
            })
            .unwrap_or_else(|_| {
                let (_tx, rx) = watch::channel(false);
                (0, rx)
            });
        (
            rx,
            StreamCancelGuard {
                registry: Arc::clone(&self.stream_cancellations),
                id,
            },
        )
    }

    /// Unconditionally cancels all active streams touching any domain in `domains`
    /// (used when forgetting a domain tree locally).
    pub(crate) fn cancel_streams_for_domains(&self, domains: &BTreeSet<AccessDomainId>) {
        if let Ok(reg) = self.stream_cancellations.lock() {
            reg.cancel_matching(|entry| entry.domains.iter().any(|d| domains.contains(d)));
        }
    }

    /// Unified post-control-transition hook: refreshes/leaves gossip topics for `domain` (using
    /// `benign_drain` for benign rotations vs 0ms drain for revocations) and every managed child
    /// domain, and executes Tier 1 live stream cancellation across `domain` and its children.
    pub(crate) async fn post_domain_control_refresh(
        &self,
        domain: AccessDomainId,
        benign_drain: bool,
    ) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort topic refresh/leave after domain control transition"
        )]
        let _ = self
            .refresh_or_leave_domain_topic_with_drain(domain, benign_drain)
            .await;
        if let Ok(all_domains) = self.node.list_domains() {
            for child in all_domains {
                if let Ok(Some(st)) = self.node.domain_state(child)
                    && st.genesis().parent_domain() == Some(domain)
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort managed child topic refresh/leave on parent update"
                    )]
                    let _ = self
                        .refresh_or_leave_domain_topic_with_drain(child, false)
                        .await;
                }
            }
        }
        self.enforce_domain_revocation_teardown(domain).await;
    }

    /// Tier 1 revocation: immediately cancels any active domain-scoped streams (`Direct`,
    /// `DropSubscribe`) on `domain` (and its managed child domains) where the peer or local user
    /// no longer holds sufficient domain/object write authorization or a parent revocation barrier
    /// is active, WITHOUT closing the underlying `PeerSession` so unrelated shared domains stay live.
    pub(crate) async fn enforce_domain_revocation_teardown(&self, domain: AccessDomainId) {
        let mut affected_domains = BTreeSet::new();
        affected_domains.insert(domain);
        if let Ok(all_domains) = self.node.list_domains() {
            for d in all_domains {
                if let Ok(Some(st)) = self.node.domain_state(d)
                    && st.genesis().parent_domain() == Some(domain)
                {
                    affected_domains.insert(d);
                }
            }
        }
        let snapshot = self
            .stream_cancellations
            .lock()
            .map(|reg| reg.snapshot_for_domains(&affected_domains))
            .unwrap_or_default();
        if snapshot.is_empty() {
            return;
        }
        let local_user = self.node.local_user_opt();
        let mut to_cancel = Vec::new();
        for CancelEntrySnapshot {
            id,
            peer,
            domains,
            object,
            peer_requires_write: peer_req_write,
            local_requires_write: local_req_write,
        } in snapshot
        {
            let mut revoked = false;
            for d in domains {
                if !affected_domains.contains(&d) {
                    continue;
                }
                if self.is_domain_barrier_active(d).unwrap_or(true) {
                    revoked = true;
                    break;
                }
                let peer_role = self.node.effective_role(d, peer.user).ok().flatten();
                let peer_denied = match peer_role {
                    None => true,
                    Some(role) => {
                        if peer_req_write {
                            if !role.can_edit() {
                                true
                            } else if let Some(oid) = object {
                                !self
                                    .node
                                    .can_user_edit_object(d, oid, peer.user)
                                    .await
                                    .unwrap_or(false)
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    }
                };
                if peer_denied {
                    revoked = true;
                    break;
                }
                let local_denied = match local_user {
                    None => true,
                    Some(u) => match self.node.effective_role(d, u).ok().flatten() {
                        None => true,
                        Some(role) => {
                            if local_req_write {
                                if !role.can_edit() {
                                    true
                                } else if let Some(oid) = object {
                                    !self
                                        .node
                                        .can_user_edit_object(d, oid, u)
                                        .await
                                        .unwrap_or(false)
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        }
                    },
                };
                if local_denied {
                    revoked = true;
                    break;
                }
            }
            if revoked {
                to_cancel.push(id);
            }
        }
        if !to_cancel.is_empty()
            && let Ok(reg) = self.stream_cancellations.lock()
        {
            reg.cancel_ids(&to_cancel);
        }
    }

    /// Tier 2 / Tier 3 device retirement teardown:
    /// - If `retired` is the LOCAL device, executes full Tier 3 teardown (0ms gossip leave for all
    ///   topics, ceremony secret clear, session/stream teardown, and `FabricEvent::LocalRetired`).
    /// - Otherwise executes Tier 2 remote device teardown (cancels streams, closes sessions, evicts
    ///   `peer_caps`/`known_peers`/`peer_dial_locks`, and calls `disconnect_endpoint`).
    pub(crate) async fn enforce_retired_device_teardown(&self, retired: DeviceRef) {
        let is_local = self
            .node
            .local_device()
            .ok()
            .is_some_and(|ld| ld.device_ref() == retired);
        if is_local {
            self.teardown_local_device_retirement().await;
            return;
        }
        if let Ok(reg) = self.stream_cancellations.lock() {
            reg.cancel_matching(|entry| entry.peer == retired);
        }
        self.notify_blind_access_policy_changed();
        let (sessions_to_close, endpoints_to_disconnect, dropped_preferred) =
            if let Ok(mut st) = self.state.lock() {
                let mut endpoints = BTreeSet::new();
                let mut sessions = Vec::new();
                let mut dropped_preferred = false;
                st.peer_caps.retain(|ep, (dev, _)| {
                    if *dev == retired {
                        endpoints.insert(*ep);
                        false
                    } else {
                        true
                    }
                });
                let all_eps: Vec<EndpointId> = st.all_sessions.keys().copied().collect();
                for ep in all_eps {
                    if let Some(list) = st.all_sessions.get_mut(&ep) {
                        let mut i = 0;
                        while i < list.len() {
                            if list[i].verified.peer() == retired {
                                endpoints.insert(ep);
                                sessions.push(list.swap_remove(i));
                            } else {
                                i += 1;
                            }
                        }
                        if list.is_empty() {
                            st.all_sessions.remove(&ep);
                        }
                    }
                    if st
                        .preferred_sessions
                        .get(&ep)
                        .is_some_and(|s| s.verified.peer() == retired)
                    {
                        endpoints.insert(ep);
                        st.preferred_sessions.remove(&ep);
                        dropped_preferred = true;
                    }
                }
                for ep in &endpoints {
                    st.known_peers.remove(ep);
                }
                (sessions, endpoints, dropped_preferred)
            } else {
                (Vec::new(), BTreeSet::new(), false)
            };
        if dropped_preferred {
            self.emit_network_state_changed();
        }
        if let Ok(mut locks) = self.peer_dial_locks.lock() {
            for ep in &endpoints_to_disconnect {
                locks.remove(ep);
            }
        }
        for s in sessions_to_close {
            s.conn.close().await;
        }
        for ep in endpoints_to_disconnect {
            self.node.raw_net().disconnect_endpoint(ep).await;
        }
    }

    /// Full Tier 3 teardown when this local device itself is retired (either locally or remotely).
    pub(crate) async fn teardown_local_device_retirement(&self) {
        self.session_shutdown_tx
            .send_modify(|gen_id| *gen_id = gen_id.wrapping_add(1));
        let topics: Vec<TopicId> = self
            .state
            .lock()
            .map(|mut st| {
                st.topic_bootstrapped_peers.clear();
                st.last_emitted_digest.clear();
                st.hot_cold.clear_runtime_patrols();
                st.topics.clear_returning_topics()
            })
            .unwrap_or_default();
        if let Ok(mut cer) = self.ceremonies.lock() {
            cer.issued_invitation_secrets.clear();
            cer.recovery_assist_secrets.clear();
            cer.approver_pairings.clear();
            cer.enrollee_pairing = None;
        }
        if let Ok(mut drop_st) = self.drop.lock() {
            drop_st.access_tokens.clear();
            drop_st.access_tokens_hydrated = false;
            drop_st.blind_pushed_chunks.clear();
        }
        self.notify_blind_access_policy_changed();
        for topic in topics {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort 0ms gossip topic leave on local device retirement"
            )]
            let _ = self.node.raw_net().leave_topic(topic).await;
        }
        self.teardown_all_sessions().await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::LocalRetired);
    }

    /// Tier 3 revocation (`lock()` or local device retirement): cancels all streams, aborts all
    /// Drop subscriptions, clears listeners & peer_caps, closes all sessions, and disconnects all
    /// transport peers.
    pub(crate) async fn teardown_all_sessions(&self) {
        self.abort_service_stream_tasks();
        if let Ok(reg) = self.stream_cancellations.lock() {
            reg.cancel_all();
        }
        if let Ok(mut listeners) = self.direct_listeners.lock() {
            listeners.clear();
        }
        {
            let mut subs = self.drop_subscriptions.lock().await;
            subs.clear();
        }
        let (sessions_to_close, endpoints_to_disconnect, dropped_preferred) =
            if let Ok(mut st) = self.state.lock() {
                let mut endpoints: BTreeSet<EndpointId> = st.all_sessions.keys().copied().collect();
                endpoints.extend(st.peer_caps.keys().copied());
                let mut sessions = Vec::new();
                for list in st.all_sessions.values() {
                    sessions.extend(list.iter().cloned());
                }
                let had_preferred = !st.preferred_sessions.is_empty();
                st.all_sessions.clear();
                st.preferred_sessions.clear();
                st.peer_caps.clear();
                st.sparse_peers.clear();
                st.recent_peer_offers.clear();
                st.recent_peer_queries.clear();
                (sessions, endpoints, had_preferred)
            } else {
                (Vec::new(), BTreeSet::new(), false)
            };
        if dropped_preferred {
            self.emit_network_state_changed();
        }
        if let Ok(mut locks) = self.peer_dial_locks.lock() {
            locks.clear();
        }
        for s in sessions_to_close {
            s.conn.close().await;
        }
        for ep in endpoints_to_disconnect {
            self.node.raw_net().disconnect_endpoint(ep).await;
        }
    }

    /// Spawns all portable runtime background tasks (inbound connection acceptance, mesh gossip
    /// convergence, and Drop maintenance / custodian subscription reconciliation) across both
    /// native and Web/WASM runtimes. All tasks abort cleanly when their handles are dropped.
    pub fn spawn_background_tasks(self: &Arc<Self>) -> Vec<AbortOnDropHandle<()>> {
        vec![
            AbortOnDropHandle::new(spawn(Arc::clone(self).run_stream_accept_loop())),
            AbortOnDropHandle::new(spawn(Arc::clone(self).run_mesh_event_loop())),
            AbortOnDropHandle::new(spawn(Arc::clone(self).run_drop_maintenance_loop())),
        ]
    }

    pub async fn step_conservative_gc(
        &self,
        step_budget: usize,
    ) -> Result<GcStepOutcome, FabricError> {
        Ok(self.node.step_conservative_gc(step_budget).await?)
    }

    pub fn list_local_works(&self) -> Result<Vec<LocalWorkEntry>, FabricError> {
        Ok(self.node.list_local_works()?)
    }

    pub(crate) async fn recv_frame_timed_ms(
        &self,
        stream: &dyn node_substrate::ByteStream,
        timeout_ms: u64,
    ) -> Result<Option<Bytes>, FabricError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), stream.recv_frame()).await
            {
                Ok(res) => res.map_err(|e| FabricError::Transport(e.to_string())),
                Err(_) => Err(FabricError::Transport("stream recv timed out".into())),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let env = self.node.env();
            tokio::select! {
                res = stream.recv_frame() => res.map_err(|e| FabricError::Transport(e.to_string())),
                () = env.sleep_ms(timeout_ms) => {
                    Err(FabricError::Transport("stream recv timed out".into()))
                }
            }
        }
    }

    pub(crate) async fn send_frame_timed_ms(
        &self,
        stream: &dyn node_substrate::ByteStream,
        frame: Bytes,
        timeout_ms: u64,
    ) -> Result<(), FabricError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), stream.send_frame(frame))
                .await
            {
                Ok(res) => res.map_err(|e| FabricError::Transport(e.to_string())),
                Err(_) => Err(FabricError::Transport("stream send timed out".into())),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let env = self.node.env();
            tokio::select! {
                res = stream.send_frame(frame) => res.map_err(|e| FabricError::Transport(e.to_string())),
                () = env.sleep_ms(timeout_ms) => {
                    Err(FabricError::Transport("stream send timed out".into()))
                }
            }
        }
    }

    pub(crate) async fn send_frame_timed(
        &self,
        stream: &dyn node_substrate::ByteStream,
        frame: Bytes,
    ) -> Result<(), FabricError> {
        self.send_frame_timed_ms(stream, frame, STREAM_IO_TIMEOUT_MS)
            .await
    }

    pub(crate) async fn recv_frame_timed(
        &self,
        stream: &dyn node_substrate::ByteStream,
    ) -> Result<Option<Bytes>, FabricError> {
        self.recv_frame_timed_ms(stream, STREAM_IO_TIMEOUT_MS).await
    }

    /// Waits briefly for the remote peer to finish reading our final response frame and close its
    /// stream/connection before we call `stream.close()` / `conn.close()`. Prevents QUIC
    /// `CONNECTION_CLOSE` from aborting unacknowledged final response frames over relay links.
    pub(crate) async fn drain_before_conn_close(&self, stream: &dyn node_substrate::ByteStream) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort peer close drain before connection teardown"
        )]
        let _ = self
            .recv_frame_timed_ms(stream, CEREMONY_DRAIN_TIMEOUT_MS)
            .await;
    }

    /// Spawns background connection-accept and mesh-event loops (native `tokio::spawn`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn spawn_handlers(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let fabric_stream = Arc::clone(self);
        let stream_task = tokio::spawn(async move {
            fabric_stream.run_stream_accept_loop().await;
        });

        let fabric_mesh = Arc::clone(self);
        let mesh_task = tokio::spawn(async move {
            fabric_mesh.run_mesh_event_loop().await;
        });

        vec![stream_task, mesh_task]
    }

    /// Portable async loop accepting inbound `spacekernel/1` connections and classifying Stream #0.
    pub async fn run_stream_accept_loop(self: Arc<Self>) {
        let _shutdown_guard = self.make_shutdown_guard();
        let net = self.node.raw_net();
        while let Some(conn) = net.accept_connection().await {
            if conn.alpn().as_bytes() != SPACEKERNEL_ALPN {
                conn.close().await;
                continue;
            }
            let Ok(preauth_permit) = Arc::clone(&self.preauth_semaphore).try_acquire_owned() else {
                conn.close().await;
                continue;
            };
            let fabric = Arc::clone(&self);
            let task = spawn(async move {
                let res = Box::pin(fabric.handle_inbound_connection(conn, preauth_permit)).await;
                drop(fabric);
                if let Ok(Some((weak, shutdown_rx, session))) = res {
                    Self::run_session_accept_loop(weak, shutdown_rx, session).await;
                }
            });
            #[cfg(not(target_arch = "wasm32"))]
            self.register_stream_task(task.abort_handle());
            #[cfg(target_arch = "wasm32")]
            drop(task);
        }
    }

    async fn handle_inbound_connection(
        self: &Arc<Self>,
        conn: Arc<dyn RawConnection>,
        preauth_permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<Option<(Weak<Self>, watch::Receiver<u64>, Arc<PeerSession>)>, FabricError> {
        let peer_endpoint = conn.peer();
        let stream0 = {
            #[cfg(not(target_arch = "wasm32"))]
            {
                match tokio::time::timeout(
                    Duration::from_millis(PREAMBLE_TIMEOUT_MS),
                    conn.accept_bi(),
                )
                .await
                {
                    Ok(Some(s)) => s,
                    _ => {
                        conn.close().await;
                        return Ok(None);
                    }
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                let env = self.node.env();
                tokio::select! {
                    opt = conn.accept_bi() => match opt {
                        Some(s) => s,
                        None => {
                            conn.close().await;
                            return Ok(None);
                        }
                    },
                    () = env.sleep_ms(PREAMBLE_TIMEOUT_MS) => {
                        conn.close().await;
                        return Ok(None);
                    }
                }
            }
        };

        let preamble_bytes = match self
            .recv_frame_timed_ms(stream0.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(_) => {
                stream0.close().await;
                conn.close().await;
                return Ok(None);
            }
        };
        let Ok(preamble) = ConnectionPreambleV1::from_canonical_bytes(&preamble_bytes) else {
            stream0.close().await;
            conn.close().await;
            return Ok(None);
        };

        match preamble {
            ConnectionPreambleV1::Ceremony(kind) => {
                drop(preauth_permit);
                let Some((_ceremony_permit, _ceremony_peer_guard)) =
                    self.try_acquire_inbound_pool(InboundPoolKind::Ceremony, peer_endpoint)
                else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                let res = match kind {
                    CeremonyKindV1::Pairing => {
                        self.handle_inbound_pairing_stream(peer_endpoint, stream0)
                            .await
                    }
                    CeremonyKindV1::Invitation => {
                        Box::pin(self.handle_inbound_invitation_stream(peer_endpoint, stream0))
                            .await
                    }
                    CeremonyKindV1::Recovery => {
                        self.handle_inbound_recovery_stream(peer_endpoint, stream0)
                            .await
                    }
                };
                conn.close().await;
                res.map(|()| None)
            }
            ConnectionPreambleV1::BlindDrop(kind) => {
                drop(preauth_permit);
                let pool = match kind {
                    BlindDropStreamKind::Put
                    | BlindDropStreamKind::DhtPing
                    | BlindDropStreamKind::DhtFindNode => InboundPoolKind::ControlRpc,
                    BlindDropStreamKind::ChunkPut | BlindDropStreamKind::ChunkGet => {
                        InboundPoolKind::BulkTransfer
                    }
                    BlindDropStreamKind::Subscribe => InboundPoolKind::LongStream,
                };
                let Some((_permit, _peer_guard)) =
                    self.try_acquire_inbound_pool(pool, peer_endpoint)
                else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                let remote_ip = conn.remote_ip();
                let res = match kind {
                    BlindDropStreamKind::Put => {
                        self.handle_blind_drop_put_stream(peer_endpoint, remote_ip, stream0)
                            .await
                    }
                    BlindDropStreamKind::Subscribe => {
                        self.handle_blind_drop_subscribe_stream(peer_endpoint, remote_ip, stream0)
                            .await
                    }
                    BlindDropStreamKind::DhtPing => {
                        self.handle_dht_ping_stream(peer_endpoint, remote_ip, stream0)
                            .await
                    }
                    BlindDropStreamKind::DhtFindNode => {
                        self.handle_dht_find_node_stream(peer_endpoint, remote_ip, stream0)
                            .await
                    }
                    BlindDropStreamKind::ChunkPut => {
                        self.handle_blind_chunk_put_stream(peer_endpoint, remote_ip, stream0)
                            .await
                    }
                    BlindDropStreamKind::ChunkGet => {
                        self.handle_blind_chunk_get_stream(peer_endpoint, remote_ip, stream0)
                            .await
                    }
                };
                conn.close().await;
                res.map(|()| None)
            }
            ConnectionPreambleV1::Service(name) => {
                drop(preauth_permit);
                if !self.is_local_device_unlocked_and_active() {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                }
                let Some(handler) = self.lookup_service_handler(&name) else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                let pool = match handler.inbound_pool() {
                    ServiceInboundPool::ControlRpc => InboundPoolKind::ControlRpc,
                    ServiceInboundPool::LongStream => InboundPoolKind::LongStream,
                };
                let Some((_permit, _peer_guard)) =
                    self.try_acquire_inbound_pool(pool, peer_endpoint)
                else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                let max_frame_bytes = handler
                    .max_frame_bytes()
                    .clamp(1, MAX_SERVICE_FRAME_BYTES_CEILING);
                let mut shutdown_rx = self.session_shutdown_tx.subscribe();
                let start_shutdown_gen = *shutdown_rx.borrow();
                let ctx = ServiceStreamContext {
                    peer_endpoint,
                    remote_ip: conn.remote_ip(),
                    stream: stream0,
                    max_frame_bytes,
                    env: self.node.env(),
                    shutdown_rx: shutdown_rx.clone(),
                    start_shutdown_gen,
                };
                if !self.is_local_device_unlocked_and_active() {
                    ctx.close().await;
                    conn.close().await;
                    return Ok(None);
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let handle = tokio::spawn(async move {
                        handler.handle_stream(ctx).await;
                    });
                    let abort_handle = handle.abort_handle();
                    self.register_service_stream_task(abort_handle.clone());
                    let mut handle = AbortOnDropHandle::new(handle);
                    tokio::select! {
                        biased;
                        _ = wait_watch_change(&mut shutdown_rx, |g| g != start_shutdown_gen) => {
                            abort_handle.abort();
                        }
                        _ = &mut handle => {}
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    tokio::select! {
                        biased;
                        _ = wait_watch_change(&mut shutdown_rx, |g| g != start_shutdown_gen) => {}
                        () = handler.handle_stream(ctx) => {}
                    }
                }
                conn.close().await;
                Ok(None)
            }
            ConnectionPreambleV1::Session(client_auth) => {
                // Identity & version oracle protection: fail closed SILENTLY (0 response bytes)
                // when the local node is locked/uninitialized/self-retired, the claimed client
                // device is not a known active device, OR the signed client hello fails Ed25519
                // verification against `(peer_endpoint, local_endpoint)`.
                if !self.is_local_device_unlocked_and_active()
                    || !self
                        .node
                        .is_device_active(client_auth.hello.device)
                        .unwrap_or(false)
                    || client_auth
                        .verify_client_hello(peer_endpoint, self.endpoint_id())
                        .is_err()
                {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                }

                let Ok(client_caps) = PeerCaps::from_canonical_bytes(client_auth.hello.peer_meta())
                else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                let negotiated_flags = match self
                    .caps
                    .protocol_flags
                    .negotiate(client_caps.protocol_flags)
                {
                    Ok(flags) => flags,
                    Err(mismatch) => {
                        let frame = PeerLinkServerHandshake::VersionMismatch(mismatch);
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort mismatch notice to cryptographically verified active peer"
                        )]
                        let _ = self
                            .send_frame_timed_ms(
                                stream0.as_ref(),
                                Bytes::from(frame.to_canonical_bytes()),
                                PREAMBLE_TIMEOUT_MS,
                            )
                            .await;
                        self.drain_before_conn_close(stream0.as_ref()).await;
                        stream0.close().await;
                        conn.close().await;
                        return Err(FabricError::VersionMismatch(mismatch));
                    }
                };
                let Ok((responder, server_auth)) = self.node.respond_handshake(
                    peer_endpoint,
                    self.caps.to_canonical_bytes(),
                    *client_auth,
                ) else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                let server_frame = PeerLinkServerHandshake::Auth(Box::new(server_auth));
                if self
                    .send_frame_timed_ms(
                        stream0.as_ref(),
                        Bytes::from(server_frame.to_canonical_bytes()),
                        PREAMBLE_TIMEOUT_MS,
                    )
                    .await
                    .is_err()
                {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                }

                let client_sig_bytes = match self
                    .recv_frame_timed_ms(stream0.as_ref(), PREAMBLE_TIMEOUT_MS)
                    .await
                {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) | Err(_) => {
                        stream0.close().await;
                        conn.close().await;
                        return Ok(None);
                    }
                };
                let Ok(client_sig) = Ed25519Signature::from_canonical_bytes(&client_sig_bytes)
                else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                let Ok(verified_raw) = self.node.finish_responder_handshake(responder, &client_sig)
                else {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                };
                // Re-check local unlock/active state and peer device activity before sending Ack & registering.
                if !self.is_local_device_unlocked_and_active()
                    || !self
                        .node
                        .is_device_active(verified_raw.peer())
                        .unwrap_or(false)
                {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                }
                if self
                    .send_frame_timed_ms(
                        stream0.as_ref(),
                        Bytes::from(SessionHandshakeAckV1.to_canonical_bytes()),
                        PREAMBLE_TIMEOUT_MS,
                    )
                    .await
                    .is_err()
                {
                    stream0.close().await;
                    conn.close().await;
                    return Ok(None);
                }
                stream0.close().await;
                drop(preauth_permit);

                // Final post-await race guard against concurrent `lock()` or `retire_device`.
                if !self.is_local_device_unlocked_and_active()
                    || !self
                        .node
                        .is_device_active(verified_raw.peer())
                        .unwrap_or(false)
                {
                    conn.close().await;
                    return Ok(None);
                }
                let verified = VerifiedFabricPeerLink::new(
                    verified_raw.peer(),
                    client_caps,
                    negotiated_flags,
                    self.caps.max_frame_bytes.min(client_caps.max_frame_bytes),
                );
                let session = self.register_session(peer_endpoint, verified, conn);
                Ok(Some((
                    self.self_weak.clone(),
                    self.session_shutdown_tx.subscribe(),
                    session,
                )))
            }
        }
    }

    fn register_session(
        &self,
        endpoint: EndpointId,
        verified: VerifiedFabricPeerLink,
        conn: Arc<dyn RawConnection>,
    ) -> Arc<PeerSession> {
        let mut peer_newly_connected = false;
        let session = if let Ok(mut st) = self.state.lock() {
            st.known_peers.insert(endpoint);
            st.peer_caps
                .insert(endpoint, (verified.peer(), verified.caps()));
            st.next_session_id = st.next_session_id.saturating_add(1);
            let s = Arc::new(PeerSession {
                id: st.next_session_id,
                endpoint,
                verified,
                conn,
            });
            peer_newly_connected = st
                .preferred_sessions
                .insert(endpoint, Arc::clone(&s))
                .is_none();
            let list = st.all_sessions.entry(endpoint).or_default();
            list.retain(|existing| !existing.is_closed());
            list.push(Arc::clone(&s));
            s
        } else {
            Arc::new(PeerSession {
                id: 0,
                endpoint,
                verified,
                conn,
            })
        };
        if peer_newly_connected {
            self.emit_network_state_changed();
        }
        session
    }

    fn unregister_session(&self, session: &PeerSession) {
        let mut peer_disconnected = false;
        if let Ok(mut st) = self.state.lock() {
            if let Some(list) = st.all_sessions.get_mut(&session.endpoint) {
                list.retain(|s| s.id != session.id && !s.is_closed());
                if list.is_empty() {
                    st.all_sessions.remove(&session.endpoint);
                }
            }
            if st
                .preferred_sessions
                .get(&session.endpoint)
                .is_some_and(|s| s.id == session.id)
            {
                st.preferred_sessions.remove(&session.endpoint);
                if let Some(replacement) = st
                    .all_sessions
                    .get(&session.endpoint)
                    .and_then(|list| list.last().cloned())
                {
                    st.preferred_sessions.insert(session.endpoint, replacement);
                } else {
                    peer_disconnected = true;
                }
            }
        }
        if peer_disconnected {
            self.emit_network_state_changed();
        }
    }

    fn try_acquire_inbound_pool(
        self: &Arc<Self>,
        pool: InboundPoolKind,
        peer: EndpointId,
    ) -> Option<(tokio::sync::OwnedSemaphorePermit, InboundPoolPeerGuard)> {
        let sem = match pool {
            InboundPoolKind::Ceremony => &self.ceremony_semaphore,
            InboundPoolKind::ControlRpc => &self.control_rpc_semaphore,
            InboundPoolKind::BulkTransfer => &self.bulk_transfer_semaphore,
            InboundPoolKind::LongStream => &self.long_stream_semaphore,
        };
        let permit = Arc::clone(sem).try_acquire_owned().ok()?;
        let admitted = self
            .state
            .lock()
            .map(|mut st| {
                let active = st
                    .inbound_streams_per_peer
                    .get(&(pool, peer))
                    .copied()
                    .unwrap_or(0);
                if active >= pool.per_peer_cap() {
                    return false;
                }
                st.inbound_streams_per_peer
                    .insert((pool, peer), active.saturating_add(1));
                true
            })
            .unwrap_or(false);
        if !admitted {
            drop(permit);
            return None;
        }
        Some((
            permit,
            InboundPoolPeerGuard {
                fabric: Arc::downgrade(self),
                pool,
                peer,
            },
        ))
    }

    /// Symmetric accept loop running on BOTH inbound-accepted and outbound-dialed authenticated
    /// `PeerSession`s. Holds only `Weak<FabricNode>` (zero reference cycle) and exits immediately
    /// on connection close or accept-loop shutdown.
    async fn run_session_accept_loop(
        fabric_weak: Weak<Self>,
        mut shutdown_rx: watch::Receiver<u64>,
        session: Arc<PeerSession>,
    ) {
        let start_gen = *shutdown_rx.borrow();
        loop {
            let stream = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() != start_gen {
                        session.conn.close().await;
                        break;
                    }
                    continue;
                }
                maybe_stream = session.conn.accept_bi() => {
                    let Some(stream) = maybe_stream else {
                        break;
                    };
                    stream
                }
            };
            let Some(fabric) = fabric_weak.upgrade() else {
                stream.close().await;
                session.conn.close().await;
                break;
            };
            if !fabric.is_local_device_unlocked_and_active()
                || !fabric
                    .node
                    .is_device_active(session.verified.peer())
                    .unwrap_or(false)
            {
                stream.close().await;
                session.conn.close().await;
                break;
            }
            let sess = Arc::clone(&session);
            let stream_fabric = Arc::clone(&fabric);
            let task = spawn(async move {
                if let Err(err) = stream_fabric.handle_session_stream(sess, stream).await {
                    let _ = err;
                }
            });
            #[cfg(not(target_arch = "wasm32"))]
            fabric.register_stream_task(task.abort_handle());
            #[cfg(target_arch = "wasm32")]
            drop(task);
        }
        if let Some(fabric) = fabric_weak.upgrade() {
            fabric.unregister_session(&session);
        }
    }

    async fn handle_session_stream(
        self: &Arc<Self>,
        session: Arc<PeerSession>,
        stream: Box<dyn node_substrate::ByteStream>,
    ) -> Result<(), FabricError> {
        let Some(header_bytes) = self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await?
        else {
            stream.close().await;
            return Ok(());
        };
        let Ok(header) = StreamOpenHeaderV1::from_canonical_bytes(&header_bytes) else {
            stream.close().await;
            return Ok(());
        };
        let peer_device = session.verified.peer();
        let peer_endpoint = session.endpoint;

        match header {
            StreamOpenHeaderV1::ControlRpc => {
                let Some((_permit, _peer_guard)) =
                    self.try_acquire_inbound_pool(InboundPoolKind::ControlRpc, peer_endpoint)
                else {
                    stream.close().await;
                    return Ok(());
                };
                self.serve_rpc_loop(peer_device, &session, stream, false)
                    .await
            }
            StreamOpenHeaderV1::BulkTransfer => {
                let Some((_permit, _peer_guard)) =
                    self.try_acquire_inbound_pool(InboundPoolKind::BulkTransfer, peer_endpoint)
                else {
                    stream.close().await;
                    return Ok(());
                };
                self.serve_rpc_loop(peer_device, &session, stream, true)
                    .await
            }
            StreamOpenHeaderV1::Direct(open) => {
                let Some((permit, peer_guard)) =
                    self.try_acquire_inbound_pool(InboundPoolKind::LongStream, peer_endpoint)
                else {
                    stream.close().await;
                    return Ok(());
                };
                self.handle_inbound_direct_stream(
                    peer_endpoint,
                    peer_device,
                    stream,
                    open,
                    Some(permit),
                    Some(peer_guard),
                )
                .await
            }
        }
    }

    async fn serve_rpc_loop(
        &self,
        peer: DeviceRef,
        session: &PeerSession,
        stream: Box<dyn node_substrate::ByteStream>,
        bulk_chunks_only: bool,
    ) -> Result<(), FabricError> {
        let mut shutdown_rx = self.session_shutdown_tx.subscribe();
        let start_gen = *shutdown_rx.borrow();
        let mut cached_reconcile: Option<(AccessDomainId, ObjectScope, DomainReconcileStore)> =
            None;
        let mut cached_uc_users: Option<CachedControlSyncUsers> = None;
        for _ in 0..MAX_FRAMES_PER_PEER_STREAM {
            let Some(req_bytes) = (tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() != start_gen {
                        break;
                    }
                    continue;
                }
                res = self.recv_frame_timed(stream.as_ref()) => res?,
            }) else {
                break;
            };
            let req = PeerLinkReq::from_canonical_bytes(&req_bytes).map_err(KernelError::from)?;
            if bulk_chunks_only && !matches!(req, PeerLinkReq::FetchChunks { .. }) {
                break;
            }
            if matches!(
                req,
                PeerLinkReq::SyncControls { .. } | PeerLinkReq::PushRecords { .. }
            ) {
                cached_reconcile = None;
            }
            let resp = match self
                .process_peer_request(peer, req, &mut cached_reconcile, &mut cached_uc_users)
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    stream.close().await;
                    return Err(err);
                }
            };
            let device_retired =
                matches!(resp, PeerLinkResp::Unauthorized) && !self.node.is_device_active(peer)?;
            if let Err(err) = self
                .send_frame_timed(stream.as_ref(), Bytes::from(resp.to_canonical_bytes()))
                .await
            {
                stream.close().await;
                return Err(err);
            }
            if device_retired {
                stream.close().await;
                session.conn.close().await;
                return Ok(());
            }
        }
        stream.close().await;
        Ok(())
    }

    /// Opens an unauthenticated short-lived ceremony stream on `SPACEKERNEL_ALPN` Stream #0.
    pub(crate) async fn open_ceremony_stream(
        &self,
        peer: EndpointId,
        kind: CeremonyKindV1,
    ) -> Result<(Arc<dyn RawConnection>, Box<dyn node_substrate::ByteStream>), FabricError> {
        let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN)
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let conn = self
            .node
            .raw_net()
            .connect(peer, alpn)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let stream = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                conn.close().await;
                return Err(FabricError::Transport(e.to_string()));
            }
        };
        let preamble = ConnectionPreambleV1::Ceremony(kind);
        if let Err(e) = self
            .send_frame_timed(stream.as_ref(), Bytes::from(preamble.to_canonical_bytes()))
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(e);
        }
        Ok((conn, stream))
    }

    /// Returns a pooled mutually authenticated `PeerSession` for `peer`, dialing and performing
    /// ONE connection-level Ed25519 handshake on Stream #0 if none is active.
    pub(crate) async fn get_or_connect_session(
        &self,
        peer: EndpointId,
    ) -> Result<Arc<PeerSession>, FabricError> {
        if let Some(existing) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.preferred_sessions.get(&peer).cloned())
            .filter(|s| !s.is_closed())
        {
            return Ok(existing);
        }

        let dial_lock = self.peer_dial_lock(peer)?;
        let _dial_guard = dial_lock.lock().await;

        // Re-check after acquiring the per-peer dial mutex.
        if let Some(existing) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.preferred_sessions.get(&peer).cloned())
            .filter(|s| !s.is_closed())
        {
            return Ok(existing);
        }

        let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN)
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let conn = self
            .node
            .raw_net()
            .connect(peer, alpn)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let stream0 = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                conn.close().await;
                return Err(FabricError::Transport(e.to_string()));
            }
        };

        let (initiator, client_hello) = self
            .node
            .start_handshake(peer, self.caps.to_canonical_bytes())?;
        let preamble = ConnectionPreambleV1::Session(Box::new(client_hello));
        if let Err(e) = stream0
            .send_frame(Bytes::from(preamble.to_canonical_bytes()))
            .await
        {
            stream0.close().await;
            conn.close().await;
            return Err(FabricError::Transport(e.to_string()));
        }

        let server_auth_bytes = match self
            .recv_frame_timed_ms(stream0.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream0.close().await;
                conn.close().await;
                return Err(FabricError::Transport("handshake closed".into()));
            }
            Err(e) => {
                stream0.close().await;
                conn.close().await;
                return Err(e);
            }
        };
        let server_auth = match PeerLinkServerHandshake::from_canonical_bytes(&server_auth_bytes)
            .map_err(KernelError::from)?
        {
            PeerLinkServerHandshake::Auth(auth) => auth,
            PeerLinkServerHandshake::VersionMismatch(mismatch) => {
                stream0.close().await;
                conn.close().await;
                return Err(FabricError::VersionMismatch(mismatch));
            }
        };
        let (verified, client_sig) = match self
            .node
            .finish_initiator_handshake(initiator, &server_auth)
        {
            Ok(v) => v,
            Err(e) => {
                stream0.close().await;
                conn.close().await;
                return Err(e.into());
            }
        };
        let peer_caps = match PeerCaps::from_canonical_bytes(verified.peer_meta()) {
            Ok(c) => c,
            Err(e) => {
                stream0.close().await;
                conn.close().await;
                return Err(KernelError::from(e).into());
            }
        };
        let negotiated_flags = match self.caps.protocol_flags.negotiate(peer_caps.protocol_flags) {
            Ok(flags) => flags,
            Err(mismatch) => {
                stream0.close().await;
                conn.close().await;
                return Err(FabricError::VersionMismatch(mismatch));
            }
        };
        if let Err(e) = self
            .send_frame_timed_ms(
                stream0.as_ref(),
                Bytes::from(client_sig.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
        {
            stream0.close().await;
            conn.close().await;
            return Err(e);
        }
        let ack_bytes = match self
            .recv_frame_timed_ms(stream0.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream0.close().await;
                conn.close().await;
                return Err(FabricError::Unauthorized);
            }
            Err(e) => {
                stream0.close().await;
                conn.close().await;
                return Err(e);
            }
        };
        if SessionHandshakeAckV1::from_canonical_bytes(&ack_bytes).is_err() {
            stream0.close().await;
            conn.close().await;
            return Err(FabricError::Transport(
                "invalid session handshake ack".into(),
            ));
        }
        stream0.close().await;

        // Post-await race guard against concurrent `lock()` or `retire_device`.
        if !self.is_local_device_unlocked_and_active()
            || !self.node.is_device_active(verified.peer()).unwrap_or(false)
        {
            conn.close().await;
            return Err(FabricError::Unauthorized);
        }

        let verified_link = VerifiedFabricPeerLink::new(
            verified.peer(),
            peer_caps,
            negotiated_flags,
            self.caps.max_frame_bytes.min(peer_caps.max_frame_bytes),
        );
        let session = self.register_session(peer, verified_link, conn);
        let weak = self.self_weak.clone();
        let shutdown_rx = self.session_shutdown_tx.subscribe();
        let accept_session = Arc::clone(&session);
        let _accept_task = spawn(async move {
            Self::run_session_accept_loop(weak, shutdown_rx, accept_session).await;
        });
        Ok(session)
    }

    pub(crate) fn emit_network_state_changed(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no active subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::NetworkStateChanged);
    }

    /// Evicts and closes all pooled sessions for `peer` so the next `get_or_connect_session`
    /// is guaranteed to dial a fresh connection (handles 2+ simultaneous-dial stale sessions).
    async fn evict_all_sessions_for_peer(&self, peer: EndpointId) {
        let (stale, dropped_preferred) = self
            .state
            .lock()
            .ok()
            .map(|mut st| {
                let dropped = st.preferred_sessions.remove(&peer).is_some();
                (st.all_sessions.remove(&peer).unwrap_or_default(), dropped)
            })
            .unwrap_or_default();
        if dropped_preferred {
            self.emit_network_state_changed();
        }
        for s in stale {
            s.conn.close().await;
        }
    }

    /// Opens a multiplexed bidirectional stream on the pooled `PeerSession` for `peer`, writing
    /// `header` as the opening frame. Automatically evicts stale sessions and retries fresh dial.
    pub(crate) async fn open_session_stream(
        &self,
        peer: EndpointId,
        header: &StreamOpenHeaderV1,
    ) -> Result<(VerifiedFabricPeerLink, Box<dyn node_substrate::ByteStream>), FabricError> {
        let header_bytes = Bytes::from(header.to_canonical_bytes());
        for attempt in 0..3 {
            let session = self.get_or_connect_session(peer).await?;
            match session.conn.open_bi().await {
                Ok(stream) => {
                    if self
                        .send_frame_timed_ms(
                            stream.as_ref(),
                            header_bytes.clone(),
                            PREAMBLE_TIMEOUT_MS,
                        )
                        .await
                        .is_ok()
                    {
                        return Ok((session.verified, stream));
                    }
                    stream.close().await;
                }
                Err(e) if attempt == 2 => {
                    return Err(FabricError::Transport(e.to_string()));
                }
                Err(_) => {}
            }
            if attempt == 0 {
                session.conn.close().await;
                self.unregister_session(&session);
            } else {
                // If a backup pooled session was also stale, clear all cached sessions so attempt 2 dials fresh.
                self.evict_all_sessions_for_peer(peer).await;
            }
        }
        Err(FabricError::Transport(
            "failed to open session stream after reconnect".into(),
        ))
    }

    pub(crate) async fn open_authenticated_peer_stream(
        &self,
        peer: EndpointId,
    ) -> Result<(VerifiedFabricPeerLink, Box<dyn node_substrate::ByteStream>), FabricError> {
        self.open_session_stream(peer, &StreamOpenHeaderV1::ControlRpc)
            .await
    }

    pub(crate) async fn stream_rpc(
        &self,
        stream: &dyn node_substrate::ByteStream,
        req: &PeerLinkReq,
    ) -> Result<PeerLinkResp, FabricError> {
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let resp_bytes = self
            .recv_frame_timed(stream)
            .await?
            .ok_or_else(|| FabricError::Transport("stream closed before response".into()))?;
        let resp = PeerLinkResp::from_canonical_bytes(&resp_bytes).map_err(KernelError::from)?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use node_substrate::hal::{
        EnvPort, KeyPort, KvNamespace, KvWriteOp, RawStorePort, decode_storage_version,
    };
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };

    use super::*;

    #[tokio::test]
    async fn fabric_store_version_stamps_v1_and_rejects_newer_or_corrupt() {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(2, 1_700_000_000_000));
        let store = Arc::new(InMemoryRawStore::new());
        let key_port = Arc::new(InMemoryKey::from_seed([0x51; 32]));
        let ep = EndpointId::from_bytes([0x52; 32]);

        let local = LocalNode::open_store(
            hub.register_endpoint(ep),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("open local");

        let fab = FabricNode::boot(Arc::clone(&local), PeerCaps::default())
            .await
            .expect("fresh fabric boot");
        drop(fab);

        let stamped = store
            .get(
                KvNamespace::Fabric(FabricBucket::Meta as u8),
                FABRIC_META_KEY_STORE_VERSION,
            )
            .await
            .expect("get fabric version")
            .expect("fabric_store_version must be stamped on boot");
        assert_eq!(decode_storage_version(&stamped), Some(STORAGE_VERSION_V1));

        let fab2 = FabricNode::boot(Arc::clone(&local), PeerCaps::default())
            .await
            .expect("reboot fabric v1");
        drop(fab2);

        let v2 = NonZeroU64::new(2).expect("nz");
        store
            .commit_batch(vec![KvWriteOp::Put {
                ns: KvNamespace::Fabric(FabricBucket::Meta as u8),
                key: FABRIC_META_KEY_STORE_VERSION.to_vec(),
                value: Bytes::copy_from_slice(&encode_storage_version(v2)),
            }])
            .await
            .expect("bump fabric_store_version");

        let err = match FabricNode::boot(Arc::clone(&local), PeerCaps::default()).await {
            Ok(_) => panic!("fabric_store_version=2 must fail closed"),
            Err(e) => e,
        };
        assert_eq!(
            err,
            FabricError::Node(NodeError::Hal(HalError::VersionTooNew {
                found: Some(v2),
                supported: STORAGE_VERSION_V1,
            }))
        );

        store
            .commit_batch(vec![KvWriteOp::Put {
                ns: KvNamespace::Fabric(FabricBucket::Meta as u8),
                key: FABRIC_META_KEY_STORE_VERSION.to_vec(),
                value: Bytes::from_static(&[0u8; 8]),
            }])
            .await
            .expect("write corrupt fabric_store_version");
        let corrupt_err = match FabricNode::boot(Arc::clone(&local), PeerCaps::default()).await {
            Ok(_) => panic!("corrupt fabric_store_version must fail closed"),
            Err(e) => e,
        };
        assert!(matches!(
            corrupt_err,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ));

        store
            .commit_batch(vec![
                KvWriteOp::Delete {
                    ns: KvNamespace::Fabric(FabricBucket::Meta as u8),
                    key: FABRIC_META_KEY_STORE_VERSION.to_vec(),
                },
                KvWriteOp::Put {
                    ns: KvNamespace::Fabric(FabricBucket::Obligations as u8),
                    key: b"existing-obligation".to_vec(),
                    value: Bytes::from_static(b"data"),
                },
            ])
            .await
            .expect("seed non-empty fabric without version");
        let missing_err = match FabricNode::boot(Arc::clone(&local), PeerCaps::default()).await {
            Ok(_) => panic!("missing fabric_store_version on non-empty store must fail closed"),
            Err(e) => e,
        };
        assert!(matches!(
            missing_err,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ));
    }

    #[tokio::test]
    async fn boot_and_lock_helpers_fail_closed_on_corrupt_drop_rows_and_poisoned_gates() {
        use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub};

        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(3, 1_700_000_000_000));
        let store = Arc::new(InMemoryRawStore::new());
        let key_port = Arc::new(InMemoryKey::from_seed([0x61; 32]));
        let ep = EndpointId::from_bytes([0x62; 32]);

        let local = LocalNode::open_store(
            hub.register_endpoint(ep),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("open local");

        let fab = FabricNode::boot(Arc::clone(&local), PeerCaps::default())
            .await
            .expect("fresh fabric boot");

        // Poison domain_control_gates and peer_dial_locks -> MUST fail closed, never mint unshared locks.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = fab.domain_control_gates.lock().expect("lock");
            panic!("poison domain_control_gates");
        }));
        assert!(matches!(
            fab.domain_control_gate(AccessDomainId::from_bytes([0x11; 32])),
            Err(FabricError::Node(NodeError::Hal(HalError::Store(_))))
        ));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = fab.peer_dial_locks.lock().expect("lock");
            panic!("poison peer_dial_locks");
        }));
        assert!(matches!(
            fab.peer_dial_lock(EndpointId::from_bytes([0x22; 32])),
            Err(FabricError::Node(NodeError::Hal(HalError::Store(_))))
        ));
        drop(fab);

        // Corrupt DropSeq row must fail closed on boot instead of resetting sequence to 1.
        store
            .commit_batch(vec![KvWriteOp::Put {
                ns: KvNamespace::Fabric(FabricBucket::DropSeq as u8),
                key: vec![0xAA; 32],
                value: Bytes::from_static(b"not-a-valid-seq"),
            }])
            .await
            .expect("seed corrupt DropSeq");
        let drop_seq_err = match FabricNode::boot(Arc::clone(&local), PeerCaps::default()).await {
            Ok(_) => panic!("corrupt DropSeq row must fail closed on boot"),
            Err(e) => e,
        };
        assert!(matches!(
            drop_seq_err,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ));

        // Remove corrupt DropSeq and inject corrupt Obligations row -> boot must also fail closed.
        store
            .commit_batch(vec![
                KvWriteOp::Delete {
                    ns: KvNamespace::Fabric(FabricBucket::DropSeq as u8),
                    key: vec![0xAA; 32],
                },
                KvWriteOp::Put {
                    ns: KvNamespace::Fabric(FabricBucket::Obligations as u8),
                    key: vec![0xBB; 32],
                    value: Bytes::from_static(b"corrupt-obligation-cbor"),
                },
            ])
            .await
            .expect("seed corrupt obligation");
        let obl_err = match FabricNode::boot(Arc::clone(&local), PeerCaps::default()).await {
            Ok(_) => panic!("corrupt Obligations row must fail closed on boot"),
            Err(e) => e,
        };
        assert!(matches!(
            obl_err,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ));
    }
}
