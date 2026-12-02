//! Core event-driven Fabric engine (`FabricNode`):
//! - Durable storage version gate + `FabricKv` boot & crash recovery
//! - Bidirectional Ed25519 `PeerLink` handshake and stream multiplexing
//! - Runtime state containers shared across `gossip`, `control_sync`, `sync`, `blob_fetch`,
//!   `obligations`, `ceremonies`, `drop`, and `facade_impl`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(target_arch = "wasm32")]
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
#[cfg(target_arch = "wasm32")]
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use bytes::Bytes;
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::{
    AccessDomainId, AlpnId, BlobChunkId, ContentHash, DeviceRef, DomainControlId, Ed25519Signature,
    EndpointId, FabricKvOp, GcStepOutcome, HalError, HandshakeHello, KernelError, LeaseId,
    LocalNode, LocalWorkEntry, LocalWorkReason, NodeError, ObjectId, ReconcileIndex, RecordId,
    STORAGE_VERSION_V1, StorageGateAction, SymmetricKey, TopicId, WireValue,
    encode_storage_version, evaluate_storage_gate, storage_gate_error_to_hal,
};
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::Semaphore;
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock, broadcast};

use crate::ceremonies::CeremonyRuntimeState;
use crate::drop::DropSubsystemState;
use crate::facade::FabricEvent;
pub use crate::obligations::SyncObligationEntry;
use crate::wire::{
    ObjectScope, PEER_LINK_ALPN, PeerCaps, PeerLinkReq, PeerLinkResp, PeerLinkServerHandshake,
    ProtocolMismatch, VerifiedFabricPeerLink,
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
const MAX_CONCURRENT_INBOUND_STREAMS: usize = 256;
/// Per-peer fair concurrency ceiling for inbound `PeerLink` streams so one noisy peer cannot
/// monopolize all global `stream_semaphore` permits and starve unrelated Spaces/peers.
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_INBOUND_STREAMS_PER_PEER: usize = 16;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_CEREMONY_STREAMS: usize = 16;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_DROP_SUBSCRIBES: usize = 64;
pub(crate) const MAX_CONCURRENT_MESH_SYNCS: usize = 32;
/// Per-domain fair concurrency ceiling for background mesh syncs so one hot Space cannot
/// monopolize all global `mesh_sync_semaphore` permits and starve hundreds of other Spaces.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_CONCURRENT_MESH_SYNCS_PER_DOMAIN: usize = 8;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_MESH_BLOB_FETCHES: usize = 8;
/// Per-domain fair concurrency ceiling for background gossip blob fetches so one hot Space
/// streaming large files cannot starve other online Spaces.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_CONCURRENT_MESH_BLOB_FETCHES_PER_DOMAIN: usize = 2;
const STREAM_IO_TIMEOUT_MS: u64 = 15_000;
pub(crate) const MAX_SYNC_RECORDS_PER_ROUND: usize = 256;
pub(crate) const MAX_SYNC_RECORDS_BYTES: usize = 3 * 1024 * 1024;
pub(crate) const MAX_RBSR_ROUNDS: usize = 64;
pub(crate) const MAX_CONTROL_SYNC_PAGES: usize = 512;
const MAX_FRAMES_PER_PEER_STREAM: usize = 4_096;
pub(crate) const MAX_FETCH_CHUNKS_RESP_BYTES: usize = 6 * 1024 * 1024;
pub(crate) const FETCH_CHUNKS_BATCH_SIZE: usize = 4;

#[cfg(target_arch = "wasm32")]
pub(crate) async fn drive_concurrent_tasks<Item, NextFut, MakeTask>(
    mut next_item: impl FnMut() -> NextFut,
    mut make_task: MakeTask,
    max_concurrent: usize,
) where
    NextFut: Future<Output = Option<Item>>,
    MakeTask: FnMut(Item) -> Pin<Box<dyn Future<Output = ()>>>,
{
    let mut active: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut pending_next: Option<Pin<Box<NextFut>>> = Some(Box::pin(next_item()));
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
}

/// Bijective topic registry guaranteeing `by_topic` and `by_domain` never diverge.
#[derive(Default)]
pub(crate) struct TopicRegistry {
    by_domain: BTreeMap<AccessDomainId, (TopicId, DomainControlId, SymmetricKey)>,
    by_topic: BTreeMap<TopicId, AccessDomainId>,
}

impl TopicRegistry {
    pub(crate) fn set(
        &mut self,
        domain: AccessDomainId,
        topic: TopicId,
        phase: DomainControlId,
        key: SymmetricKey,
    ) -> Option<TopicId> {
        let displaced = self.by_domain.get(&domain).map(|(t, _, _)| *t);
        if let Some(old_t) = displaced
            && old_t != topic
        {
            self.by_topic.remove(&old_t);
        }
        self.by_domain.insert(domain, (topic, phase, key));
        self.by_topic.insert(topic, domain);
        displaced.filter(|&old_t| old_t != topic)
    }

    pub(crate) fn remove_domain(&mut self, domain: AccessDomainId) -> Option<TopicId> {
        let (topic, _, _) = self.by_domain.remove(&domain)?;
        self.by_topic.remove(&topic);
        Some(topic)
    }

    pub(crate) fn get_by_domain(
        &self,
        domain: AccessDomainId,
    ) -> Option<(TopicId, DomainControlId, SymmetricKey)> {
        self.by_domain.get(&domain).cloned()
    }

    pub(crate) fn get_by_topic(
        &self,
        topic: TopicId,
    ) -> Option<(AccessDomainId, DomainControlId, SymmetricKey)> {
        let &domain = self.by_topic.get(&topic)?;
        let (_, phase, key) = self.by_domain.get(&domain)?;
        Some((domain, *phase, key.clone()))
    }

    pub(crate) fn clear_returning_topics(&mut self) -> Vec<TopicId> {
        let topics: Vec<TopicId> = self.by_domain.values().map(|(t, _, _)| *t).collect();
        self.by_domain.clear();
        self.by_topic.clear();
        topics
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
        if let Ok(mut st) = self.fabric.state.lock() {
            st.in_flight_syncs.remove(&self.key);
            if let Some(count) = st.in_flight_syncs_per_domain.get_mut(&self.key.1) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    st.in_flight_syncs_per_domain.remove(&self.key.1);
                }
            }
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

/// RAII guard decrementing per-peer inbound stream concurrency even on panic/abort.
#[cfg(not(target_arch = "wasm32"))]
struct InFlightInboundPeerGuard {
    fabric: Arc<FabricNode>,
    peer: EndpointId,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for InFlightInboundPeerGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fabric.state.lock()
            && let Some(count) = st.inbound_streams_per_peer.get_mut(&self.peer)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.inbound_streams_per_peer.remove(&self.peer);
            }
        }
    }
}

pub(crate) struct ActiveDropSubscription {
    pub(crate) buckets: Vec<crate::drop::DropBucketId>,
    pub(crate) alive: Arc<AtomicBool>,
    pub(crate) _handle: AbortOnDropHandle<()>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EmittedDigestStamp {
    pub(crate) control_head: DomainControlId,
    pub(crate) aoi_version: u64,
    pub(crate) aoi_scope_hash: ContentHash,
    pub(crate) scoped_sync_root: ContentHash,
}

#[derive(Default)]
pub(crate) struct FabricRuntimeState {
    pub(crate) known_peers: BTreeSet<EndpointId>,
    pub(crate) peer_caps: BTreeMap<EndpointId, (DeviceRef, PeerCaps)>,
    pub(crate) topics: TopicRegistry,
    pub(crate) topic_bootstrapped_peers: BTreeMap<TopicId, BTreeSet<EndpointId>>,
    pub(crate) aoi: BTreeMap<AccessDomainId, (u64, ObjectScope)>,
    pub(crate) converged_shared: BTreeMap<(EndpointId, AccessDomainId), ConvergedSharedCache>,
    pub(crate) last_emitted_digest: BTreeMap<AccessDomainId, EmittedDigestStamp>,
    pub(crate) obligations: BTreeMap<RecordId, SyncObligationEntry>,
    pub(crate) pending_blob_leases: BTreeMap<Vec<BlobChunkId>, Vec<LeaseId>>,
    pub(crate) pending_object_leases: BTreeMap<(AccessDomainId, ObjectId), LeaseId>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) in_flight_syncs: BTreeSet<(EndpointId, AccessDomainId)>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) in_flight_syncs_per_domain: BTreeMap<AccessDomainId, usize>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) in_flight_blob_fetches_per_domain: BTreeMap<AccessDomainId, usize>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) inbound_streams_per_peer: BTreeMap<EndpointId, usize>,
}

pub struct FabricNode {
    pub(crate) node: Arc<LocalNode>,
    pub(crate) caps: PeerCaps,
    pub(crate) state: Mutex<FabricRuntimeState>,
    pub(crate) drop: Mutex<DropSubsystemState>,
    pub(crate) ceremonies: Mutex<CeremonyRuntimeState>,
    pub(crate) domain_control_gates: Mutex<BTreeMap<AccessDomainId, Arc<AsyncRwLock<()>>>>,
    pub(crate) drop_write_gate: AsyncMutex<()>,
    pub(crate) drop_recv_gate: AsyncMutex<()>,
    pub(crate) drop_subscriptions:
        AsyncMutex<BTreeMap<(EndpointId, AccessDomainId), ActiveDropSubscription>>,
    #[cfg(not(target_arch = "wasm32"))]
    stream_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    ceremony_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    drop_subscribe_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) mesh_sync_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) mesh_blob_semaphore: Arc<Semaphore>,
    pub(crate) events_tx: broadcast::Sender<FabricEvent>,
}

impl FabricNode {
    /// Boots `FabricNode` over a `LocalNode`, checking the linear storage version gate and
    /// recovering durable `SyncObligation`s and isolated `Drop` subsystem state from `FabricKv`.
    pub async fn boot(node: Arc<LocalNode>, caps: PeerCaps) -> Result<Arc<Self>, FabricError> {
        let (events_tx, _) = broadcast::channel(512);
        let mut st = FabricRuntimeState::default();

        let kv = node.fabric_kv();
        let stored_fabric_ver = kv
            .get(FabricBucket::Meta as u8, FABRIC_META_KEY_STORE_VERSION)
            .await?;
        let is_fabric_store_empty = if stored_fabric_ver.is_none() {
            let one = NonZeroU32::MIN;
            let mut empty = true;
            for bucket in [
                FabricBucket::Obligations,
                FabricBucket::DropItems,
                FabricBucket::DropSeq,
                FabricBucket::DropCursors,
                FabricBucket::PendingDeps,
                FabricBucket::OfflineObl,
                FabricBucket::DropGapSync,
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
                if let Ok(entry) = SyncObligationEntry::from_canonical_bytes(&val) {
                    st.obligations.insert(entry.record_id, entry);
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        let fabric = Arc::new(Self {
            node,
            caps,
            state: Mutex::new(st),
            drop: Mutex::new(DropSubsystemState::new(caps.storage_class)),
            ceremonies: Mutex::new(CeremonyRuntimeState::default()),
            domain_control_gates: Mutex::new(BTreeMap::new()),
            drop_write_gate: AsyncMutex::new(()),
            drop_recv_gate: AsyncMutex::new(()),
            drop_subscriptions: AsyncMutex::new(BTreeMap::new()),
            #[cfg(not(target_arch = "wasm32"))]
            stream_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_STREAMS)),
            #[cfg(not(target_arch = "wasm32"))]
            ceremony_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CEREMONY_STREAMS)),
            #[cfg(not(target_arch = "wasm32"))]
            drop_subscribe_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DROP_SUBSCRIBES)),
            #[cfg(not(target_arch = "wasm32"))]
            mesh_sync_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_MESH_SYNCS)),
            #[cfg(not(target_arch = "wasm32"))]
            mesh_blob_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_MESH_BLOB_FETCHES)),
            events_tx,
        });

        fabric.boot_drop_subsystem().await?;

        #[expect(
            clippy::let_underscore_must_use,
            reason = "store may boot locked/uninitialized; unlock() hydrates secrets once unlocked"
        )]
        let _ = fabric.hydrate_issued_invitation_secrets().await;

        for domain in fabric.node.list_domains()? {
            fabric.join_domain_topic(domain).await?;
        }
        Ok(fabric)
    }

    /// Reconciles `LocalNode` and `FabricNode` in-memory state with authoritative persisted
    /// `RawStorePort` state after an `IndeterminateCommit` I/O failure.
    pub async fn recover_from_store(&self) -> Result<(), FabricError> {
        self.node.recover_from_store().await?;

        let mut recovered_obligations = BTreeMap::new();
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
                if let Ok(entry) = SyncObligationEntry::from_canonical_bytes(&val) {
                    recovered_obligations.insert(entry.record_id, entry);
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        let stale_leases = if let Ok(mut st) = self.state.lock() {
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
            leases
        } else {
            Vec::new()
        };
        for lid in stale_leases {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort release of stale runtime leases during store recovery"
            )]
            let _ = self.node.release_object_lease(lid);
        }

        self.boot_drop_subsystem().await?;
        for domain in self.node.list_domains()? {
            self.refresh_or_leave_domain_topic(domain).await?;
        }
        Ok(())
    }

    pub(crate) fn known_peers_snapshot(&self) -> Vec<EndpointId> {
        self.state
            .lock()
            .map(|st| st.known_peers.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Returns the per-domain async `RwLock` coordinating local record commits (`read`) with
    /// local domain control transitions & sealing (`write`) without blocking unrelated Spaces.
    pub(crate) fn domain_control_gate(&self, domain: AccessDomainId) -> Arc<AsyncRwLock<()>> {
        self.domain_control_gates
            .lock()
            .map(|mut map| {
                Arc::clone(
                    map.entry(domain)
                        .or_insert_with(|| Arc::new(AsyncRwLock::new(()))),
                )
            })
            .unwrap_or_else(|_| Arc::new(AsyncRwLock::new(())))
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

    pub(crate) fn record_verified_peer(
        &self,
        endpoint: EndpointId,
        peer: DeviceRef,
        caps: PeerCaps,
    ) {
        if let Ok(mut st) = self.state.lock() {
            st.known_peers.insert(endpoint);
            st.peer_caps.insert(endpoint, (peer, caps));
        }
    }

    /// Spawns all portable runtime background tasks (inbound stream acceptance, mesh gossip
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

    pub(crate) async fn recv_frame_timed(
        &self,
        stream: &dyn node_substrate::ByteStream,
    ) -> Result<Option<Bytes>, FabricError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            match tokio::time::timeout(
                Duration::from_millis(STREAM_IO_TIMEOUT_MS),
                stream.recv_frame(),
            )
            .await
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
                () = env.sleep_ms(STREAM_IO_TIMEOUT_MS) => {
                    Err(FabricError::Transport("stream recv timed out".into()))
                }
            }
        }
    }

    /// Spawns background stream-accept and mesh-event loops (native `tokio::spawn`).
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

    /// Portable async loop accepting inbound raw `PeerLink` and ceremony streams.
    pub async fn run_stream_accept_loop(self: Arc<Self>) {
        let net = self.node.raw_net();
        #[cfg(not(target_arch = "wasm32"))]
        {
            while let Some(inbound) = net.accept_raw_stream().await {
                let is_ceremony = matches!(
                    inbound.alpn.as_bytes(),
                    x if x == node_substrate::PAIRING_ALPN
                        || x == node_substrate::INVITATION_ALPN
                        || x == node_substrate::RECOVERY_ALPN
                );
                let pool = if is_ceremony {
                    Arc::clone(&self.ceremony_semaphore)
                } else {
                    Arc::clone(&self.stream_semaphore)
                };
                let peer_guard = if is_ceremony {
                    None
                } else {
                    let admitted = self
                        .state
                        .lock()
                        .map(|mut st| {
                            let active = st
                                .inbound_streams_per_peer
                                .get(&inbound.peer)
                                .copied()
                                .unwrap_or(0);
                            if active >= MAX_CONCURRENT_INBOUND_STREAMS_PER_PEER {
                                return false;
                            }
                            st.inbound_streams_per_peer
                                .insert(inbound.peer, active.saturating_add(1));
                            true
                        })
                        .unwrap_or(false);
                    if !admitted {
                        inbound.stream.close().await;
                        continue;
                    }
                    Some(InFlightInboundPeerGuard {
                        fabric: Arc::clone(&self),
                        peer: inbound.peer,
                    })
                };
                let Ok(permit) = pool.try_acquire_owned() else {
                    drop(peer_guard);
                    inbound.stream.close().await;
                    continue;
                };
                let handler = Arc::clone(&self);
                tokio::spawn(async move {
                    let _peer_guard = peer_guard;
                    if let Err(err) = handler.handle_inbound_stream(inbound, Some(permit)).await {
                        let _ = err;
                    }
                });
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let handler = Arc::clone(&self);
            drive_concurrent_tasks(
                || {
                    let n = Arc::clone(&net);
                    async move { n.accept_raw_stream().await }
                },
                move |inbound| {
                    let h = Arc::clone(&handler);
                    Box::pin(async move {
                        if let Err(err) = h.handle_inbound_stream(inbound).await {
                            let _ = err;
                        }
                    })
                },
                MAX_CONCURRENT_INBOUND_STREAMS,
            )
            .await;
        }
    }

    async fn handle_inbound_stream(
        &self,
        inbound: node_substrate::InboundRawStream,
        #[cfg(not(target_arch = "wasm32"))] rpc_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), FabricError> {
        #[cfg(not(target_arch = "wasm32"))]
        let mut rpc_permit = rpc_permit;
        match inbound.alpn.as_bytes() {
            x if x == PEER_LINK_ALPN => {}
            x if x == node_substrate::PAIRING_ALPN => {
                return self.handle_inbound_pairing_stream(inbound).await;
            }
            x if x == node_substrate::INVITATION_ALPN => {
                return self.handle_inbound_invitation_stream(inbound).await;
            }
            x if x == node_substrate::RECOVERY_ALPN => {
                return self.handle_inbound_recovery_stream(inbound).await;
            }
            _ => {
                inbound.stream.close().await;
                return Ok(());
            }
        }
        let Some(hello_bytes) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let client_hello =
            HandshakeHello::from_canonical_bytes(&hello_bytes).map_err(KernelError::from)?;
        let client_caps =
            PeerCaps::from_canonical_bytes(client_hello.peer_meta()).map_err(KernelError::from)?;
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
                    reason = "best-effort mismatch notice before closing incompatible peer stream"
                )]
                let _ = inbound
                    .stream
                    .send_frame(Bytes::from(frame.to_canonical_bytes()))
                    .await;
                inbound.stream.close().await;
                return Err(FabricError::VersionMismatch(mismatch));
            }
        };
        let (responder, server_auth) = self.node.respond_handshake(
            inbound.peer,
            self.caps.to_canonical_bytes(),
            client_hello,
        )?;
        let server_frame = PeerLinkServerHandshake::Auth(Box::new(server_auth));
        inbound
            .stream
            .send_frame(Bytes::from(server_frame.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let Some(client_sig_bytes) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let client_sig =
            Ed25519Signature::from_canonical_bytes(&client_sig_bytes).map_err(KernelError::from)?;
        let verified_raw = self
            .node
            .finish_responder_handshake(responder, &client_sig)?;
        let verified = VerifiedFabricPeerLink::new(
            verified_raw.peer(),
            client_caps,
            negotiated_flags,
            self.caps.max_frame_bytes.min(client_caps.max_frame_bytes),
        );
        self.record_verified_peer(inbound.peer, verified.peer(), verified.caps());

        let mut cached_reconcile: Option<(AccessDomainId, ObjectScope, ReconcileIndex)> = None;
        for _ in 0..MAX_FRAMES_PER_PEER_STREAM {
            let Some(req_bytes) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
                break;
            };
            let req = PeerLinkReq::from_canonical_bytes(&req_bytes).map_err(KernelError::from)?;
            if let PeerLinkReq::DropSubscribe {
                parent_domain,
                subscriptions,
            } = req
            {
                #[cfg(not(target_arch = "wasm32"))]
                drop(rpc_permit.take());
                #[cfg(not(target_arch = "wasm32"))]
                let Ok(_sub_permit) =
                    Arc::clone(&self.drop_subscribe_semaphore).try_acquire_owned()
                else {
                    inbound.stream.close().await;
                    return Ok(());
                };
                return self
                    .handle_drop_subscribe_stream(
                        verified.peer(),
                        inbound.stream,
                        parent_domain,
                        subscriptions,
                    )
                    .await;
            }
            if matches!(
                req,
                PeerLinkReq::SyncControls { .. } | PeerLinkReq::PushRecords { .. }
            ) {
                cached_reconcile = None;
            }
            let resp = self
                .process_peer_request(verified.peer(), req, &mut cached_reconcile)
                .await?;
            let close_after = matches!(resp, PeerLinkResp::Unauthorized)
                && !self.node.is_device_active(verified.peer())?;
            inbound
                .stream
                .send_frame(Bytes::from(resp.to_canonical_bytes()))
                .await
                .map_err(|e| FabricError::Transport(e.to_string()))?;
            if close_after {
                break;
            }
        }
        inbound.stream.close().await;
        Ok(())
    }

    pub(crate) async fn open_authenticated_peer_stream(
        &self,
        peer: EndpointId,
    ) -> Result<(VerifiedFabricPeerLink, Box<dyn node_substrate::ByteStream>), FabricError> {
        let alpn = AlpnId::try_from_bytes(PEER_LINK_ALPN)
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let stream = self
            .node
            .raw_net()
            .open_raw_stream(peer, alpn)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let (initiator, client_hello) = self
            .node
            .start_handshake(peer, self.caps.to_canonical_bytes())?;
        stream
            .send_frame(Bytes::from(client_hello.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let server_auth_bytes = self
            .recv_frame_timed(stream.as_ref())
            .await?
            .ok_or_else(|| FabricError::Transport("handshake closed".into()))?;
        let server_auth = match PeerLinkServerHandshake::from_canonical_bytes(&server_auth_bytes)
            .map_err(KernelError::from)?
        {
            PeerLinkServerHandshake::Auth(auth) => auth,
            PeerLinkServerHandshake::VersionMismatch(mismatch) => {
                stream.close().await;
                return Err(FabricError::VersionMismatch(mismatch));
            }
        };
        let (verified, client_sig) = self
            .node
            .finish_initiator_handshake(initiator, &server_auth)?;
        let peer_caps =
            PeerCaps::from_canonical_bytes(verified.peer_meta()).map_err(KernelError::from)?;
        let negotiated_flags = match self.caps.protocol_flags.negotiate(peer_caps.protocol_flags) {
            Ok(flags) => flags,
            Err(mismatch) => {
                stream.close().await;
                return Err(FabricError::VersionMismatch(mismatch));
            }
        };
        stream
            .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let verified_link = VerifiedFabricPeerLink::new(
            verified.peer(),
            peer_caps,
            negotiated_flags,
            self.caps.max_frame_bytes.min(peer_caps.max_frame_bytes),
        );
        self.record_verified_peer(peer, verified_link.peer(), verified_link.caps());
        Ok((verified_link, stream))
    }

    pub(crate) async fn send_peer_request_verified(
        &self,
        peer: EndpointId,
        req: PeerLinkReq,
    ) -> Result<(VerifiedFabricPeerLink, PeerLinkResp), FabricError> {
        let (verified, stream) = self.open_authenticated_peer_stream(peer).await?;
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let resp_bytes = self
            .recv_frame_timed(stream.as_ref())
            .await?
            .ok_or_else(|| FabricError::Transport("stream closed before response".into()))?;
        stream.close().await;
        let resp = PeerLinkResp::from_canonical_bytes(&resp_bytes).map_err(KernelError::from)?;
        Ok((verified, resp))
    }

    pub(crate) async fn send_peer_request(
        &self,
        peer: EndpointId,
        req: PeerLinkReq,
    ) -> Result<PeerLinkResp, FabricError> {
        let (_, resp) = self.send_peer_request_verified(peer, req).await?;
        Ok(resp)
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
}
