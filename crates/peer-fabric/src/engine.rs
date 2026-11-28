//! L3 Event-Driven Fabric engine (`FabricNode`, pure backbone without `Drop`):
//! - Bidirectional Ed25519 `PeerLink` handshake over L2 `RawNetPort`
//! - E2EE Gossip Pub/Sub (3 frames: `RecordPush`, `StateDigest`, `Ephemeral`)
//! - `Sync` + `Fetch` with Shared AOI intersection $S$ convergence cache & immediate invalidation
//! - Atomic durable `SyncObligation` persistence in `FabricKv` (survives crash/restart & silent drops)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(target_arch = "wasm32")]
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
#[cfg(target_arch = "wasm32")]
use std::pin::Pin;
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use bytes::Bytes;
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, AeadBox, AlpnId, BlobChunkId,
    BlobCompressionPolicy, BlobRef, BlobWriteSessionId, BoundedCanonicalSet, CanonicalSet,
    ContentHash, Decoder, DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainTopology, Ed25519Signature, Encoder, EndpointId, FabricKvOp,
    GcStepOutcome, GrantableRole, HalError, HandshakeAuth, HandshakeHello, HistorySealV1,
    KEY_DIST_INLINE_MAX_RECIPIENTS, KernelError, KeyDistributionPayloadV1,
    KeyShardInclusionProofV1, LeaseId, LocalNode, LocalWorkEntry, LocalWorkReason,
    MAX_INLINE_SEAL_RECORDS, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, MeshEvent,
    NodeError, ObjectGenesisV1, ObjectId, ObjectLease, ObjectNonce, PhaseSecret, ReconcileIndex,
    RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, RecordSummaryPage,
    RetentionPinRequest, RetentionRef, Role, STORAGE_VERSION_V1, SchemaVersion, SealChunkCoord,
    SealChunkCount, SignedRecordV1, StorageEpoch, StorageGateAction, SymmetricKey, TipsQuery,
    TopicId, UserId, WireValue, aead_decrypt, aead_encrypt, derive_content_hash,
    derive_history_seal_root, derive_phase_secret_commit, derive_topic_keys, domain_separated_hash,
    encode_storage_version, evaluate_storage_gate, hpke_seal, open_grant_phase_access_envelope,
    open_key_distribution_shard, reconcile_step, seal_grant_phase_access_envelope,
    seal_sharded_key_distribution, storage_gate_error_to_hal,
};
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::Semaphore;
use tokio::sync::{Mutex as AsyncMutex, broadcast};
use zeroize::Zeroizing;

use crate::ceremonies::{ApproverPairingState, CeremonyRuntimeState};
use crate::drop::DropSubsystemState;
use crate::facade::{
    AppendRecordRequest, ApproverPairingSnapshot, AreaOfInterest, DomainGenesisSpec,
    DomainInfoSnapshot, DomainSyncPhase, DomainSyncProgressSnapshot, EnrolleePairingSnapshot,
    EphemeralMessage, EphemeralPublishRequest, FabricEvent, FabricFacade, FabricFuture,
    FabricNodeStatus, NodeIdentityStatus, OpenedRecord, PendingInvitationSnapshot, ProgressCounter,
};
use crate::wire::{
    AckCoverageKind, AckScope, DropTtlMs, DurableAckV1, EphemeralTarget,
    FinalizeSyncResponsePayload, GossipFrameV1, MAX_SYNC_CONTROL_PAGE_ITEMS, ObjectScope,
    PEER_LINK_ALPN, PeerCaps, PeerLinkReq, PeerLinkResp, StorageClass, SyncControlsResponsePayload,
    VerifiedFabricPeerLink,
};

/// Exclusive L3 `FabricKv` bucket partition IDs (prevents silent numeric collisions across subsystems).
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

const SCAN_PAGE_LIMIT: NonZeroU32 = match NonZeroU32::new(256) {
    Some(v) => v,
    None => unreachable!(),
};
const DEFAULT_SYNC_PIN_TTL_MS: NonZeroU64 = match NonZeroU64::new(3_600_000) {
    Some(v) => v,
    None => unreachable!(),
};

const PURPOSE_SYNC_PHASE_SECRET_INFO: &[u8] = b"spacekernel/sync-phase-secret-info/v1";
const PURPOSE_SYNC_PHASE_SECRET_AAD: &[u8] = b"spacekernel/sync-phase-secret-aad/v1";
const PURPOSE_SYNC_PIN_ID: &[u8] = b"spacekernel/sync-retention-pin/v1";
const MAX_CONCURRENT_INBOUND_STREAMS: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_CEREMONY_STREAMS: usize = 16;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_DROP_SUBSCRIBES: usize = 64;
const MAX_CONCURRENT_MESH_SYNCS: usize = 32;
const STREAM_IO_TIMEOUT_MS: u64 = 15_000;
const MAX_SYNC_RECORDS_PER_ROUND: usize = 256;
const MAX_SYNC_RECORDS_BYTES: usize = 3 * 1024 * 1024;
const MAX_RBSR_ROUNDS: usize = 64;
const MAX_CONTROL_SYNC_PAGES: usize = 512;
const MAX_FRAMES_PER_PEER_STREAM: usize = 4_096;
const MAX_FETCH_CHUNKS_RESP_BYTES: usize = 6 * 1024 * 1024;
const FETCH_CHUNKS_BATCH_SIZE: usize = 4;

fn derive_sync_pin_id(peer: DeviceRef, domain: AccessDomainId) -> RecordId {
    RecordId::from_bytes(domain_separated_hash(
        PURPOSE_SYNC_PIN_ID,
        &[
            peer.user.as_bytes(),
            peer.device.as_bytes(),
            domain.as_bytes(),
        ],
    ))
}

#[cfg(target_arch = "wasm32")]
async fn drive_concurrent_tasks<Item, NextFut, MakeTask>(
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

/// Orders a batch of `SignedRecordV1`s topologically (parents before children within the batch)
/// in O((N + E) log N) time so sync intake admits causal chains in a single pass.
fn topo_sort_records(records: Vec<SignedRecordV1>) -> Vec<SignedRecordV1> {
    let n = records.len();
    if n <= 1 {
        return records;
    }
    let ids: Vec<RecordId> = records.iter().map(SignedRecordV1::record_id).collect();
    let mut id_to_idx: BTreeMap<RecordId, usize> = BTreeMap::new();
    for (idx, &rid) in ids.iter().enumerate() {
        id_to_idx.entry(rid).or_insert(idx);
    }
    let mut in_degree = vec![0usize; n];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, rec) in records.iter().enumerate() {
        for &p in rec.context.parents.iter() {
            if let Some(&p_idx) = id_to_idx.get(&p)
                && p_idx != idx
            {
                in_degree[idx] = in_degree[idx].saturating_add(1);
                children[p_idx].push(idx);
            }
        }
    }
    let mut queue: Vec<usize> = Vec::with_capacity(n);
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            queue.push(idx);
        }
    }
    let mut head = 0usize;
    while head < queue.len() {
        let u = queue[head];
        head += 1;
        for &v in &children[u] {
            in_degree[v] = in_degree[v].saturating_sub(1);
            if in_degree[v] == 0 {
                queue.push(v);
            }
        }
    }
    if queue.len() < n {
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg > 0 {
                queue.push(idx);
            }
        }
    }
    let mut slots: Vec<Option<SignedRecordV1>> = records.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(n);
    for idx in queue {
        if let Some(rec) = slots[idx].take() {
            ordered.push(rec);
        }
    }
    ordered
}

fn sync_phase_secret_aad(
    domain: AccessDomainId,
    phase: DomainControlId,
    recipient: DeviceRef,
) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_SYNC_PHASE_SECRET_AAD,
        &[
            domain.as_bytes(),
            phase.as_bytes(),
            recipient.user.as_bytes(),
            recipient.device.as_bytes(),
        ],
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FabricError {
    Node(NodeError),
    Transport(String),
    Rejected(KernelError),
    RoutedToLocalWork(LocalWorkReason),
    Unauthorized,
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
pub struct SyncObligationEntry {
    pub record_id: RecordId,
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub required_coverage: AckCoverageKind,
    pub satisfied: bool,
}

impl SyncObligationEntry {
    pub const fn requires_blobs(&self) -> bool {
        matches!(
            self.required_coverage,
            AckCoverageKind::FullClosureWithBlobs
        )
    }
}

impl WireValue for SyncObligationEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.record_id.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.required_coverage.encode(encoder);
        encoder.boolean(self.satisfied);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, node_substrate::DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            record_id: RecordId::decode(decoder)?,
            domain: AccessDomainId::decode(decoder)?,
            object: ObjectId::decode(decoder)?,
            required_coverage: AckCoverageKind::decode(decoder)?,
            satisfied: decoder.boolean()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ConvergedSharedCache {
    shared_scope_hash: ContentHash,
    shared_objects: ObjectScope,
    peer_control_head: DomainControlId,
    peer_aoi_version: u64,
    local_aoi_version: u64,
    peer_digest: ContentHash,
    converged_shared_root: ContentHash,
}

#[derive(Debug)]
enum MeshFollowupAction {
    Sync {
        peer: EndpointId,
        domain: AccessDomainId,
    },
    FetchChunks {
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    },
}

/// Bijective topic registry guaranteeing `by_topic` and `by_domain` never diverge.
#[derive(Default)]
struct TopicRegistry {
    by_domain: BTreeMap<AccessDomainId, (TopicId, DomainControlId, SymmetricKey)>,
    by_topic: BTreeMap<TopicId, AccessDomainId>,
}

impl TopicRegistry {
    fn set(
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

    fn remove_domain(&mut self, domain: AccessDomainId) -> Option<TopicId> {
        let (topic, _, _) = self.by_domain.remove(&domain)?;
        self.by_topic.remove(&topic);
        Some(topic)
    }

    fn get_by_domain(
        &self,
        domain: AccessDomainId,
    ) -> Option<(TopicId, DomainControlId, SymmetricKey)> {
        self.by_domain.get(&domain).cloned()
    }

    fn get_by_topic(
        &self,
        topic: TopicId,
    ) -> Option<(AccessDomainId, DomainControlId, SymmetricKey)> {
        let &domain = self.by_topic.get(&topic)?;
        let (_, phase, key) = self.by_domain.get(&domain)?;
        Some((domain, *phase, key.clone()))
    }

    fn clear_returning_topics(&mut self) -> Vec<TopicId> {
        let topics: Vec<TopicId> = self.by_domain.values().map(|(t, _, _)| *t).collect();
        self.by_domain.clear();
        self.by_topic.clear();
        topics
    }
}

/// RAII guard removing `(peer, domain)` from `in_flight_syncs` even if the spawned sync task panics or is aborted.
#[cfg(not(target_arch = "wasm32"))]
struct InFlightSyncGuard {
    fabric: Arc<FabricNode>,
    key: (EndpointId, AccessDomainId),
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for InFlightSyncGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fabric.state.lock() {
            st.in_flight_syncs.remove(&self.key);
        }
    }
}

#[derive(Default)]
struct FabricRuntimeState {
    known_peers: BTreeSet<EndpointId>,
    /// Bijective active gossip topic registry.
    topics: TopicRegistry,
    /// Local AreaOfInterest per domain + monotonic version.
    aoi: BTreeMap<AccessDomainId, (u64, ObjectScope)>,
    /// Shared AOI intersection $S$ convergence cache.
    converged_shared: BTreeMap<(EndpointId, AccessDomainId), ConvergedSharedCache>,
    /// Durable SyncObligations mirrored in memory and persisted in `FabricKv`.
    obligations: BTreeMap<RecordId, SyncObligationEntry>,
    /// Automatic runtime ObjectLeases bridging `commit_blob_write -> admit_record`.
    pending_blob_leases: BTreeMap<Vec<BlobChunkId>, Vec<LeaseId>>,
    /// Automatic runtime ObjectLeases bridging `create_object -> link_child_in_dir / SetDomainRoot`.
    pending_object_leases: BTreeMap<(AccessDomainId, ObjectId), LeaseId>,
    /// Deduplication set for background mesh-triggered Sync tasks.
    #[cfg(not(target_arch = "wasm32"))]
    in_flight_syncs: BTreeSet<(EndpointId, AccessDomainId)>,
}

pub struct FabricNode {
    pub(crate) node: Arc<LocalNode>,
    pub(crate) caps: PeerCaps,
    state: Mutex<FabricRuntimeState>,
    pub(crate) drop: Mutex<DropSubsystemState>,
    pub(crate) ceremonies: Mutex<CeremonyRuntimeState>,
    pub(crate) drop_write_gate: AsyncMutex<()>,
    pub(crate) drop_recv_gate: AsyncMutex<()>,
    #[cfg(not(target_arch = "wasm32"))]
    stream_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    ceremony_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    drop_subscribe_semaphore: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    mesh_sync_semaphore: Arc<Semaphore>,
    pub(crate) events_tx: broadcast::Sender<FabricEvent>,
}

impl FabricNode {
    /// Boots L3 `FabricNode` over an L2 `LocalNode`, automatically recovering all durable
    /// `SyncObligation` entries and isolated `Drop` subsystem state from `FabricKv` after crash/restart.
    pub async fn boot(node: Arc<LocalNode>, caps: PeerCaps) -> Result<Arc<Self>, FabricError> {
        let (events_tx, _) = broadcast::channel(512);
        let mut st = FabricRuntimeState::default();

        // 0. Check monotonic fabric-layer storage format version BEFORE scanning buckets.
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

        // Recover durable SyncObligations from FabricKv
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
            drop_write_gate: AsyncMutex::new(()),
            drop_recv_gate: AsyncMutex::new(()),
            #[cfg(not(target_arch = "wasm32"))]
            stream_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_STREAMS)),
            #[cfg(not(target_arch = "wasm32"))]
            ceremony_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CEREMONY_STREAMS)),
            #[cfg(not(target_arch = "wasm32"))]
            drop_subscribe_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DROP_SUBSCRIBES)),
            #[cfg(not(target_arch = "wasm32"))]
            mesh_sync_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_MESH_SYNCS)),
            events_tx,
        });

        // Recover isolated Drop custodian items, cursors, PendingDependency queue, and OfflineDeliveryObligations
        fabric.boot_drop_subsystem().await?;

        // Restore encrypted persisted invitation secrets when node is unlocked.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "store may boot locked/uninitialized; unlock() hydrates secrets once unlocked"
        )]
        let _ = fabric.hydrate_issued_invitation_secrets().await;

        // Rejoin gossip topics for all recovered domains
        for domain in fabric.node.list_domains()? {
            fabric.join_domain_topic(domain).await?;
        }
        Ok(fabric)
    }

    /// Reconciles L2 `LocalNode` and L3 `FabricNode` in-memory state with authoritative persisted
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

    /// Prunes any local `SyncObligation` entries whose record was retroactively evicted by
    /// `reconcile_sealed_objects` when a `HistorySeal` arrived out of order.
    async fn prune_evicted_obligations(&self, domain: AccessDomainId) -> Result<(), FabricError> {
        let admitted: BTreeSet<RecordId> = self
            .node
            .domain_record_ids_in_scope_async(domain, None)
            .await?;
        let evicted_ids: Vec<RecordId> = self
            .state
            .lock()
            .map(|st| {
                st.obligations
                    .values()
                    .filter(|o| o.domain == domain && !admitted.contains(&o.record_id))
                    .map(|o| o.record_id)
                    .collect()
            })
            .unwrap_or_default();
        if evicted_ids.is_empty() {
            return Ok(());
        }
        let ops: Vec<FabricKvOp> = evicted_ids
            .iter()
            .map(|rid| FabricKvOp::Delete {
                bucket: FabricBucket::Obligations as u8,
                key: rid.as_bytes().to_vec(),
            })
            .collect();
        self.node.fabric_kv().commit(ops).await?;
        if let Ok(mut st) = self.state.lock() {
            for rid in evicted_ids {
                st.obligations.remove(&rid);
            }
        }
        Ok(())
    }

    pub(crate) fn known_peers_snapshot(&self) -> Vec<EndpointId> {
        self.state
            .lock()
            .map(|st| st.known_peers.iter().copied().collect())
            .unwrap_or_default()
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

    pub fn pending_obligations(&self) -> Vec<SyncObligationEntry> {
        self.state
            .lock()
            .map(|st| {
                st.obligations
                    .values()
                    .filter(|o| !o.satisfied)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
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

    /// Leaves any active gossip topic for `domain` (e.g. upon revocation or rotation before
    /// receiving the rotated PhaseSecret).
    pub async fn leave_domain_topic(&self, domain: AccessDomainId) {
        let old_topic = self
            .state
            .lock()
            .ok()
            .and_then(|mut st| st.topics.remove_domain(domain));
        if let Some(old_t) = old_topic {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort leave of revoked or rotated gossip topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        }
    }

    /// Refreshes the gossip topic for `domain`, immediately leaving any stale topic if the local
    /// user lost membership OR if `dom.head()` rotated to a phase whose secret we do not hold.
    pub async fn refresh_or_leave_domain_topic(
        &self,
        domain: AccessDomainId,
    ) -> Result<(), FabricError> {
        let Some(local_user) = self.node.local_user_opt() else {
            self.leave_domain_topic(domain).await;
            return Ok(());
        };
        let Some(dom_state) = self.node.domain_state(domain)? else {
            self.leave_domain_topic(domain).await;
            return Ok(());
        };
        if self.node.effective_role(domain, local_user)?.is_none() {
            self.leave_domain_topic(domain).await;
            return Ok(());
        }
        if self
            .node
            .domain_phase_secret(domain, dom_state.head())?
            .is_none()
        {
            self.leave_domain_topic(domain).await;
            return Ok(());
        }
        self.join_domain_topic(domain).await
    }

    fn is_domain_barrier_active(&self, domain: AccessDomainId) -> Result<bool, FabricError> {
        let Some(dom) = self.node.domain_state(domain)? else {
            return Ok(true);
        };
        if dom.is_frozen() {
            return Ok(true);
        }
        let parent_state = match dom.genesis().parent_domain() {
            Some(pid) => self.node.domain_state(pid)?,
            None => None,
        };
        Ok(dom.has_unrotated_parent_revocation(parent_state.as_ref()))
    }

    /// Joins the current `PhaseSecret`-derived E2EE topic for `domain`.
    pub async fn join_domain_topic(&self, domain: AccessDomainId) -> Result<(), FabricError> {
        let Some(dom_state) = self.node.domain_state(domain)? else {
            self.leave_domain_topic(domain).await;
            return Ok(());
        };
        if let Some(local_user) = self.node.local_user_opt()
            && self.node.effective_role(domain, local_user)?.is_none()
        {
            self.leave_domain_topic(domain).await;
            return Ok(());
        }
        let Some(secret) = self.node.domain_phase_secret(domain, dom_state.head())? else {
            self.leave_domain_topic(domain).await;
            return Ok(());
        };
        let (topic_id, aead_key) = derive_topic_keys(domain, &secret).map_err(KernelError::from)?;
        let peers: Vec<EndpointId> = self
            .state
            .lock()
            .map(|st| st.known_peers.iter().copied().collect())
            .unwrap_or_default();
        let old_topic = self
            .state
            .lock()
            .ok()
            .and_then(|mut st| st.topics.set(domain, topic_id, dom_state.head(), aead_key));
        if let Some(old_t) = old_topic {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort leave of superseded rotated topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        }
        self.node
            .raw_net()
            .join_topic(topic_id, peers)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        Ok(())
    }

    /// Computes deterministic `scoped_sync_root` over all admitted records in `domain` whose object
    /// belongs to `scope`.
    async fn compute_scoped_root(
        &self,
        domain: AccessDomainId,
        scope: &ObjectScope,
    ) -> Result<(ContentHash, ContentHash), FabricError> {
        let mut scope_enc = Encoder::default();
        domain.encode(&mut scope_enc);
        scope.encode(&mut scope_enc);
        let scope_hash = derive_content_hash(&scope_enc.into_bytes());

        let ids = self
            .node
            .domain_record_ids_in_scope_async(domain, scope.as_subset())
            .await?;
        let mut root_enc = Encoder::default();
        root_enc.array(ids.len() as u64);
        for id in ids {
            id.encode(&mut root_enc);
        }
        let sync_root = derive_content_hash(&root_enc.into_bytes());
        Ok((scope_hash, sync_root))
    }

    fn invalidate_shared_cache_for_object(&self, domain: AccessDomainId, object: ObjectId) {
        if let Ok(mut st) = self.state.lock() {
            // Invalidate converged_shared_root immediately for any peer whose shared intersection S contains `object`!
            st.converged_shared.retain(|(_, d), cache| {
                if *d != domain {
                    return true;
                }
                !cache.shared_objects.contains(&object)
            });
        }
    }

    async fn broadcast_gossip_frame(
        &self,
        domain: AccessDomainId,
        frame: &GossipFrameV1,
    ) -> Result<(), FabricError> {
        // Never broadcast on a frozen/pre-rotation-barrier domain or stale superseded topic!
        let Some(dom) = self.node.domain_state(domain)? else {
            self.leave_domain_topic(domain).await;
            return Ok(());
        };
        if self.is_domain_barrier_active(domain)? {
            return Ok(());
        }
        let topic_info = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.topics.get_by_domain(domain));
        let (topic_id, key) = match topic_info {
            Some((t, phase, k)) if phase == dom.head() => (t, k),
            _ => {
                self.refresh_or_leave_domain_topic(domain).await?;
                let refreshed = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_domain(domain));
                match refreshed {
                    Some((t, phase, k)) if phase == dom.head() => (t, k),
                    _ => return Ok(()),
                }
            }
        };
        let plain = frame.to_canonical_bytes();
        let mut nonce = [0u8; 24];
        self.node.env().fill_random(&mut nonce);
        let boxed = aead_encrypt(
            &key,
            ObjectNonce::from_bytes(nonce),
            topic_id.as_bytes(),
            &plain,
        )
        .map_err(KernelError::from)?;
        let wire = Bytes::from(boxed.to_canonical_bytes());
        let net = self.node.raw_net();
        if wire.len() > net.max_mesh_frame_bytes() {
            // Exceeds max_mesh_frame_bytes -> fall back to RecordPushAnnounce!
            if let GossipFrameV1::RecordPushFull(rec) = frame {
                let announce = GossipFrameV1::RecordPushAnnounce {
                    object: rec.context.object,
                    record_id: rec.record_id(),
                    policy_phase: rec.context.policy_phase,
                };
                let ann_plain = announce.to_canonical_bytes();
                let mut ann_nonce = [0u8; 24];
                self.node.env().fill_random(&mut ann_nonce);
                let ann_box = aead_encrypt(
                    &key,
                    ObjectNonce::from_bytes(ann_nonce),
                    topic_id.as_bytes(),
                    &ann_plain,
                )
                .map_err(KernelError::from)?;
                net.broadcast(topic_id, Bytes::from(ann_box.to_canonical_bytes()))
                    .await
                    .map_err(|e| FabricError::Transport(e.to_string()))?;
                return Ok(());
            }
            if matches!(frame, GossipFrameV1::Ephemeral { .. }) {
                return Err(FabricError::Transport(
                    "ephemeral gossip frame exceeds max_mesh_frame_bytes".into(),
                ));
            }
            return Ok(());
        }
        net.broadcast(topic_id, wire)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        Ok(())
    }

    /// Broadcasts a lightweight ~100B E2EE `StateDigest` over Gossip (debounce & low-freq check).
    pub async fn emit_state_digest(&self, domain: AccessDomainId) -> Result<(), FabricError> {
        let Some(dom) = self.node.domain_state(domain)? else {
            return Ok(());
        };
        let (aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, ObjectScope::All));
        let (aoi_scope_hash, scoped_sync_root) =
            self.compute_scoped_root(domain, &local_aoi).await?;
        let digest = GossipFrameV1::StateDigest {
            domain,
            control_head: dom.head(),
            aoi_version,
            aoi_scope_hash,
            scoped_sync_root,
        };
        self.broadcast_gossip_frame(domain, &digest).await
    }

    /// Spawns background inbound stream & mesh event handlers for this node.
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

    /// Portable async loop accepting inbound raw `PeerLink` streams (for `node-bootstrap` on native & Web).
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
                let Ok(permit) = pool.try_acquire_owned() else {
                    inbound.stream.close().await;
                    continue;
                };
                let handler = Arc::clone(&self);
                tokio::spawn(async move {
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

    /// Processes one inbound `MeshEvent` synchronously (exposed for deterministic single-threaded DST event pumps).
    pub async fn process_mesh_event(&self, event: MeshEvent) -> Result<(), FabricError> {
        let actions = self.handle_mesh_event_local(event).await?;
        for action in actions {
            self.run_mesh_followup(action).await;
        }
        Ok(())
    }

    /// Portable async loop draining inbound `RawNetPort` mesh events (for `node-bootstrap` on native & Web).
    /// Dispatches network Sync/Fetch follow-ups concurrently with bounded concurrency and deduplication
    /// so a slow/unreachable peer NEVER stalls the mesh event loop.
    pub async fn run_mesh_event_loop(self: Arc<Self>) {
        let net = self.node.raw_net();
        #[cfg(not(target_arch = "wasm32"))]
        {
            while let Some(event) = net.next_mesh_event().await {
                match self.handle_mesh_event_local(event).await {
                    Ok(actions) => {
                        for action in actions {
                            self.spawn_mesh_followup(action);
                        }
                    }
                    Err(err) => {
                        let _ = err;
                    }
                }
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let handler = Arc::clone(&self);
            drive_concurrent_tasks(
                || {
                    let n = Arc::clone(&net);
                    async move { n.next_mesh_event().await }
                },
                move |event| {
                    let h = Arc::clone(&handler);
                    Box::pin(async move {
                        if let Ok(actions) = h.handle_mesh_event_local(event).await {
                            for action in actions {
                                h.run_mesh_followup(action).await;
                            }
                        }
                    })
                },
                MAX_CONCURRENT_MESH_SYNCS,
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
        // Step 1: Receive Client Hello -> run bidirectional Ed25519 handshake bound to transport endpoints!
        let Some(hello_bytes) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let client_hello =
            HandshakeHello::from_canonical_bytes(&hello_bytes).map_err(KernelError::from)?;
        let _client_caps =
            PeerCaps::from_canonical_bytes(client_hello.peer_meta()).map_err(KernelError::from)?;
        let (responder, server_auth) = self.node.respond_handshake(
            inbound.peer,
            self.caps.to_canonical_bytes(),
            client_hello,
        )?;
        inbound
            .stream
            .send_frame(Bytes::from(server_auth.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let Some(client_sig_bytes) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let client_sig =
            Ed25519Signature::from_canonical_bytes(&client_sig_bytes).map_err(KernelError::from)?;
        let verified = self
            .node
            .finish_responder_handshake(responder, &client_sig)?;

        // Step 2: Receive authenticated PeerLinkReq frames on this stream (supports both single-RPC
        // callers and multi-frame RBSR / paginated control sync over ONE authenticated stream).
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
                // Release the short-lived RPC permit and transition to the dedicated long-lived
                // subscription pool so DropSubscribe streams can never starve PeerLink RPCs.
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

    fn seal_authorized_phase_secrets(
        &self,
        domain: AccessDomainId,
        peer: node_substrate::DeviceRef,
        phases: impl IntoIterator<Item = DomainControlId>,
    ) -> Result<Vec<(DomainControlId, node_substrate::HpkeBox)>, FabricError> {
        let mut out = Vec::new();
        let Some(dom) = self.node.domain_state(domain)? else {
            return Ok(out);
        };
        let parent_state = match dom.genesis().parent_domain() {
            Some(pid) => self.node.domain_state(pid)?,
            None => None,
        };
        let Some(peer_hpke) = self.node.active_device_hpke_key(peer)? else {
            return Ok(out);
        };
        let unique: BTreeSet<DomainControlId> = phases.into_iter().collect();
        for phase_cid in unique.into_iter().take(64) {
            let authorized_at_phase = dom
                .effective_role_at_phase(peer.user, phase_cid, parent_state.as_ref())
                .is_some();
            if !authorized_at_phase {
                continue;
            }
            if let Some(secret) = self.node.domain_phase_secret(domain, phase_cid)? {
                let mut eph_seed = Zeroizing::new([0u8; 32]);
                self.node.env().fill_random(&mut *eph_seed);
                let aad = sync_phase_secret_aad(domain, phase_cid, peer);
                if let Ok(boxed) = hpke_seal(
                    &peer_hpke,
                    PURPOSE_SYNC_PHASE_SECRET_INFO,
                    &aad,
                    secret.expose_secret(),
                    *eph_seed,
                ) {
                    out.push((phase_cid, boxed));
                }
            }
        }
        Ok(out)
    }

    /// Registers `(domain, phase) -> secret` and propagates `secret` to every other control
    /// record in `domain` whose signed `phase_secret_commit` matches
    /// `derive_phase_secret_commit(domain, &secret)` (e.g. non-rotating `GrantPhaseAccess`,
    /// `SetDomainMeta`, or `SetDomainRoot` controls appended after a rotated phase).
    async fn register_phase_secret_with_commit_propagation(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) -> Result<bool, FabricError> {
        let mut updated = false;
        if self
            .node
            .register_phase_secret(domain, phase, secret.clone())
            .await
            .is_ok()
        {
            updated = true;
        }
        let commit = derive_phase_secret_commit(domain, &secret);
        for dc in self.node.domain_control_records(domain)? {
            let cid = dc.control_id();
            if cid == phase || dc.phase_secret_commit != Some(commit) {
                continue;
            }
            if self.node.domain_phase_secret(domain, cid)?.is_none()
                && self
                    .node
                    .register_phase_secret(domain, cid, secret.clone())
                    .await
                    .is_ok()
            {
                updated = true;
            }
        }
        Ok(updated)
    }

    /// If `domain` already holds a registered `PhaseSecret` matching `expected_commit`,
    /// propagates it to `control_id` so newly received non-rotating controls never need extra RPCs.
    async fn propagate_known_phase_secret_for_commit(
        &self,
        domain: AccessDomainId,
        control_id: DomainControlId,
        expected_commit: ContentHash,
    ) -> Result<bool, FabricError> {
        if self.node.domain_phase_secret(domain, control_id)?.is_some() {
            return Ok(false);
        }
        for sec in self.node.domain_all_phase_secrets(domain)?.into_values() {
            if derive_phase_secret_commit(domain, &sec) == expected_commit
                && self
                    .node
                    .register_phase_secret(domain, control_id, sec)
                    .await
                    .is_ok()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns `true` iff `head` carries a `KeyDistributionPayloadV1` that THIS responder can
    /// actually serve without falling back to single-peer `phase_secret_envelopes`:
    /// - `Inline`: always self-contained in the control record;
    /// - `External`: ONLY when this responder locally stores the shards in `NS_KEY_SHARDS`
    ///   (e.g. Owner/mirror), so non-owner peers can still relay the phase secret to another
    ///   authorized member when the Owner is offline!
    async fn responder_can_serve_head_key_dist(
        &self,
        domain: AccessDomainId,
        dom_opt: Option<&node_substrate::DomainState>,
    ) -> Result<bool, FabricError> {
        let Some(last_dc) = dom_opt.and_then(|d| d.control_records().last()) else {
            return Ok(false);
        };
        let Some(kdist) = last_dc.key_distribution.as_deref() else {
            return Ok(false);
        };
        match kdist {
            KeyDistributionPayloadV1::Inline { .. } => Ok(true),
            KeyDistributionPayloadV1::External { .. } => Ok(self
                .node
                .has_key_shards_for_phase(domain, last_dc.control_id())
                .await?),
        }
    }

    async fn open_and_register_phase_secrets(
        &self,
        domain: AccessDomainId,
        envelopes: Vec<(DomainControlId, node_substrate::HpkeBox)>,
    ) -> Result<bool, FabricError> {
        let mut updated = false;
        if envelopes.is_empty() {
            return Ok(false);
        }
        if let Ok(local_dev) = self.node.local_device() {
            let local_ref = local_dev.device_ref();
            for (phase_cid, hpke_box) in envelopes {
                if self.node.domain_phase_secret(domain, phase_cid)?.is_some() {
                    continue;
                }
                let aad = sync_phase_secret_aad(domain, phase_cid, local_ref);
                if let Ok(plain) =
                    local_dev
                        .hpke_key()
                        .open(&hpke_box, PURPOSE_SYNC_PHASE_SECRET_INFO, &aad)
                    && let Ok(raw) = <[u8; 32]>::try_from(plain.as_slice())
                    && self
                        .register_phase_secret_with_commit_propagation(
                            domain,
                            phase_cid,
                            PhaseSecret::from_bytes(raw),
                        )
                        .await?
                {
                    updated = true;
                }
            }
        }
        Ok(updated)
    }

    async fn admit_synced_records_topo(
        &self,
        domain: AccessDomainId,
        records: Vec<SignedRecordV1>,
    ) -> Result<(u32, Vec<SignedRecordV1>), FabricError> {
        let mut pending = topo_sort_records(
            records
                .into_iter()
                .filter(|rec| rec.context.domain == domain)
                .collect(),
        );
        let mut admitted_total = 0u32;
        for _ in 0..8 {
            if pending.is_empty() {
                break;
            }
            let outcomes = self
                .node
                .admit_record_batch(pending.clone(), AdmissionOrigin::Remote, Vec::new())
                .await?;
            let mut next_pending = Vec::new();
            let mut progressed = false;
            for (rec, outcome) in pending.into_iter().zip(outcomes) {
                let obj_id = rec.context.object;
                match outcome {
                    AcceptOutcome::Admitted { record_id, .. } => {
                        progressed = true;
                        admitted_total = admitted_total.saturating_add(1);
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ = self.events_tx.send(FabricEvent::RecordAccepted {
                            domain,
                            object: obj_id,
                            record_id,
                        });
                    }
                    AcceptOutcome::PendingDependency { .. } => next_pending.push(rec),
                    AcceptOutcome::RoutedToLocalWork(_)
                    | AcceptOutcome::DeterministicallyRejected(_) => {}
                }
            }
            pending = next_pending;
            if !progressed {
                break;
            }
        }
        Ok((admitted_total, pending))
    }

    async fn process_peer_request(
        &self,
        peer: node_substrate::DeviceRef,
        req: PeerLinkReq,
        cached_reconcile: &mut Option<(AccessDomainId, ObjectScope, ReconcileIndex)>,
    ) -> Result<PeerLinkResp, FabricError> {
        // Enforce immediate per-request device retirement cutoff even on pre-existing streams.
        if !self.node.is_device_active(peer)? {
            return Ok(PeerLinkResp::Unauthorized);
        }
        // Unified pre-dispatch domain membership gate for ALL post-control-sync RPCs
        // (`Reconcile`, `PushRecords`, `FetchRecords`, `FinalizeSync`, `FetchChunks`, `FetchKeyShard`).
        if let Some(target_domain) = req.member_gated_domain()
            && self
                .node
                .effective_role(target_domain, peer.user)?
                .is_none()
        {
            return Ok(PeerLinkResp::Unauthorized);
        }
        match req {
            PeerLinkReq::SyncControls {
                domain,
                aoi: remote_aoi,
                known_domain_head,
                known_parent_head,
                domain_control_offset,
                user_control_offset,
                push_only,
                offered_domain_controls,
                offered_user_controls,
            } => {
                let existing_dom = self.node.domain_state(domain)?;
                let is_same_user_device = self.node.local_user_opt() == Some(peer.user);
                // Fail closed on unknown domains unless an active device of our OWN user is
                // syncing a newly created Space across devices (prevents unauthorized remote
                // Space injection and `member_gated_domain()` bypass).
                if existing_dom.is_none() && !is_same_user_device {
                    return Ok(PeerLinkResp::Unauthorized);
                }
                let peer_is_member_before = self.node.effective_role(domain, peer.user)?.is_some();
                let parent_domain = existing_dom
                    .as_ref()
                    .and_then(|d| d.genesis().parent_domain());
                let mut allowed_uc_users: BTreeSet<UserId> = BTreeSet::new();
                allowed_uc_users.insert(peer.user);
                if let Some(ref dom) = existing_dom
                    && (peer_is_member_before || is_same_user_device)
                {
                    allowed_uc_users.insert(dom.genesis().founder);
                    allowed_uc_users.insert(dom.current_owner());
                    for &u in dom.members().keys() {
                        allowed_uc_users.insert(u);
                    }
                }
                if let Some(pid) = parent_domain
                    && (peer_is_member_before || is_same_user_device)
                    && let Some(pdom) = self.node.domain_state(pid)?
                {
                    allowed_uc_users.insert(pdom.genesis().founder);
                    allowed_uc_users.insert(pdom.current_owner());
                }
                // Stage offered controls in a pure dry-run BEFORE persisting any foreign
                // `UserControlRecordV1` to the WAL, admitting only users referenced by
                // cryptographically accepted `DomainControlRecordV1` transitions.
                let (accepted_dc_users, certified_prefix_ids) =
                    if peer_is_member_before || is_same_user_device {
                        self.node.preview_accepted_control_sync_users(
                            domain,
                            parent_domain,
                            &offered_user_controls,
                            &offered_domain_controls,
                        )?
                    } else {
                        (BTreeSet::new(), BTreeSet::new())
                    };
                allowed_uc_users.extend(accepted_dc_users);

                for uc in offered_user_controls {
                    if !allowed_uc_users.contains(&uc.user) {
                        continue;
                    }
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort sync intake of scoped peer user controls"
                    )]
                    let _ = self.node.apply_user_control(uc).await;
                }
                // Only accept domain controls belonging to `domain` or its parent anchor!
                let local_dev_opt = self.node.local_device().ok();
                let mut controls_applied = false;
                let mut secrets_updated = false;
                for dc in offered_domain_controls {
                    let dc_domain = dc.domain;
                    if dc_domain != domain && Some(dc_domain) != parent_domain {
                        continue;
                    }
                    if existing_dom.is_none()
                        && !is_same_user_device
                        && matches!(dc.op, DomainControlOp::Genesis { .. })
                    {
                        continue;
                    }
                    let dc_cid = dc.control_id();
                    let dc_seq = dc.seq;
                    let dc_epoch = dc.owner_epoch;
                    let dc_commit = dc.phase_secret_commit;
                    let dc_key_dist = dc.key_distribution.clone();
                    let dc_grant_op = match &dc.op {
                        DomainControlOp::GrantPhaseAccess {
                            target_phase,
                            recipient,
                            envelope,
                        } => Some((*target_phase, *recipient, envelope.clone())),
                        _ => None,
                    };
                    let replay_prefix = certified_prefix_ids.contains(&dc_cid);
                    if let Ok(head) = self
                        .node
                        .apply_domain_control_with_fabric_ops_mode(dc, Vec::new(), replay_prefix)
                        .await
                    {
                        controls_applied = true;
                        // Extract local `GrantPhaseAccess` / `Inline` phase secrets immediately on
                        // responder intake too so Owner-initiated pushes never lock out a member!
                        if dc_domain == domain
                            && let Some(ref local_dev) = local_dev_opt
                        {
                            if let Some((target_phase, recipient, envelope)) = dc_grant_op
                                && recipient == local_dev.device_ref()
                                && self
                                    .node
                                    .domain_phase_secret(domain, target_phase)?
                                    .is_none()
                            {
                                let expected_commit = self
                                    .node
                                    .domain_control_records(domain)?
                                    .into_iter()
                                    .find(|r| r.control_id() == target_phase)
                                    .and_then(|r| r.phase_secret_commit);
                                if let Ok(sec) = open_grant_phase_access_envelope(
                                    local_dev,
                                    domain,
                                    target_phase,
                                    &envelope,
                                    expected_commit,
                                ) && self
                                    .register_phase_secret_with_commit_propagation(
                                        domain,
                                        target_phase,
                                        sec,
                                    )
                                    .await?
                                {
                                    secrets_updated = true;
                                }
                            }
                            if let (Some(commit), Some(kdist)) = (dc_commit, dc_key_dist)
                                && self.node.domain_phase_secret(domain, head)?.is_none()
                                && let KeyDistributionPayloadV1::Inline { plan_root, shard } =
                                    *kdist
                                && let Ok(empty_proof) = KeyShardInclusionProofV1::new(Vec::new())
                            {
                                let expected_root = shard.merkle_leaf_digest().hash;
                                if let Ok(sec) = open_key_distribution_shard(
                                    local_dev,
                                    domain,
                                    dc_seq,
                                    dc_epoch,
                                    commit,
                                    plan_root,
                                    expected_root,
                                    &shard,
                                    &empty_proof,
                                ) && self
                                    .register_phase_secret_with_commit_propagation(
                                        domain, head, sec,
                                    )
                                    .await?
                                {
                                    secrets_updated = true;
                                }
                            }
                            if let Some(commit) = dc_commit
                                && self
                                    .propagate_known_phase_secret_for_commit(domain, head, commit)
                                    .await?
                            {
                                secrets_updated = true;
                            }
                        }
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                            domain: dc_domain,
                            head,
                        });
                    }
                }
                if controls_applied || secrets_updated {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort topic refresh/leave after peer sync control intake"
                    )]
                    let _ = self.refresh_or_leave_domain_topic(domain).await;
                }

                // Check peer's effective authorization in `domain` BEFORE acknowledging push_only OR
                // disclosing any local state!
                if self.node.effective_role(domain, peer.user)?.is_none() {
                    return Ok(PeerLinkResp::Unauthorized);
                }

                // Multi-page push-only intake returns an empty ack without disclosing ANY local state.
                if push_only {
                    return Ok(PeerLinkResp::SyncControls(Box::new(
                        SyncControlsResponsePayload {
                            user_controls: Vec::new(),
                            has_more_user_controls: false,
                            domain_controls: Vec::new(),
                            has_more_domain_controls: false,
                            remote_control_head: None,
                            shared_objects: ObjectScope::All,
                            remote_aoi_version: 0,
                            phase_secret_envelopes: Vec::new(),
                        },
                    )));
                }

                let (local_aoi_version, local_aoi) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).cloned())
                    .unwrap_or((0, ObjectScope::All));
                let shared_s = local_aoi.intersect(&remote_aoi);

                let dom_opt = self.node.domain_state(domain)?;
                let remote_control_head = dom_opt.as_ref().map(node_substrate::DomainState::head);
                let mut all_domain_controls = Vec::new();
                let mut parent_head_opt = None;
                if let Some(ref dom) = dom_opt {
                    if let Some(pid) = dom.genesis().parent_domain() {
                        parent_head_opt = self.node.domain_state(pid)?.map(|pd| pd.head());
                        if known_parent_head != parent_head_opt {
                            all_domain_controls.extend(self.node.domain_control_records(pid)?);
                        }
                    }
                    if known_domain_head != remote_control_head
                        || known_parent_head != parent_head_opt
                    {
                        all_domain_controls.extend(dom.control_records().cloned());
                    }
                }
                let d_off = usize::try_from(domain_control_offset)
                    .unwrap_or(all_domain_controls.len())
                    .min(all_domain_controls.len());
                let d_end = d_off
                    .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                    .min(all_domain_controls.len());
                let has_more_domain_controls = d_end < all_domain_controls.len();
                let domain_controls = all_domain_controls[d_off..d_end].to_vec();

                let all_user_controls = self.node.domain_member_user_controls(domain)?;
                let u_off = usize::try_from(user_control_offset)
                    .unwrap_or(all_user_controls.len())
                    .min(all_user_controls.len());
                let u_end = u_off
                    .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                    .min(all_user_controls.len());
                let has_more_user_controls = u_end < all_user_controls.len();
                let user_controls = all_user_controls[u_off..u_end].to_vec();

                let can_serve_key_dist = self
                    .responder_can_serve_head_key_dist(domain, dom_opt.as_ref())
                    .await?;
                let phase_secret_envelopes = if domain_control_offset == 0 && !can_serve_key_dist {
                    if let Some(head) = remote_control_head {
                        self.seal_authorized_phase_secrets(domain, peer, [head])?
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };

                Ok(PeerLinkResp::SyncControls(Box::new(
                    SyncControlsResponsePayload {
                        user_controls,
                        has_more_user_controls,
                        domain_controls,
                        has_more_domain_controls,
                        remote_control_head,
                        shared_objects: shared_s,
                        remote_aoi_version: local_aoi_version,
                        phase_secret_envelopes,
                    },
                )))
            }
            PeerLinkReq::Reconcile {
                domain,
                aoi: remote_aoi,
                message,
            } => {
                let local_aoi = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).map(|(_, a)| a.clone()))
                    .unwrap_or(ObjectScope::All);
                let shared_s = local_aoi.intersect(&remote_aoi);

                let needs_rebuild = match cached_reconcile.as_ref() {
                    Some((d, s, _)) => *d != domain || *s != shared_s,
                    None => true,
                };
                if needs_rebuild {
                    let ids = self
                        .node
                        .domain_record_ids_in_scope_async(domain, shared_s.as_subset())
                        .await?;
                    let idx = ReconcileIndex::from_ids(ids.into_iter().collect());
                    *cached_reconcile = Some((domain, shared_s, idx));
                }
                let Some((_, _, idx)) = cached_reconcile.as_ref() else {
                    return Err(FabricError::Transport("reconcile index missing".into()));
                };
                let mut step = reconcile_step(idx, &message).map_err(KernelError::from)?;
                step.need_from_peer
                    .truncate(crate::wire::MAX_RECONCILE_RESP_IDS);
                step.have_for_peer
                    .truncate(crate::wire::MAX_RECONCILE_RESP_IDS);
                Ok(PeerLinkResp::Reconcile {
                    message: step.response,
                    request_ids: step.need_from_peer,
                    offer_ids: step.have_for_peer,
                })
            }
            PeerLinkReq::PushRecords { domain, records } => {
                let (admitted, _) = self.admit_synced_records_topo(domain, records).await?;
                Ok(PeerLinkResp::PushRecordsAck { admitted })
            }
            PeerLinkReq::FetchRecords {
                domain,
                aoi: remote_aoi,
                record_ids,
            } => {
                let local_aoi = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).map(|(_, a)| a.clone()))
                    .unwrap_or(ObjectScope::All);
                let shared_s = local_aoi.intersect(&remote_aoi);
                let mut records = Vec::new();
                let mut packed_bytes = 0usize;
                let mut seen = BTreeSet::new();
                let mut phases = Vec::new();
                for rid in record_ids {
                    if !seen.insert(rid) {
                        continue;
                    }
                    if let Some((rec, _, _, _)) = self.node.get_record_async(domain, rid).await? {
                        if !shared_s.contains(&rec.context.object) {
                            continue;
                        }
                        let est = rec.ciphertext.ciphertext().len().saturating_add(512);
                        if !records.is_empty()
                            && packed_bytes.saturating_add(est) > MAX_SYNC_RECORDS_BYTES
                        {
                            break;
                        }
                        packed_bytes = packed_bytes.saturating_add(est);
                        phases.push(rec.context.policy_phase);
                        records.push(rec);
                    }
                }
                let phase_secret_envelopes =
                    self.seal_authorized_phase_secrets(domain, peer, phases)?;
                Ok(PeerLinkResp::FetchRecords {
                    records,
                    phase_secret_envelopes,
                })
            }
            PeerLinkReq::FinalizeSync {
                domain,
                aoi: remote_aoi,
            } => {
                let (local_aoi_version, local_aoi) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).cloned())
                    .unwrap_or((0, ObjectScope::All));
                let shared_s = local_aoi.intersect(&remote_aoi);
                let (shared_scope_hash, shared_scope_root) =
                    self.compute_scoped_root(domain, &shared_s).await?;
                let (_, peer_aoi_digest) = self.compute_scoped_root(domain, &local_aoi).await?;

                // Collect LIVE blob closure (including Merkle B-tree branches) in shared_s and
                // register per-(peer, domain) RetentionPin BEFORE signing FullClosureWithBlobs!
                let (all_blobs_present, shared_chunks) = self
                    .collect_blobs_for_domain(domain, shared_s.as_subset())
                    .await?;
                let dev = self.node.local_device()?;
                let sync_pin_id = derive_sync_pin_id(peer, domain);
                let durable_ack = if self.caps.storage_class == StorageClass::Ephemeral {
                    None
                } else if all_blobs_present {
                    if !shared_chunks.is_empty() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort release of superseded per-peer sync retention pin"
                        )]
                        let _ = self
                            .node
                            .release_retention_pin(sync_pin_id, Vec::new())
                            .await;
                        match self
                            .node
                            .pin_retention(
                                RetentionPinRequest {
                                    pin_id: sync_pin_id,
                                    protected_chunks: shared_chunks,
                                    ttl_ms: DEFAULT_SYNC_PIN_TTL_MS,
                                },
                                Vec::new(),
                            )
                            .await
                        {
                            Ok(receipt) => NonZeroU64::new(receipt.remaining_ttl_ms).map(|ttl| {
                                DurableAckV1::sign(
                                    &dev,
                                    AckScope::Domain {
                                        domain,
                                        coverage: AckCoverageKind::FullClosureWithBlobs,
                                    },
                                    shared_scope_root,
                                    ttl,
                                )
                            }),
                            Err(_) => Some(DurableAckV1::sign(
                                &dev,
                                AckScope::Domain {
                                    domain,
                                    coverage: AckCoverageKind::RecordsOnly,
                                },
                                shared_scope_root,
                                DEFAULT_SYNC_PIN_TTL_MS,
                            )),
                        }
                    } else {
                        Some(DurableAckV1::sign(
                            &dev,
                            AckScope::Domain {
                                domain,
                                coverage: AckCoverageKind::FullClosureWithBlobs,
                            },
                            shared_scope_root,
                            DEFAULT_SYNC_PIN_TTL_MS,
                        ))
                    }
                } else {
                    Some(DurableAckV1::sign(
                        &dev,
                        AckScope::Domain {
                            domain,
                            coverage: AckCoverageKind::RecordsOnly,
                        },
                        shared_scope_root,
                        DEFAULT_SYNC_PIN_TTL_MS,
                    ))
                };

                let dom_state = self.node.domain_state(domain)?;
                let remote_control_head = dom_state.as_ref().map(|d| d.head());
                let can_serve_key_dist = self
                    .responder_can_serve_head_key_dist(domain, dom_state.as_ref())
                    .await?;
                let phase_secret_envelopes = if !can_serve_key_dist {
                    if let Some(head) = remote_control_head {
                        self.seal_authorized_phase_secrets(domain, peer, [head])?
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };

                Ok(PeerLinkResp::FinalizeSync(Box::new(
                    FinalizeSyncResponsePayload {
                        remote_control_head,
                        shared_scope_hash,
                        shared_scope_root,
                        shared_objects: shared_s,
                        peer_aoi_digest,
                        remote_aoi_version: local_aoi_version,
                        durable_ack,
                        phase_secret_envelopes,
                    },
                )))
            }
            PeerLinkReq::FetchChunks { domain, chunk_ids } => {
                // Deduplicate chunk_ids and cap packed response size strictly under the 8 MiB stream frame limit!
                let mut chunks = Vec::new();
                let mut seen = BTreeSet::new();
                let mut total_bytes = 0usize;
                for id in chunk_ids {
                    if !seen.insert(id) {
                        continue;
                    }
                    if self.node.domain_owns_blob_chunk_async(domain, id).await?
                        && let Some(raw) = self.node.get_raw_blob_chunk(id).await?
                    {
                        let next_bytes = total_bytes.saturating_add(raw.len()).saturating_add(64);
                        if !chunks.is_empty() && next_bytes > MAX_FETCH_CHUNKS_RESP_BYTES {
                            break;
                        }
                        total_bytes = next_bytes;
                        chunks.push((id, raw.to_vec()));
                    }
                }
                Ok(PeerLinkResp::FetchChunks { chunks })
            }
            PeerLinkReq::DropPut {
                parent_domain,
                bucket,
                envelope,
                ttl_ms,
            } => {
                self.handle_drop_put_request(peer, parent_domain, bucket, *envelope, ttl_ms)
                    .await
            }
            PeerLinkReq::DropSubscribe { .. } => Ok(PeerLinkResp::DropRejected),
            PeerLinkReq::FetchKeyShard {
                domain,
                phase,
                user,
            } => {
                // Active membership is already enforced by `req.member_gated_domain()`; enforce
                // strict self-only scope so no member can enumerate or fetch another user's shard.
                if peer.user != user {
                    return Ok(PeerLinkResp::Unauthorized);
                }
                match self
                    .node
                    .find_key_shard_for_user(domain, phase, user)
                    .await?
                {
                    Some((shard, proof)) => Ok(PeerLinkResp::KeyShard {
                        shard: Box::new(shard),
                        proof: Box::new(proof),
                    }),
                    None => Ok(PeerLinkResp::KeyShardNotFound),
                }
            }
        }
    }

    async fn collect_blobs_for_domain(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<(bool, BTreeSet<BlobChunkId>), FabricError> {
        let missing = self
            .node
            .missing_blob_chunks_for_domain(domain, scope_objects)
            .await?;
        let Some(closure) = self
            .node
            .domain_live_blob_closure_async(domain, scope_objects)
            .await?
        else {
            return Ok((false, BTreeSet::new()));
        };
        Ok((missing.is_empty(), closure))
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

        // Bidirectional Ed25519 PeerLink handshake bound to authenticated transport endpoints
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
        let server_auth =
            HandshakeAuth::from_canonical_bytes(&server_auth_bytes).map_err(KernelError::from)?;
        let (verified, client_sig) = self
            .node
            .finish_initiator_handshake(initiator, &server_auth)?;
        let peer_caps =
            PeerCaps::from_canonical_bytes(verified.peer_meta()).map_err(KernelError::from)?;
        stream
            .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        Ok((
            VerifiedFabricPeerLink::new(verified.peer(), peer_caps),
            stream,
        ))
    }

    pub(crate) async fn send_peer_request_verified(
        &self,
        peer: EndpointId,
        req: PeerLinkReq,
    ) -> Result<(VerifiedFabricPeerLink, PeerLinkResp), FabricError> {
        let (verified, stream) = self.open_authenticated_peer_stream(peer).await?;
        // Send request & receive response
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

    async fn send_peer_request(
        &self,
        peer: EndpointId,
        req: PeerLinkReq,
    ) -> Result<PeerLinkResp, FabricError> {
        let (_, resp) = self.send_peer_request_verified(peer, req).await?;
        Ok(resp)
    }

    async fn stream_rpc(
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

    /// Non-blocking O(1) incremental device admission: seals `target_phase`'s `PhaseSecret`
    /// directly to a newly added active device of an existing member via `GrantPhaseAccess`,
    /// without rotating or invalidating the Space's existing sharded key distribution tree.
    pub async fn grant_phase_access_to_device(
        &self,
        domain: AccessDomainId,
        target_phase: DomainControlId,
        recipient: DeviceRef,
    ) -> Result<DomainControlId, FabricError> {
        let Some(recipient_hpke) = self.node.active_device_hpke_key(recipient)? else {
            return Err(FabricError::Node(NodeError::Kernel(
                KernelError::DeviceRetired,
            )));
        };
        let Some(secret) = self.node.domain_phase_secret(domain, target_phase)? else {
            return Err(FabricError::Node(NodeError::Kernel(
                KernelError::MissingPhaseSecret,
            )));
        };
        let mut eph_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *eph_seed);
        let envelope = seal_grant_phase_access_envelope(
            domain,
            target_phase,
            recipient,
            &recipient_hpke,
            &secret,
            *eph_seed,
        )?;
        self.apply_domain_control(
            domain,
            DomainControlOp::GrantPhaseAccess {
                target_phase,
                recipient,
                envelope,
            },
        )
        .await
    }

    /// Executes an authenticated streaming Sync over ONE `PeerLink` stream:
    /// 1. Paginated `SyncControls` (no 2,048 control ceiling) + HPKE phase secret exchange,
    /// 2. Multi-round Negentropy / RBSR `Reconcile` over `(hot + cold)` record IDs (no 4,096 cap),
    /// 3. Exact-delta `PushRecords` / `FetchRecords` admitted via Group Commit,
    /// 4. Recursive Merkle B-tree blob backfill + `FinalizeSync` honest `DurableAckV1`.
    pub async fn sync_with_peer(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
    ) -> Result<(), FabricError> {
        // D1: Authenticate the remote peer FIRST and verify membership BEFORE disclosing any
        // domain control records, member lists, or ciphertext records!
        let (verified, stream) = self.open_authenticated_peer_stream(peer).await?;
        if self.node.domain_state(domain)?.is_some()
            && self
                .node
                .effective_role(domain, verified.peer().user)?
                .is_none()
        {
            stream.close().await;
            return Err(FabricError::Unauthorized);
        }

        let (local_aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, ObjectScope::All));

        // ---- Phase 1: Paginated Control & Member UserControl Sync ----
        let mut all_local_domain_controls = Vec::new();
        let mut expected_parent_domain = None;
        let mut known_domain_head = None;
        let mut known_parent_head = None;
        if let Some(dom) = self.node.domain_state(domain)? {
            known_domain_head = Some(dom.head());
            expected_parent_domain = dom.genesis().parent_domain();
            if let Some(pid) = expected_parent_domain {
                known_parent_head = self.node.domain_state(pid)?.map(|pd| pd.head());
                all_local_domain_controls.extend(self.node.domain_control_records(pid)?);
            }
            all_local_domain_controls.extend(dom.control_records().cloned());
        }
        let all_local_user_controls = self.node.domain_member_user_controls(domain)?;

        // If local controls exceed one page, push ALL leading UserControl pages FIRST (so the
        // responder has every author UCR before seeing any dependent DomainControl!), then leading
        // DomainControl pages, aborting immediately on `Unauthorized`!
        let mut u_push_off = 0usize;
        while all_local_user_controls.len().saturating_sub(u_push_off) > MAX_SYNC_CONTROL_PAGE_ITEMS
        {
            let u_end = u_push_off
                .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                .min(all_local_user_controls.len());
            let push_req = PeerLinkReq::SyncControls {
                domain,
                aoi: local_aoi.clone(),
                known_domain_head,
                known_parent_head,
                domain_control_offset: 0,
                user_control_offset: 0,
                push_only: true,
                offered_domain_controls: Vec::new(),
                offered_user_controls: all_local_user_controls[u_push_off..u_end].to_vec(),
            };
            let push_resp = self.stream_rpc(stream.as_ref(), &push_req).await?;
            if !matches!(push_resp, PeerLinkResp::SyncControls(_)) {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            }
            u_push_off = u_end;
        }
        let mut d_push_off = 0usize;
        while all_local_domain_controls.len().saturating_sub(d_push_off)
            > MAX_SYNC_CONTROL_PAGE_ITEMS
        {
            let d_end = d_push_off
                .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                .min(all_local_domain_controls.len());
            let (offered_uc, next_u_off) = if u_push_off < all_local_user_controls.len() {
                (
                    all_local_user_controls[u_push_off..].to_vec(),
                    all_local_user_controls.len(),
                )
            } else {
                (Vec::new(), u_push_off)
            };
            let push_req = PeerLinkReq::SyncControls {
                domain,
                aoi: local_aoi.clone(),
                known_domain_head,
                known_parent_head,
                domain_control_offset: 0,
                user_control_offset: 0,
                push_only: true,
                offered_domain_controls: all_local_domain_controls[d_push_off..d_end].to_vec(),
                offered_user_controls: offered_uc,
            };
            let push_resp = self.stream_rpc(stream.as_ref(), &push_req).await?;
            if !matches!(push_resp, PeerLinkResp::SyncControls(_)) {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            }
            d_push_off = d_end;
            u_push_off = next_u_off;
        }

        // Pull ALL paginated UserControls and DomainControls first, applying UCRs as pages arrive
        // and staging DCs until ALL UCR pages have completed so >256-member domains never drop
        // page-0 DCs whose author UCR lives on page 1+!
        let mut d_pull_off = 0u64;
        let mut u_pull_off = 0u64;
        let mut first_pull = true;
        let mut controls_applied = false;
        let mut secrets_updated = false;
        let mut negotiated_shared_objects = local_aoi.clone();
        let mut staged_user_controls: Vec<node_substrate::UserControlRecordV1> = Vec::new();
        let mut staged_domain_controls: Vec<DomainControlRecordV1> = Vec::new();
        let mut staged_phase_envelopes: Vec<(DomainControlId, node_substrate::HpkeBox)> =
            Vec::new();
        for _page in 0..MAX_CONTROL_SYNC_PAGES {
            let (offered_dc, offered_uc) = if first_pull {
                first_pull = false;
                (
                    all_local_domain_controls[d_push_off..].to_vec(),
                    all_local_user_controls[u_push_off..].to_vec(),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            let req = PeerLinkReq::SyncControls {
                domain,
                aoi: local_aoi.clone(),
                known_domain_head,
                known_parent_head,
                domain_control_offset: d_pull_off,
                user_control_offset: u_pull_off,
                push_only: false,
                offered_domain_controls: offered_dc,
                offered_user_controls: offered_uc,
            };
            let resp = self.stream_rpc(stream.as_ref(), &req).await?;
            let PeerLinkResp::SyncControls(ctrl_payload) = resp else {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            };
            let SyncControlsResponsePayload {
                user_controls,
                has_more_user_controls,
                domain_controls,
                has_more_domain_controls,
                remote_control_head: _,
                shared_objects,
                remote_aoi_version: _,
                phase_secret_envelopes,
            } = *ctrl_payload;

            negotiated_shared_objects = shared_objects;
            let pulled_u = user_controls.len() as u64;
            let pulled_d = domain_controls.len() as u64;

            staged_user_controls.extend(user_controls);
            staged_domain_controls.extend(domain_controls);
            staged_phase_envelopes.extend(phase_secret_envelopes);

            d_pull_off = d_pull_off.saturating_add(pulled_d);
            u_pull_off = u_pull_off.saturating_add(pulled_u);
            if !has_more_domain_controls && !has_more_user_controls {
                break;
            }
            if pulled_d == 0 && pulled_u == 0 {
                stream.close().await;
                return Err(FabricError::Transport(
                    "control sync stalled with has_more=true and empty page".into(),
                ));
            }
            if _page + 1 >= MAX_CONTROL_SYNC_PAGES {
                stream.close().await;
                return Err(FabricError::Transport(
                    "control sync exceeded maximum page budget".into(),
                ));
            }
        }

        // Filter staged UserControls through a pure dry-run BEFORE persisting so a peer cannot
        // inject arbitrary synthetic UserControl chains unrelated to `domain` or accepted DCs.
        let mut allowed_pull_users: BTreeSet<UserId> = BTreeSet::new();
        allowed_pull_users.insert(verified.peer().user);
        if let Some(dom) = self.node.domain_state(domain)? {
            allowed_pull_users.insert(dom.genesis().founder);
            allowed_pull_users.insert(dom.current_owner());
            for &u in dom.members().keys() {
                allowed_pull_users.insert(u);
            }
        }
        if let Some(pid) = expected_parent_domain
            && let Some(pdom) = self.node.domain_state(pid)?
        {
            allowed_pull_users.insert(pdom.genesis().founder);
            allowed_pull_users.insert(pdom.current_owner());
        }
        let (accepted_dc_users, certified_prefix_ids) =
            self.node.preview_accepted_control_sync_users(
                domain,
                expected_parent_domain,
                &staged_user_controls,
                &staged_domain_controls,
            )?;
        allowed_pull_users.extend(accepted_dc_users);
        for uc in staged_user_controls {
            if !allowed_pull_users.contains(&uc.user) {
                continue;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort intake of verified domain-relevant user controls"
            )]
            let _ = self.node.apply_user_control(uc).await;
        }

        // Apply all staged DomainControls now that scoped UserControls have been ingested.
        let mut external_key_fetches: Vec<(
            DomainControlId,
            u64,
            u64,
            ContentHash,
            ContentHash,
            ContentHash,
        )> = Vec::new();
        let local_dev_opt = self.node.local_device().ok();
        for dc in staged_domain_controls {
            let dc_domain = dc.domain;
            if dc_domain != domain && Some(dc_domain) != expected_parent_domain {
                continue;
            }
            let dc_cid = dc.control_id();
            let dc_seq = dc.seq;
            let dc_epoch = dc.owner_epoch;
            let dc_commit = dc.phase_secret_commit;
            let dc_key_dist = dc.key_distribution.clone();
            let dc_grant_op = match &dc.op {
                DomainControlOp::GrantPhaseAccess {
                    target_phase,
                    recipient,
                    envelope,
                } => Some((*target_phase, *recipient, envelope.clone())),
                _ => None,
            };
            let replay_prefix = certified_prefix_ids.contains(&dc_cid);
            if let Ok(head) = self
                .node
                .apply_domain_control_with_fabric_ops_mode(dc, Vec::new(), replay_prefix)
                .await
            {
                controls_applied = true;
                if expected_parent_domain.is_none() && dc_domain == domain {
                    expected_parent_domain = self
                        .node
                        .domain_state(domain)?
                        .and_then(|d| d.genesis().parent_domain());
                }
                // Open non-blocking GrantPhaseAccess or Inline sharded HPKE envelopes locally,
                // or queue on-demand O(1) FetchKeyShard for External sharded Merkle trees.
                if dc_domain == domain
                    && let Some(ref local_dev) = local_dev_opt
                {
                    if let Some((target_phase, recipient, envelope)) = dc_grant_op
                        && recipient == local_dev.device_ref()
                        && self
                            .node
                            .domain_phase_secret(domain, target_phase)?
                            .is_none()
                    {
                        let expected_commit = self
                            .node
                            .domain_control_records(domain)?
                            .into_iter()
                            .find(|r| r.control_id() == target_phase)
                            .and_then(|r| r.phase_secret_commit);
                        if let Ok(sec) = open_grant_phase_access_envelope(
                            local_dev,
                            domain,
                            target_phase,
                            &envelope,
                            expected_commit,
                        ) && self
                            .register_phase_secret_with_commit_propagation(
                                domain,
                                target_phase,
                                sec,
                            )
                            .await?
                        {
                            secrets_updated = true;
                        }
                    }
                    if let (Some(commit), Some(kdist)) = (dc_commit, dc_key_dist)
                        && self.node.domain_phase_secret(domain, head)?.is_none()
                    {
                        match *kdist {
                            KeyDistributionPayloadV1::Inline { plan_root, shard } => {
                                let empty_proof = KeyShardInclusionProofV1::new(Vec::new())
                                    .map_err(KernelError::from)?;
                                let expected_root = shard.merkle_leaf_digest().hash;
                                if let Ok(sec) = open_key_distribution_shard(
                                    local_dev,
                                    domain,
                                    dc_seq,
                                    dc_epoch,
                                    commit,
                                    plan_root,
                                    expected_root,
                                    &shard,
                                    &empty_proof,
                                ) && self
                                    .register_phase_secret_with_commit_propagation(
                                        domain, head, sec,
                                    )
                                    .await?
                                {
                                    secrets_updated = true;
                                }
                            }
                            KeyDistributionPayloadV1::External {
                                plan_root,
                                shards_root,
                                ..
                            } => {
                                external_key_fetches.push((
                                    head,
                                    dc_seq,
                                    dc_epoch,
                                    commit,
                                    plan_root,
                                    shards_root,
                                ));
                            }
                        }
                    }
                    if let Some(commit) = dc_commit
                        && self
                            .propagate_known_phase_secret_for_commit(domain, head, commit)
                            .await?
                    {
                        secrets_updated = true;
                    }
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                    domain: dc_domain,
                    head,
                });
            }
        }
        // Fetch ONLY our own 64-recipient shard (+ 16-ary Merkle inclusion proof) for any
        // External key distribution whose phase secret is not yet registered locally!
        if let Some(ref local_dev) = local_dev_opt {
            for (phase_id, dc_seq, dc_epoch, commit, plan_root, shards_root) in external_key_fetches
            {
                if self.node.domain_phase_secret(domain, phase_id)?.is_some() {
                    continue;
                }
                let shard_req = PeerLinkReq::FetchKeyShard {
                    domain,
                    phase: phase_id,
                    user: local_dev.user_id(),
                };
                if let Ok(PeerLinkResp::KeyShard { shard, proof }) =
                    self.stream_rpc(stream.as_ref(), &shard_req).await
                    && let Ok(sec) = open_key_distribution_shard(
                        local_dev,
                        domain,
                        dc_seq,
                        dc_epoch,
                        commit,
                        plan_root,
                        shards_root,
                        &shard,
                        &proof,
                    )
                    && self
                        .register_phase_secret_with_commit_propagation(domain, phase_id, sec)
                        .await?
                {
                    secrets_updated = true;
                }
            }
        }
        if self
            .open_and_register_phase_secrets(domain, staged_phase_envelopes)
            .await?
        {
            secrets_updated = true;
        }
        // Catch-up scan over ALL local domain control records whose phase secret is still missing
        // (handles Owner-initiated pushes where responder applied `dc` earlier and `known_domain_head`
        // already matched `remote_control_head` on this pull).
        if let Ok(local_dev) = self.node.local_device() {
            let local_dcs = self.node.domain_control_records(domain)?;
            for dc in &local_dcs {
                let phase_id = dc.control_id();
                if let DomainControlOp::GrantPhaseAccess {
                    target_phase,
                    recipient,
                    envelope,
                } = &dc.op
                    && *recipient == local_dev.device_ref()
                    && self
                        .node
                        .domain_phase_secret(domain, *target_phase)?
                        .is_none()
                {
                    let expected_commit = local_dcs
                        .iter()
                        .find(|r| r.control_id() == *target_phase)
                        .and_then(|r| r.phase_secret_commit);
                    if let Ok(sec) = open_grant_phase_access_envelope(
                        &local_dev,
                        domain,
                        *target_phase,
                        envelope,
                        expected_commit,
                    ) && self
                        .register_phase_secret_with_commit_propagation(domain, *target_phase, sec)
                        .await?
                    {
                        secrets_updated = true;
                    }
                }
                if let (Some(commit), Some(kdist)) =
                    (dc.phase_secret_commit, dc.key_distribution.as_deref())
                    && self.node.domain_phase_secret(domain, phase_id)?.is_none()
                {
                    match kdist {
                        KeyDistributionPayloadV1::Inline { plan_root, shard } => {
                            if let Ok(empty_proof) = KeyShardInclusionProofV1::new(Vec::new()) {
                                let expected_root = shard.merkle_leaf_digest().hash;
                                if let Ok(sec) = open_key_distribution_shard(
                                    &local_dev,
                                    domain,
                                    dc.seq,
                                    dc.owner_epoch,
                                    commit,
                                    *plan_root,
                                    expected_root,
                                    shard,
                                    &empty_proof,
                                ) && self
                                    .register_phase_secret_with_commit_propagation(
                                        domain, phase_id, sec,
                                    )
                                    .await?
                                {
                                    secrets_updated = true;
                                }
                            }
                        }
                        KeyDistributionPayloadV1::External {
                            plan_root,
                            shards_root,
                            ..
                        } => {
                            let shard_req = PeerLinkReq::FetchKeyShard {
                                domain,
                                phase: phase_id,
                                user: local_dev.user_id(),
                            };
                            if let Ok(PeerLinkResp::KeyShard { shard, proof }) =
                                self.stream_rpc(stream.as_ref(), &shard_req).await
                                && let Ok(sec) = open_key_distribution_shard(
                                    &local_dev,
                                    domain,
                                    dc.seq,
                                    dc.owner_epoch,
                                    commit,
                                    *plan_root,
                                    *shards_root,
                                    &shard,
                                    &proof,
                                )
                                && self
                                    .register_phase_secret_with_commit_propagation(
                                        domain, phase_id, sec,
                                    )
                                    .await?
                            {
                                secrets_updated = true;
                            }
                        }
                    }
                }
                if let Some(commit) = dc.phase_secret_commit
                    && self
                        .propagate_known_phase_secret_for_commit(domain, phase_id, commit)
                        .await?
                {
                    secrets_updated = true;
                }
            }
        }
        if controls_applied || secrets_updated {
            self.refresh_or_leave_domain_topic(domain).await?;
        }
        if controls_applied {
            self.prune_evicted_obligations(domain).await?;
        }

        // Validate responder's shared_objects is a subset of local_aoi before scoping RBSR.
        let rbsr_scope = if negotiated_shared_objects.is_subset_of(&local_aoi) {
            negotiated_shared_objects.clone()
        } else {
            local_aoi.clone()
        };

        // ---- Phase 2: Multi-Round Negentropy / RBSR Record Set Reconciliation ----
        let local_ids = self
            .node
            .domain_record_ids_in_scope_async(domain, rbsr_scope.as_subset())
            .await?;
        let local_index = ReconcileIndex::from_ids(local_ids.into_iter().collect());
        let mut outgoing_msg = Some(local_index.initial_message());
        let mut to_push: BTreeSet<RecordId> = BTreeSet::new();
        let mut to_fetch: BTreeSet<RecordId> = BTreeSet::new();

        for _round in 0..MAX_RBSR_ROUNDS {
            let Some(msg) = outgoing_msg.take() else {
                break;
            };
            let req = PeerLinkReq::Reconcile {
                domain,
                aoi: rbsr_scope.clone(),
                message: msg,
            };
            let resp = self.stream_rpc(stream.as_ref(), &req).await?;
            let PeerLinkResp::Reconcile {
                message: remote_msg,
                request_ids,
                offer_ids,
            } = resp
            else {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            };
            to_push.extend(request_ids);
            to_fetch.extend(offer_ids);

            if let Some(rm) = remote_msg {
                let step = reconcile_step(&local_index, &rm).map_err(KernelError::from)?;
                to_fetch.extend(step.need_from_peer);
                to_push.extend(step.have_for_peer);
                outgoing_msg = step.response;
            } else {
                break;
            }
        }
        if outgoing_msg.is_some() {
            stream.close().await;
            return Err(FabricError::Transport(
                "reconcile failed to converge within round limit".into(),
            ));
        }

        // ---- Phase 3A: Push exact missing records to responder (bounded topological batches) ----
        if !to_push.is_empty() {
            let mut push_recs = Vec::new();
            for rid in to_push {
                if let Some((rec, _, _, _)) = self.node.get_record_async(domain, rid).await?
                    && rbsr_scope.contains(&rec.context.object)
                {
                    push_recs.push(rec);
                }
            }
            push_recs = topo_sort_records(push_recs);
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            for rec in push_recs {
                let est = rec.ciphertext.ciphertext().len().saturating_add(512);
                if !batch.is_empty()
                    && (batch.len() >= MAX_SYNC_RECORDS_PER_ROUND
                        || batch_bytes.saturating_add(est) > MAX_SYNC_RECORDS_BYTES)
                {
                    let req = PeerLinkReq::PushRecords {
                        domain,
                        records: std::mem::take(&mut batch),
                    };
                    let resp = self.stream_rpc(stream.as_ref(), &req).await?;
                    if !matches!(resp, PeerLinkResp::PushRecordsAck { .. }) {
                        stream.close().await;
                        return Err(FabricError::Unauthorized);
                    }
                    batch_bytes = 0;
                }
                batch_bytes = batch_bytes.saturating_add(est);
                batch.push(rec);
            }
            if !batch.is_empty() {
                let req = PeerLinkReq::PushRecords {
                    domain,
                    records: batch,
                };
                let resp = self.stream_rpc(stream.as_ref(), &req).await?;
                if !matches!(resp, PeerLinkResp::PushRecordsAck { .. }) {
                    stream.close().await;
                    return Err(FabricError::Unauthorized);
                }
            }
        }

        // ---- Phase 3B: Fetch exact missing records from responder + cross-batch topo admission ----
        const MAX_FETCH_RECORDS_ROUNDS: usize = 256;
        let mut fetch_remaining: Vec<RecordId> = to_fetch.into_iter().collect();
        let mut deferred_pending: Vec<SignedRecordV1> = Vec::new();
        let mut fetch_rounds: usize = 0;
        while !fetch_remaining.is_empty() {
            if fetch_rounds >= MAX_FETCH_RECORDS_ROUNDS {
                stream.close().await;
                return Err(FabricError::Transport(
                    "fetch_records exceeded maximum round limit".into(),
                ));
            }
            fetch_rounds = fetch_rounds.saturating_add(1);
            let take = fetch_remaining.len().min(MAX_SYNC_RECORDS_PER_ROUND);
            let req_ids: Vec<RecordId> = fetch_remaining.drain(..take).collect();
            let requested_set: BTreeSet<RecordId> = req_ids.iter().copied().collect();
            let req = PeerLinkReq::FetchRecords {
                domain,
                aoi: rbsr_scope.clone(),
                record_ids: req_ids,
            };
            let resp = self.stream_rpc(stream.as_ref(), &req).await?;
            let PeerLinkResp::FetchRecords {
                records,
                phase_secret_envelopes,
            } = resp
            else {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            };
            if self
                .open_and_register_phase_secrets(domain, phase_secret_envelopes)
                .await?
            {
                self.refresh_or_leave_domain_topic(domain).await?;
            }
            let mut received_ids: BTreeSet<RecordId> = BTreeSet::new();
            let mut batch_to_admit = std::mem::take(&mut deferred_pending);
            for rec in records {
                let rid = rec.record_id();
                if requested_set.contains(&rid) && rec.context.domain == domain {
                    received_ids.insert(rid);
                    batch_to_admit.push(rec);
                }
            }
            // If responder truncated by byte budget and returned a strict non-empty subset, re-queue remainder.
            if !received_ids.is_empty() && received_ids.len() < requested_set.len() {
                for rid in requested_set {
                    if !received_ids.contains(&rid) {
                        fetch_remaining.push(rid);
                    }
                }
            }
            if !batch_to_admit.is_empty() {
                let (_, still_pending) = self
                    .admit_synced_records_topo(domain, batch_to_admit)
                    .await?;
                deferred_pending = still_pending;
            }
        }
        if !deferred_pending.is_empty() {
            let _ = self
                .admit_synced_records_topo(domain, deferred_pending)
                .await?;
        }

        // ---- Phase 4: Recursive Merkle B-tree Blob Closure + FinalizeSync DurableAckV1 ----
        let blob_scope = rbsr_scope.as_subset();
        self.fetch_blob_closure_from_peer(peer, domain, blob_scope)
            .await?;

        let fin_resp = self
            .stream_rpc(
                stream.as_ref(),
                &PeerLinkReq::FinalizeSync {
                    domain,
                    aoi: local_aoi.clone(),
                },
            )
            .await?;
        stream.close().await;
        let PeerLinkResp::FinalizeSync(fin_payload) = fin_resp else {
            return Err(FabricError::Unauthorized);
        };
        let FinalizeSyncResponsePayload {
            remote_control_head,
            shared_scope_hash,
            shared_scope_root,
            shared_objects,
            peer_aoi_digest,
            remote_aoi_version,
            durable_ack,
            phase_secret_envelopes,
        } = *fin_payload;
        if self
            .open_and_register_phase_secrets(domain, phase_secret_envelopes)
            .await?
        {
            self.refresh_or_leave_domain_topic(domain).await?;
        }

        let shared_subset_valid = shared_objects.is_subset_of(&local_aoi);
        let (_, local_shared_root_after) =
            self.compute_scoped_root(domain, &shared_objects).await?;
        let converged_in_shared =
            shared_subset_valid && local_shared_root_after == shared_scope_root;
        let verified_ack = durable_ack.and_then(DurableAckV1::into_verified);

        // Check DurableAckV1 honesty (Persist-Before-Commit!):
        // Ephemeral peers, unconverged roots, out-of-scope objects, or RecordsOnly acks NEVER
        // discharge durable / FullClosureWithBlobs obligations.
        let mut staged_satisfied_ids = Vec::new();
        let mut satisfied_ops = Vec::new();
        if let Ok(mut st) = self.state.lock() {
            if converged_in_shared
                && verified.caps().storage_class != StorageClass::Ephemeral
                && let Some(ref ack) = verified_ack
                && ack.ack_node() == verified.peer()
                && ack.frontier_root() == shared_scope_root
                && let AckScope::Domain {
                    domain: ack_domain,
                    coverage,
                } = ack.scope()
                && ack_domain == domain
            {
                for obl in st.obligations.values() {
                    if obl.domain != domain || obl.satisfied {
                        continue;
                    }
                    if !shared_objects.contains(&obl.object) {
                        continue;
                    }
                    let coverage_ok =
                        !obl.requires_blobs() || coverage == AckCoverageKind::FullClosureWithBlobs;
                    if coverage_ok {
                        let mut updated = obl.clone();
                        updated.satisfied = true;
                        staged_satisfied_ids.push(updated.record_id);
                        satisfied_ops.push(FabricKvOp::Put {
                            bucket: FabricBucket::Obligations as u8,
                            key: updated.record_id.as_bytes().to_vec(),
                            value: Bytes::from(updated.to_canonical_bytes()),
                        });
                    }
                }
            }

            if let Some(remote_head) = remote_control_head
                && converged_in_shared
            {
                st.converged_shared.insert(
                    (peer, domain),
                    ConvergedSharedCache {
                        shared_scope_hash,
                        shared_objects: shared_objects.clone(),
                        peer_control_head: remote_head,
                        peer_aoi_version: remote_aoi_version,
                        local_aoi_version,
                        peer_digest: peer_aoi_digest,
                        converged_shared_root: local_shared_root_after,
                    },
                );
            }
        }
        // Persist-Before-Commit: write satisfied SyncObligations to FabricKv BEFORE marking in-memory state!
        if !satisfied_ops.is_empty() {
            self.node.fabric_kv().commit(satisfied_ops).await?;
            if let Ok(mut st) = self.state.lock() {
                for id in staged_satisfied_ids {
                    if let Some(obl) = st.obligations.get_mut(&id) {
                        obl.satisfied = true;
                    }
                }
            }
        }
        let _ = self.drain_pending_dependencies().await?;
        self.on_peer_sync_completed(
            peer,
            verified,
            domain,
            &shared_objects,
            converged_in_shared,
            shared_scope_root,
            verified_ack.as_ref(),
        )
        .await?;
        Ok(())
    }

    /// Fetches missing blob chunks layer-by-layer (up to `MAX_MANIFEST_DEPTH + 1` rounds)
    /// so both encrypted `ManifestBranch` trees and leaf `DataChunk`s converge completely.
    async fn fetch_blob_closure_from_peer(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<(), FabricError> {
        let max_rounds = usize::from(node_substrate::MAX_MANIFEST_DEPTH).saturating_add(1);
        for _ in 0..max_rounds {
            let missing = self
                .node
                .missing_blob_chunks_for_domain(domain, scope_objects)
                .await?;
            if missing.is_empty() {
                break;
            }
            let ids: Vec<BlobChunkId> = missing.into_iter().collect();
            let fetched = self
                .fetch_chunks_from_peer_counted(peer, domain, ids)
                .await?;
            if fetched == 0 {
                break;
            }
        }
        Ok(())
    }

    pub async fn fetch_chunks_from_peer(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    ) -> Result<(), FabricError> {
        let _ = self
            .fetch_chunks_from_peer_counted(peer, domain, chunk_ids)
            .await?;
        Ok(())
    }

    async fn fetch_chunks_from_peer_counted(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    ) -> Result<usize, FabricError> {
        // Deduplicate requested IDs, batch requests to stay well under the 8 MiB frame cap,
        // and verify every returned chunk ID was actually requested!
        let mut total_received = 0usize;
        let mut remaining: Vec<BlobChunkId> = chunk_ids
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        while !remaining.is_empty() {
            let batch_len = remaining.len().min(FETCH_CHUNKS_BATCH_SIZE);
            let batch: Vec<BlobChunkId> = remaining.drain(..batch_len).collect();
            let expected: BTreeSet<BlobChunkId> = batch.iter().copied().collect();
            let resp = self
                .send_peer_request(
                    peer,
                    PeerLinkReq::FetchChunks {
                        domain,
                        chunk_ids: batch,
                    },
                )
                .await?;
            let PeerLinkResp::FetchChunks { chunks } = resp else {
                break;
            };
            let mut received: BTreeSet<BlobChunkId> = BTreeSet::new();
            for (id, raw) in chunks {
                if !expected.contains(&id) {
                    continue;
                }
                self.node.put_raw_blob_chunk(id, Bytes::from(raw)).await?;
                received.insert(id);
                total_received = total_received.saturating_add(1);
            }
            // If server capped the response byte budget and returned a strict non-empty subset of
            // `expected`, re-queue the unreturned IDs for a follow-up batch!
            if !received.is_empty() && received.len() < expected.len() {
                for id in expected {
                    if !received.contains(&id) {
                        remaining.push(id);
                    }
                }
            }
        }
        Ok(total_received)
    }

    /// Reconciles all pending durable `SyncObligation`s and persisted Drop gap-recovery domains
    /// across known peers (recovers from offline partition, crash/restart, Drop TTL gaps, and
    /// silent Gossip drops without `Lagged`).
    pub async fn reconcile_obligations(&self) -> Result<(), FabricError> {
        let (mut domains, peers): (BTreeSet<AccessDomainId>, Vec<EndpointId>) = {
            let st = self
                .state
                .lock()
                .map_err(|_| FabricError::Transport("fabric lock poisoned".into()))?;
            let domains = st
                .obligations
                .values()
                .filter(|o| !o.satisfied)
                .map(|o| o.domain)
                .collect();
            let peers = st.known_peers.iter().copied().collect();
            (domains, peers)
        };
        let gap_domains = self.pending_drop_gap_sync_domains();
        domains.extend(gap_domains.iter().copied());
        for domain in domains {
            let mut synced_any = false;
            for &peer in &peers {
                if self.sync_with_peer(peer, domain).await.is_ok() {
                    synced_any = true;
                }
            }
            if synced_any && gap_domains.contains(&domain) {
                self.clear_drop_gap_sync_domain(domain).await?;
            }
        }
        Ok(())
    }

    async fn run_mesh_followup(&self, action: MeshFollowupAction) {
        match action {
            MeshFollowupAction::Sync { peer, domain } => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort mesh-triggered sync; obligations reconcile on failure"
                )]
                let _ = self.sync_with_peer(peer, domain).await;
            }
            MeshFollowupAction::FetchChunks {
                peer,
                domain,
                chunk_ids,
            } => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort eager fetch on gossip push; sync reconciles on failure"
                )]
                let _ = self.fetch_chunks_from_peer(peer, domain, chunk_ids).await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort recursive Merkle B-tree branch/leaf closure on gossip push"
                )]
                let _ = self.fetch_blob_closure_from_peer(peer, domain, None).await;
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn spawn_mesh_followup(self: &Arc<Self>, action: MeshFollowupAction) {
        match action {
            MeshFollowupAction::Sync { peer, domain } => {
                let inserted = self
                    .state
                    .lock()
                    .map(|mut st| st.in_flight_syncs.insert((peer, domain)))
                    .unwrap_or(false);
                if !inserted {
                    return;
                }
                let guard = InFlightSyncGuard {
                    fabric: Arc::clone(self),
                    key: (peer, domain),
                };
                let Ok(permit) = Arc::clone(&self.mesh_sync_semaphore).try_acquire_owned() else {
                    drop(guard);
                    return;
                };
                let fabric = Arc::clone(self);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort background mesh sync"
                    )]
                    let _ = fabric.sync_with_peer(peer, domain).await;
                });
            }
            MeshFollowupAction::FetchChunks {
                peer,
                domain,
                chunk_ids,
            } => {
                let Ok(permit) = Arc::clone(&self.mesh_sync_semaphore).try_acquire_owned() else {
                    return;
                };
                let fabric = Arc::clone(self);
                tokio::spawn(async move {
                    let _permit = permit;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort background mesh chunk fetch"
                    )]
                    let _ = fabric.fetch_chunks_from_peer(peer, domain, chunk_ids).await;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort recursive Merkle B-tree branch/leaf closure"
                    )]
                    let _ = fabric
                        .fetch_blob_closure_from_peer(peer, domain, None)
                        .await;
                });
            }
        }
    }

    async fn handle_mesh_event_local(
        &self,
        event: MeshEvent,
    ) -> Result<Vec<MeshFollowupAction>, FabricError> {
        let mut followups = Vec::new();
        match event {
            MeshEvent::Message { topic, from, frame } => {
                let topic_entry = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic));
                let Some((domain, _phase, key)) = topic_entry else {
                    return Ok(followups);
                };
                let Ok(boxed) = AeadBox::from_canonical_bytes(&frame) else {
                    return Ok(followups);
                };
                let Ok(plain) = aead_decrypt(&key, &boxed, topic.as_bytes()) else {
                    return Ok(followups);
                };
                let Ok(gossip) = GossipFrameV1::from_canonical_bytes(&plain) else {
                    return Ok(followups);
                };
                match gossip {
                    GossipFrameV1::RecordPushFull(rec) => {
                        // Enforce record's declared domain matches the authenticated topic's domain!
                        if rec.context.domain != domain {
                            return Ok(followups);
                        }
                        let obj_id = rec.context.object;
                        match self
                            .node
                            .admit_record_with_fabric_ops(
                                rec.clone(),
                                AdmissionOrigin::Remote,
                                Vec::new(),
                            )
                            .await?
                        {
                            AcceptOutcome::Admitted { record_id, .. } => {
                                // Pull any referenced blobs on demand
                                if let Some((_, pt, _, _)) =
                                    self.node.get_record(domain, record_id)?
                                {
                                    let mut missing = Vec::new();
                                    for r in pt.retained_refs().iter() {
                                        if let RetentionRef::Blob(blob) = r {
                                            let ids = blob.chunk_ids();
                                            let present = self.node.has_blob_chunks(&ids).await?;
                                            for cid in ids {
                                                if !present.contains(&cid) {
                                                    missing.push(cid);
                                                }
                                            }
                                        }
                                    }
                                    if !missing.is_empty() {
                                        followups.push(MeshFollowupAction::FetchChunks {
                                            peer: from,
                                            domain,
                                            chunk_ids: missing,
                                        });
                                    }
                                }
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort drain of staged Drop pending dependencies after gossip admission"
                                )]
                                let _ = self.drain_pending_dependencies().await;
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "watch channel may have no subscribers"
                                )]
                                let _ = self.events_tx.send(FabricEvent::RecordAccepted {
                                    domain,
                                    object: obj_id,
                                    record_id,
                                });
                            }
                            AcceptOutcome::PendingDependency { .. } => {
                                followups.push(MeshFollowupAction::Sync { peer: from, domain });
                            }
                            AcceptOutcome::RoutedToLocalWork(_)
                            | AcceptOutcome::DeterministicallyRejected(_) => {}
                        }
                    }
                    GossipFrameV1::RecordPushAnnounce { record_id, .. } => {
                        if self
                            .node
                            .get_record_async(domain, record_id)
                            .await?
                            .is_none()
                        {
                            followups.push(MeshFollowupAction::Sync { peer: from, domain });
                        }
                    }
                    GossipFrameV1::StateDigest {
                        domain: d,
                        control_head,
                        aoi_version,
                        aoi_scope_hash,
                        scoped_sync_root,
                    } => {
                        if d != domain {
                            return Ok(followups);
                        }
                        if self
                            .state_digest_needs_sync(
                                from,
                                domain,
                                control_head,
                                aoi_version,
                                aoi_scope_hash,
                                scoped_sync_root,
                            )
                            .await?
                        {
                            followups.push(MeshFollowupAction::Sync { peer: from, domain });
                        }
                    }
                    GossipFrameV1::Ephemeral {
                        target,
                        channel,
                        author,
                        payload,
                        signature,
                    } => {
                        if !GossipFrameV1::verify_ephemeral_sig(
                            domain, target, &channel, author, &payload, &signature,
                        ) {
                            return Ok(followups);
                        }
                        if !self.node.is_device_active(author)? {
                            return Ok(followups);
                        }
                        let Some(role) = self.node.effective_role(domain, author.user)? else {
                            return Ok(followups);
                        };
                        // EditDelta MUST bind an object AND pass object-level
                        // WritePolicy / WriteGrant / freeze-barrier authorization!
                        if let EphemeralTarget::EditDelta { object: obj_id } = target {
                            if !role.can_edit() {
                                return Ok(followups);
                            }
                            if !self
                                .node
                                .can_user_edit_object(domain, obj_id, author.user)?
                            {
                                return Ok(followups);
                            }
                        }
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ =
                            self.events_tx
                                .send(FabricEvent::EphemeralReceived(EphemeralMessage {
                                    domain,
                                    channel,
                                    target,
                                    author,
                                    payload,
                                }));
                    }
                }
            }
            MeshEvent::NeighborUp { topic, peer } => {
                if let Some((domain, _, _)) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic))
                {
                    self.add_peer(peer);
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort neighbor-up digest hint"
                    )]
                    let _ = self.emit_state_digest(domain).await;
                }
            }
            MeshEvent::Lagged { topic } => {
                if let Some((domain, _, _)) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic))
                {
                    let peers: Vec<EndpointId> = self
                        .state
                        .lock()
                        .map(|st| st.known_peers.iter().copied().collect())
                        .unwrap_or_default();
                    for p in peers {
                        followups.push(MeshFollowupAction::Sync { peer: p, domain });
                    }
                }
            }
            MeshEvent::NeighborDown { .. } | MeshEvent::NetworkChanged => {}
        }
        Ok(followups)
    }

    async fn state_digest_needs_sync(
        &self,
        from: EndpointId,
        domain: AccessDomainId,
        peer_control_head: DomainControlId,
        peer_aoi_version: u64,
        peer_aoi_scope_hash: ContentHash,
        peer_scoped_root: ContentHash,
    ) -> Result<bool, FabricError> {
        let Some(local_dom) = self.node.domain_state(domain)? else {
            return Ok(false);
        };
        let (local_aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, ObjectScope::All));
        let (local_scope_hash, local_scoped_root) =
            self.compute_scoped_root(domain, &local_aoi).await?;

        // Fast path 1: exact same control head, AOI scope, and sync root -> ZERO Sync streams!
        if local_dom.head() == peer_control_head
            && local_scope_hash == peer_aoi_scope_hash
            && local_scoped_root == peer_scoped_root
        {
            return Ok(false);
        }

        // Fast path 2: Different AOI, check converged_shared_root cache!
        let cached = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.converged_shared.get(&(from, domain)).cloned());
        if let Some(c) = cached {
            let (_, current_local_shared_root) =
                self.compute_scoped_root(domain, &c.shared_objects).await?;
            if c.peer_control_head == peer_control_head
                && c.peer_aoi_version == peer_aoi_version
                && c.local_aoi_version == local_aoi_version
                && c.peer_digest == peer_scoped_root
                && c.converged_shared_root == current_local_shared_root
                && local_dom.head() == peer_control_head
            {
                return Ok(false);
            }
        }

        Ok(true)
    }

    async fn commit_local_record(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        parents: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }>,
        plaintext: RecordPlaintextV1,
    ) -> Result<RecordId, FabricError> {
        let dom = self
            .node
            .domain_state(domain)?
            .ok_or(KernelError::UnknownDomain)?;
        let phase = dom.head();
        let secret = self
            .node
            .domain_phase_secret(domain, phase)?
            .ok_or(KernelError::MissingPhaseSecret)?;
        let dev = self.node.local_device()?;

        let context = RecordContextV1 {
            domain,
            object,
            author: dev.device_ref(),
            policy_phase: phase,
            parents,
            write_grant: None,
        };
        let mut nonce = [0u8; 24];
        self.node.env().fill_random(&mut nonce);
        let signed = SignedRecordV1::seal_and_sign(
            context,
            &plaintext,
            &secret,
            ObjectNonce::from_bytes(nonce),
            &dev,
        )?;
        let record_id = signed.record_id();

        let retained_refs = plaintext.retained_refs().clone();
        let required_coverage = if retained_refs
            .iter()
            .any(|r| matches!(r, RetentionRef::Blob(_)))
        {
            AckCoverageKind::FullClosureWithBlobs
        } else {
            AckCoverageKind::RecordsOnly
        };
        let obl = SyncObligationEntry {
            record_id,
            domain,
            object,
            required_coverage,
            satisfied: false,
        };
        let fabric_op = FabricKvOp::Put {
            bucket: FabricBucket::Obligations as u8,
            key: record_id.as_bytes().to_vec(),
            value: Bytes::from(obl.to_canonical_bytes()),
        };

        // Atomic single ACID L2 Persist-Before-Commit transaction: Kernel::accept + FabricKv SyncObligation!
        let outcome = self
            .node
            .admit_record_with_fabric_ops(signed.clone(), AdmissionOrigin::Local, vec![fabric_op])
            .await?;

        // Release any temporary ObjectLeases bridging `commit_blob_write -> admit_record` or
        // `create_object -> link_child_in_dir` now that LiveCausalRefRoot / LocalWorkRoot protects them!
        if matches!(
            outcome,
            AcceptOutcome::Admitted { .. } | AcceptOutcome::RoutedToLocalWork(_)
        ) {
            let mut leases_to_release = Vec::new();
            if let Ok(mut st) = self.state.lock() {
                for r in retained_refs.iter() {
                    match r {
                        RetentionRef::Blob(blob) => {
                            let cids = blob.chunk_ids();
                            if let Some(list) = st.pending_blob_leases.get_mut(&cids) {
                                if let Some(lid) = list.pop() {
                                    leases_to_release.push(lid);
                                }
                                if list.is_empty() {
                                    st.pending_blob_leases.remove(&cids);
                                }
                            }
                        }
                        RetentionRef::Object {
                            domain: d,
                            object: o,
                        } => {
                            if let Some(lid) = st.pending_object_leases.remove(&(*d, *o)) {
                                leases_to_release.push(lid);
                            }
                        }
                    }
                }
            }
            for lid in leases_to_release {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort release of temporary runtime ObjectLease after durable commit"
                )]
                let _ = self.node.release_object_lease(lid);
            }
        }

        match outcome {
            AcceptOutcome::Admitted { .. } => {
                if let Ok(mut st) = self.state.lock() {
                    st.obligations.insert(record_id, obl);
                }
                // Immediately invalidate converged_shared_root for local writes in S!
                self.invalidate_shared_cache_for_object(domain, object);

                // Push via Gossip Plane A (low latency) + emit watch event
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "gossip broadcast is best-effort; durable SyncObligation guarantees convergence"
                )]
                let _ = self
                    .broadcast_gossip_frame(domain, &GossipFrameV1::RecordPushFull(signed))
                    .await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::RecordAccepted {
                    domain,
                    object,
                    record_id,
                });
                Ok(record_id)
            }
            AcceptOutcome::RoutedToLocalWork(entry) => {
                Err(FabricError::RoutedToLocalWork(entry.reason))
            }
            AcceptOutcome::DeterministicallyRejected(err) => Err(FabricError::Rejected(err)),
            AcceptOutcome::PendingDependency { .. } => {
                Err(FabricError::Rejected(KernelError::InvalidControlChain))
            }
        }
    }
}

impl FabricFacade for FabricNode {
    fn local_user(&self) -> FabricFuture<'_, Result<UserId, FabricError>> {
        Box::pin(async move { Ok(self.node.local_device()?.user_id()) })
    }

    fn status(&self) -> FabricFuture<'_, Result<FabricNodeStatus, FabricError>> {
        Box::pin(async move {
            let net = self.node.raw_net();
            let identity = match self.node.lifecycle_status() {
                node_substrate::NodeLifecycleStatus::Uninitialized => {
                    NodeIdentityStatus::Uninitialized
                }
                node_substrate::NodeLifecycleStatus::Locked => NodeIdentityStatus::Locked,
                node_substrate::NodeLifecycleStatus::Unlocked { user, device } => {
                    NodeIdentityStatus::Unlocked { user, device }
                }
            };
            Ok(FabricNodeStatus {
                identity,
                endpoint: net.local_endpoint_id(),
                addrs: net.local_addrs(),
            })
        })
    }

    fn wall_clock_ms(&self) -> u64 {
        self.node.env().wall_clock_ms()
    }

    fn fill_random(&self, dst: &mut [u8]) {
        self.node.env().fill_random(dst);
    }

    fn lock(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            // Release all pending runtime leases & clear active gossip topics on lock!
            let (stale_leases, stale_topics) = if let Ok(mut st) = self.state.lock() {
                let mut leases: Vec<LeaseId> = st
                    .pending_blob_leases
                    .values()
                    .flat_map(|v| v.iter().copied())
                    .collect();
                leases.extend(st.pending_object_leases.values().copied());
                st.pending_blob_leases.clear();
                st.pending_object_leases.clear();
                let topics = st.topics.clear_returning_topics();
                (leases, topics)
            } else {
                (Vec::new(), Vec::new())
            };
            for lid in stale_leases {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of pending leases during node lock"
                )]
                let _ = self.node.release_object_lease(lid);
            }
            if let Ok(mut guard) = self.ceremonies.lock() {
                guard.issued_invitation_secrets.clear();
                guard.recovery_assist_secrets.clear();
                guard.approver_pairings.clear();
                guard.enrollee_pairing = None;
            }
            for topic in stale_topics {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort leave of active gossip topics during node lock"
                )]
                let _ = self.node.raw_net().leave_topic(topic).await;
            }
            self.node.lock().await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(())
        })
    }

    fn unlock(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            self.node.unlock().await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort hydration of persisted invitation secrets on unlock"
            )]
            let _ = self.hydrate_issued_invitation_secrets().await;
            for domain in self.node.list_domains()? {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rejoin of domain gossip topics on unlock"
                )]
                let _ = self.refresh_or_leave_domain_topic(domain).await;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(())
        })
    }

    fn initialize_identity(
        &self,
        user: node_substrate::UserIdentity,
        device_seed: [u8; 32],
    ) -> FabricFuture<'_, Result<node_substrate::DeviceRef, FabricError>> {
        Box::pin(async move {
            let dev = self.node.initialize_identity(&user, device_seed).await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(dev.device_ref())
        })
    }

    fn list_devices(
        &self,
    ) -> FabricFuture<'_, Result<Vec<node_substrate::UserDeviceSummary>, FabricError>> {
        Box::pin(async move {
            let user = self.node.local_device()?.user_id();
            Ok(self.node.user_devices(user)?)
        })
    }

    fn request_management_handover(
        &self,
    ) -> FabricFuture<'_, Result<node_substrate::UserControlRecordV1, FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let rec = self
                .node
                .apply_local_user_control(node_substrate::UserControlOp::SetManagementHost {
                    device: dev.device_id(),
                })
                .await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(rec)
        })
    }

    fn retire_device(
        &self,
        device: node_substrate::DeviceId,
    ) -> FabricFuture<'_, Result<node_substrate::UserControlRecordV1, FabricError>> {
        Box::pin(async move {
            let local_dev = self.node.local_device()?;
            let retired_ep = self
                .node
                .user_devices(local_dev.user_id())?
                .into_iter()
                .find(|d| d.device == device)
                .and_then(|d| d.endpoint);
            let rec = self
                .node
                .apply_local_user_control(node_substrate::UserControlOp::RetireDevice { device })
                .await?;
            if let Some(ep) = retired_ep
                && device != local_dev.device_id()
            {
                self.node.raw_net().disconnect_endpoint(ep).await;
            }
            if device == local_dev.device_id() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::LocalRetired);
            } else {
                // S3: Immediately rotate PhaseSecret across every owned domain so the retired
                // device's cached secrets cannot decrypt future records or rejoin the gossip mesh!
                let owned_domains = self.node.list_domains()?;
                for domain in owned_domains {
                    if self.node.effective_role(domain, local_dev.user_id())? == Some(Role::Owner) {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort rotation across owned domains; frozen or parent-blocked domains stay untouched"
                        )]
                        let _ = self
                            .apply_domain_control(domain, DomainControlOp::RotatePhase)
                            .await;
                    }
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::HostChanged);
            }
            Ok(rec)
        })
    }

    fn create_pairing_offer(
        &self,
    ) -> FabricFuture<'_, Result<node_substrate::PairingBundleV1, FabricError>> {
        Box::pin(async move { self.create_pairing_offer_impl().await })
    }

    fn join_pairing(
        &self,
        bundle: node_substrate::PairingBundleV1,
    ) -> FabricFuture<'_, Result<EnrolleePairingSnapshot, FabricError>> {
        Box::pin(async move { self.join_pairing_impl(bundle).await })
    }

    fn enrollee_pairing_status(
        &self,
    ) -> FabricFuture<'_, Result<Option<EnrolleePairingSnapshot>, FabricError>> {
        Box::pin(async move { self.poll_enrollee_pairing_impl().await })
    }

    fn reset_enrollee_pairing(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.enrollee_pairing = None;
            Ok(())
        })
    }

    fn list_pairings(&self) -> FabricFuture<'_, Result<Vec<ApproverPairingSnapshot>, FabricError>> {
        Box::pin(async move {
            let guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            Ok(guard
                .approver_pairings
                .values()
                .map(crate::ceremonies::ApproverPairingEntry::snapshot)
                .collect())
        })
    }

    fn approve_pairing(
        &self,
        ceremony: node_substrate::PairingCeremonyId,
    ) -> FabricFuture<'_, Result<ApproverPairingSnapshot, FabricError>> {
        Box::pin(async move { self.approve_pairing_impl(ceremony).await })
    }

    fn reject_pairing(
        &self,
        ceremony: node_substrate::PairingCeremonyId,
    ) -> FabricFuture<'_, Result<ApproverPairingSnapshot, FabricError>> {
        Box::pin(async move {
            let snap = {
                let mut guard = self
                    .ceremonies
                    .lock()
                    .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                let entry = guard
                    .approver_pairings
                    .get_mut(&ceremony)
                    .ok_or(FabricError::Unauthorized)?;
                let candidate = match entry.state {
                    ApproverPairingState::Offered => None,
                    ApproverPairingState::Verified { candidate } => Some(candidate),
                    ApproverPairingState::Rejected { candidate } => candidate,
                    ApproverPairingState::Approving { .. }
                    | ApproverPairingState::Approved { .. } => {
                        return Err(FabricError::Unauthorized);
                    }
                };
                entry.state = ApproverPairingState::Rejected { candidate };
                entry.snapshot()
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::PairingUpdated);
            Ok(snap)
        })
    }

    fn dismiss_pairing(
        &self,
        ceremony: node_substrate::PairingCeremonyId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.approver_pairings.remove(&ceremony);
            Ok(())
        })
    }

    fn create_recovery_assist_bundle(
        &self,
    ) -> FabricFuture<'_, Result<node_substrate::RecoveryAssistBundleV1, FabricError>> {
        Box::pin(async move {
            let _ = self.node.local_device()?;
            let assist_secret = self.arm_recovery_assist_secret()?;
            let net = self.node.raw_net();
            Ok(node_substrate::RecoveryAssistBundleV1 {
                endpoint: net.local_endpoint_id(),
                addrs: net.local_addrs(),
                assist_secret,
            })
        })
    }

    fn recover_identity_from_peer(
        &self,
        user: node_substrate::UserIdentity,
        assist: node_substrate::RecoveryAssistBundleV1,
    ) -> FabricFuture<'_, Result<node_substrate::DeviceRef, FabricError>> {
        Box::pin(async move { self.recover_identity_from_peer_impl(&user, assist).await })
    }

    fn create_domain(
        &self,
        spec: DomainGenesisSpec,
    ) -> FabricFuture<'_, Result<AccessDomainId, FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let (topology, parent_anchor) = match spec.parent_domain {
                None => (DomainTopology::Root, None),
                Some(pid) => {
                    let anchor = self
                        .node
                        .domain_state(pid)?
                        .ok_or(KernelError::MissingParentControlAnchor)?
                        .head();
                    (
                        DomainTopology::ManagedChild {
                            parent_domain: pid,
                            parent_control_anchor: anchor,
                        },
                        Some(anchor),
                    )
                }
            };
            let genesis = DomainGenesisV1 {
                domain: spec.domain,
                visibility: spec.visibility,
                topology,
                founder: dev.user_id(),
            };
            let mut secret_bytes = Zeroizing::new([0u8; 32]);
            self.node.env().fill_random(&mut *secret_bytes);
            let phase_secret = PhaseSecret::from_bytes(*secret_bytes);
            let commit = derive_phase_secret_commit(spec.domain, &phase_secret);
            let record = DomainControlRecordV1::sign_with_seal_and_commit(
                spec.domain,
                None,
                0,
                0,
                parent_anchor,
                DomainControlOp::Genesis {
                    spec: genesis,
                    initial_members: spec.initial_members,
                },
                None,
                Some(commit),
                &dev,
            );
            let head = self.node.apply_domain_control(record).await?;
            self.node
                .register_phase_secret(spec.domain, head, phase_secret)
                .await?;
            self.join_domain_topic(spec.domain).await?;
            Ok(spec.domain)
        })
    }

    fn list_domains(&self) -> FabricFuture<'_, Result<Vec<AccessDomainId>, FabricError>> {
        Box::pin(async move { Ok(self.node.list_domains()?) })
    }

    fn forget_domain_tree(
        &self,
        root_domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let all_domains = self.node.list_domains()?;
            let mut parent_map = BTreeMap::new();
            for &dom in &all_domains {
                if let Some(st) = self.node.domain_state(dom)? {
                    parent_map.insert(dom, st.genesis().parent_domain());
                }
            }
            let mut targets = Vec::new();
            for &dom in &all_domains {
                let mut cur = Some(dom);
                let mut depth = 0usize;
                let mut belongs = false;
                while let Some(d) = cur {
                    if d == root_domain {
                        belongs = true;
                        break;
                    }
                    depth += 1;
                    if depth > 64 {
                        break;
                    }
                    cur = parent_map.get(&d).copied().flatten();
                }
                if belongs {
                    targets.push((depth, dom));
                }
            }
            if targets.is_empty() {
                targets.push((0, root_domain));
            }
            // Forget deepest child domains before the root domain.
            targets.sort_by_key(|a| std::cmp::Reverse(a.0));

            let target_set: BTreeSet<AccessDomainId> = targets.iter().map(|(_, d)| *d).collect();
            let mut obl_keys_to_delete: Vec<Vec<u8>> = Vec::new();
            let mut drop_obl_keys_to_delete: Vec<Vec<u8>> = Vec::new();

            for &(_, dom) in &targets {
                self.leave_domain_topic(dom).await;
            }

            if let Ok(mut st) = self.state.lock() {
                for &dom in &target_set {
                    st.aoi.remove(&dom);
                }
                st.converged_shared
                    .retain(|(_, d), _| !target_set.contains(d));
                st.pending_object_leases
                    .retain(|(d, _), _| !target_set.contains(d));
                st.obligations.retain(|rid, entry| {
                    if target_set.contains(&entry.domain) {
                        obl_keys_to_delete.push(rid.as_bytes().to_vec());
                        false
                    } else {
                        true
                    }
                });
                #[cfg(not(target_arch = "wasm32"))]
                st.in_flight_syncs.retain(|(_, d)| !target_set.contains(d));
            }

            if let Ok(mut drop_st) = self.drop.lock() {
                drop_st
                    .bucket_domain_map
                    .retain(|_, d| !target_set.contains(d));
                drop_st
                    .pending_gap_sync_domains
                    .retain(|d| !target_set.contains(d));
                drop_st.offline_obligations.retain(|rid, obl| {
                    if target_set.contains(&obl.domain) || target_set.contains(&obl.parent_domain) {
                        drop_obl_keys_to_delete.push(rid.as_bytes().to_vec());
                        false
                    } else {
                        true
                    }
                });
            }

            if let Ok(mut cer) = self.ceremonies.lock() {
                cer.pending_invitations
                    .retain(|_, entry| !target_set.contains(&entry.domain));
            }

            let mut kv_ops = Vec::with_capacity(
                obl_keys_to_delete.len() + drop_obl_keys_to_delete.len() + target_set.len(),
            );
            for key in obl_keys_to_delete {
                kv_ops.push(FabricKvOp::Delete {
                    bucket: FabricBucket::Obligations as u8,
                    key,
                });
            }
            for key in drop_obl_keys_to_delete {
                kv_ops.push(FabricKvOp::Delete {
                    bucket: FabricBucket::OfflineObl as u8,
                    key,
                });
            }
            for &dom in &target_set {
                kv_ops.push(FabricKvOp::Delete {
                    bucket: FabricBucket::DropGapSync as u8,
                    key: dom.as_bytes().to_vec(),
                });
            }
            if !kv_ops.is_empty() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort fabric KV purge during domain removal"
                )]
                let _ = self.node.fabric_kv().commit(kv_ops).await;
            }

            for (_, dom) in targets {
                self.node.forget_domain(dom).await?;
            }

            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(())
        })
    }

    fn domain_info(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Option<DomainInfoSnapshot>, FabricError>> {
        Box::pin(async move {
            let Some(dom) = self.node.domain_state(domain)? else {
                return Ok(None);
            };
            let parent_domain = dom.genesis().parent_domain();
            let parent_state = match parent_domain {
                Some(pid) => self.node.domain_state(pid)?,
                None => None,
            };
            let local_user = self.node.local_user_opt();
            let local_role = local_user.and_then(|u| dom.effective_role(u, parent_state.as_ref()));
            let mut members = Vec::with_capacity(dom.members().len());
            let mut removed_members = Vec::new();
            for &u in dom.members().keys() {
                match dom.effective_role(u, parent_state.as_ref()) {
                    Some(eff) => members.push((u, eff)),
                    None => removed_members.push(u),
                }
            }
            let parent_access_blocked = local_user.is_some_and(|u| {
                parent_domain.is_some()
                    && (dom.is_frozen()
                        || dom.has_unrotated_parent_revocation(parent_state.as_ref())
                        || parent_state
                            .as_ref()
                            .is_some_and(|p| !p.members().contains_key(&u)))
            });
            let crypto_ready = self.node.domain_phase_secret(domain, dom.head())?.is_some();
            Ok(Some(DomainInfoSnapshot {
                domain,
                parent_domain,
                owner: dom.current_owner(),
                local_role,
                members,
                frozen: dom.is_frozen(),
                parent_access_blocked,
                removed_members,
                domain_roots: dom.domain_roots().iter().copied().collect(),
                label: dom.label().map(str::to_owned),
                app_tag: dom.app_tag().map(str::to_owned),
                crypto_ready,
            }))
        })
    }

    fn list_children(
        &self,
        parent: AccessDomainId,
        app_tag: Option<String>,
    ) -> FabricFuture<'_, Result<Vec<DomainInfoSnapshot>, FabricError>> {
        Box::pin(async move {
            let parent_state = self.node.domain_state(parent)?;
            let local_user = self.node.local_user_opt();
            let mut out = Vec::new();
            for d in self.node.list_domains()? {
                let Some(dom) = self.node.domain_state(d)? else {
                    continue;
                };
                if dom.genesis().parent_domain() != Some(parent) {
                    continue;
                }
                if let Some(ref wanted_tag) = app_tag
                    && dom.app_tag() != Some(wanted_tag.as_str())
                {
                    continue;
                }
                let local_role =
                    local_user.and_then(|u| dom.effective_role(u, parent_state.as_ref()));
                let mut members = Vec::with_capacity(dom.members().len());
                let mut removed_members = Vec::new();
                for &u in dom.members().keys() {
                    match dom.effective_role(u, parent_state.as_ref()) {
                        Some(eff) => members.push((u, eff)),
                        None => removed_members.push(u),
                    }
                }
                let parent_access_blocked = local_user.is_some_and(|u| {
                    dom.is_frozen()
                        || dom.has_unrotated_parent_revocation(parent_state.as_ref())
                        || parent_state
                            .as_ref()
                            .is_some_and(|p| !p.members().contains_key(&u))
                });
                let crypto_ready = self.node.domain_phase_secret(d, dom.head())?.is_some();
                out.push(DomainInfoSnapshot {
                    domain: d,
                    parent_domain: Some(parent),
                    owner: dom.current_owner(),
                    local_role,
                    members,
                    frozen: dom.is_frozen(),
                    parent_access_blocked,
                    removed_members,
                    domain_roots: dom.domain_roots().iter().copied().collect(),
                    label: dom.label().map(str::to_owned),
                    app_tag: dom.app_tag().map(str::to_owned),
                    crypto_ready,
                });
            }
            Ok(out)
        })
    }

    fn domain_members(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Vec<(UserId, Role)>, FabricError>> {
        Box::pin(async move {
            let Some(dom) = self.node.domain_state(domain)? else {
                return Err(KernelError::UnknownDomain.into());
            };
            let parent_state = match dom.genesis().parent_domain() {
                Some(pid) => self.node.domain_state(pid)?,
                None => None,
            };
            let mut out = Vec::with_capacity(dom.members().len());
            for &u in dom.members().keys() {
                if let Some(eff) = dom.effective_role(u, parent_state.as_ref()) {
                    out.push((u, eff));
                }
            }
            Ok(out)
        })
    }

    fn apply_domain_control(
        &self,
        domain: AccessDomainId,
        op: DomainControlOp,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let dom = self
                .node
                .domain_state(domain)?
                .ok_or(KernelError::UnknownDomain)?;
            let parent_domain = dom.genesis().parent_domain();
            let parent_state = match parent_domain {
                None => None,
                Some(pid) => Some(
                    self.node
                        .domain_state(pid)?
                        .ok_or(KernelError::MissingParentControlAnchor)?,
                ),
            };
            let parent_anchor = parent_state.as_ref().map(node_substrate::DomainState::head);
            let existing_prev_secret = self.node.domain_phase_secret(domain, dom.head())?;

            let parent_strips_member = parent_domain.is_some()
                && (dom.has_unrotated_parent_revocation(parent_state.as_ref())
                    || parent_state.as_ref().is_some_and(|p| {
                        dom.members().keys().any(|u| !p.members().contains_key(u))
                    }));
            let admit_without_history = matches!(
                &op,
                DomainControlOp::AdmitByGrant { grant_id, .. }
                    if dom
                        .join_grants()
                        .get(grant_id)
                        .is_some_and(|g| !g.spec().include_history)
            );

            // Resolve base control, seq, owner_epoch, sealing & rotation policy (S2/S3/D3).
            let is_takeover = matches!(&op, DomainControlOp::ClaimTakeover { .. });
            let (mut prev_cid, mut next_seq, owner_epoch, must_rotate_secret, needs_seal) =
                match &op {
                    DomainControlOp::ClaimTakeover { proof } => {
                        let target_epoch = NonZeroU64::new(dom.owner_epoch().saturating_add(1))
                            .unwrap_or(NonZeroU64::MAX);
                        let base_cid = parent_state
                            .as_ref()
                            .and_then(|p| p.child_takeover_grant(domain, target_epoch))
                            .filter(|g| g.grant_control_id == proof.parent_grant_control)
                            .map_or(dom.head(), |g| g.base_control);
                        let base_idx = dom.seq_of(base_cid).unwrap_or(0);
                        let base_epoch = dom.epoch_at(base_cid).unwrap_or(0);
                        (
                            Some(base_cid),
                            (base_idx as u64).saturating_add(1),
                            base_epoch.saturating_add(1),
                            true,
                            true,
                        )
                    }
                    DomainControlOp::RemoveMember { .. }
                    | DomainControlOp::RotatePhase
                    | DomainControlOp::FreezeEpoch { .. } => (
                        Some(dom.head()),
                        dom.control_count() as u64,
                        dom.owner_epoch(),
                        true,
                        true,
                    ),
                    DomainControlOp::AdvanceParentAnchor => (
                        Some(dom.head()),
                        dom.control_count() as u64,
                        dom.owner_epoch(),
                        true,
                        parent_strips_member,
                    ),
                    DomainControlOp::SetMemberRole { user, role } => {
                        let is_downgrade = dom
                            .members()
                            .get(user)
                            .is_some_and(|old| *old > Role::from(*role));
                        (
                            Some(dom.head()),
                            dom.control_count() as u64,
                            dom.owner_epoch(),
                            parent_strips_member,
                            is_downgrade || parent_strips_member,
                        )
                    }
                    DomainControlOp::SetGroupMember { present: false, .. }
                    | DomainControlOp::RevokeWriteGrant { .. } => (
                        Some(dom.head()),
                        dom.control_count() as u64,
                        dom.owner_epoch(),
                        parent_strips_member,
                        true,
                    ),
                    _ => (
                        Some(dom.head()),
                        dom.control_count() as u64,
                        dom.owner_epoch(),
                        parent_strips_member || admit_without_history,
                        parent_strips_member || admit_without_history,
                    ),
                };

            // Build bounded verifiable HistorySealV1 (Inline <= 4096 or Chunked via SealHistoryChunk).
            let history_seal = if needs_seal {
                let unsealed = self
                    .node
                    .admitted_records_in_unsealed_phases_async(domain, prev_cid)
                    .await?;
                if unsealed.len() <= MAX_INLINE_SEAL_RECORDS || is_takeover {
                    let set =
                        BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(unsealed)
                            .map_err(|_| KernelError::InvalidControlChain)?;
                    Some(HistorySealV1::Inline(set))
                } else {
                    let chunk_sets: Vec<BoundedCanonicalSet<RecordId, MAX_INLINE_SEAL_RECORDS>> =
                        unsealed
                            .chunks(MAX_INLINE_SEAL_RECORDS)
                            .map(|slice| {
                                BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(
                                    slice.to_vec(),
                                )
                                .map_err(|_| KernelError::InvalidControlChain)
                            })
                            .collect::<Result<_, _>>()?;
                    let chunk_vecs: Vec<Vec<RecordId>> = chunk_sets
                        .iter()
                        .map(|set| set.as_slice().to_vec())
                        .collect();
                    let seal_root = derive_history_seal_root(&chunk_vecs);
                    let total_chunks_raw = u32::try_from(chunk_sets.len())
                        .map_err(|_| KernelError::InvalidControlChain)?;
                    let total_chunks = SealChunkCount::new(total_chunks_raw)
                        .map_err(|_| KernelError::InvalidControlChain)?;
                    for (idx, records) in chunk_sets.into_iter().enumerate() {
                        let chunk_index =
                            u32::try_from(idx).map_err(|_| KernelError::InvalidControlChain)?;
                        let coord = SealChunkCoord::new(chunk_index, total_chunks)
                            .map_err(|_| KernelError::InvalidControlChain)?;
                        let chunk_rec = DomainControlRecordV1::sign(
                            domain,
                            prev_cid,
                            next_seq,
                            owner_epoch,
                            parent_anchor,
                            DomainControlOp::SealHistoryChunk {
                                seal_root,
                                coord,
                                records,
                            },
                            &dev,
                        );
                        let chunk_head = self.node.apply_domain_control(chunk_rec).await?;
                        prev_cid = Some(chunk_head);
                        next_seq = next_seq.saturating_add(1);
                    }
                    Some(HistorySealV1::Chunked {
                        seal_root,
                        total_chunks,
                    })
                }
            } else {
                None
            };

            let anchored_root_obj = match &op {
                DomainControlOp::SetDomainRoot { root_object } => Some(*root_object),
                _ => None,
            };

            // Determine next PhaseSecret BEFORE signing `DomainControlRecordV1` so the
            // authoritative `phase_secret_commit` is cryptographically bound into the signed control record!
            let pre_rotate = must_rotate_secret || admit_without_history;
            let (next_secret, rotated) = if pre_rotate {
                let mut secret_bytes = Zeroizing::new([0u8; 32]);
                self.node.env().fill_random(&mut *secret_bytes);
                (PhaseSecret::from_bytes(*secret_bytes), true)
            } else if let Some(existing) = existing_prev_secret {
                (existing, false)
            } else {
                let mut secret_bytes = Zeroizing::new([0u8; 32]);
                self.node.env().fill_random(&mut *secret_bytes);
                (PhaseSecret::from_bytes(*secret_bytes), true)
            };
            let phase_commit = derive_phase_secret_commit(domain, &next_secret);
            // For phase rotations, build a deterministic Content-Addressed Sharded HPKE Key
            // Distribution Tree (Inline for <= 64 recipients, External 16-ary Merkle tree for > 64).
            let mut sealed_key_dist = None;
            if rotated {
                let mut recipients = self.node.active_domain_recipient_devices(domain)?;
                // Exclude any member absent from the parent domain OR revoked in the
                // parent control-chain interval `(old_anchor, new_anchor]` (including
                // revoke-then-reinvite intervals) so rotated child PhaseSecrets are
                // NEVER sealed to users stripped by parent anchor advancement.
                if let Some(p_state) = parent_state.as_ref() {
                    let interval_stripped = dom
                        .users_stripped_by_parent_anchor(p_state, p_state.head())
                        .unwrap_or_default();
                    recipients.retain(|(d, _)| {
                        p_state.members().contains_key(&d.user)
                            && !interval_stripped.contains(&d.user)
                    });
                }
                match &op {
                    DomainControlOp::RemoveMember { user } => {
                        recipients.retain(|(d, _)| d.user != *user);
                    }
                    DomainControlOp::SetMemberRole { user, .. }
                    | DomainControlOp::AdmitByGrant { user, .. } => {
                        let already_present = recipients.iter().any(|(d, _)| d.user == *user);
                        if !already_present {
                            for uc_rec in self.node.user_control_records(*user)? {
                                if let node_substrate::UserControlOp::AuthorizeDevice {
                                    device,
                                    hpke_pubkey,
                                } = uc_rec.op
                                {
                                    let dref = DeviceRef {
                                        user: *user,
                                        device,
                                    };
                                    if self.node.is_device_active(dref)?
                                        && !recipients.iter().any(|(d, _)| *d == dref)
                                    {
                                        recipients.push((dref, hpke_pubkey));
                                    }
                                }
                            }
                            recipients.sort_by_key(|(d, _)| *d);
                        }
                    }
                    _ => {}
                }
                if !recipients.is_empty() {
                    let sealed = seal_sharded_key_distribution(
                        domain,
                        next_seq,
                        owner_epoch,
                        &next_secret,
                        phase_commit,
                        &recipients,
                        || {
                            let mut seed = [0u8; 32];
                            self.node.env().fill_random(&mut seed);
                            seed
                        },
                    )?;
                    sealed_key_dist = Some((sealed, recipients.len()));
                }
            }
            let key_dist_payload = sealed_key_dist
                .as_ref()
                .map(|(sealed, _)| sealed.payload.clone());
            let record = DomainControlRecordV1::sign_with_seal_commit_and_key_dist(
                domain,
                prev_cid,
                next_seq,
                owner_epoch,
                parent_anchor,
                op,
                history_seal,
                Some(phase_commit),
                key_dist_payload,
                &dev,
            );
            let new_head = self.node.apply_domain_control(record).await?;
            if let Some((ref sealed, _)) = sealed_key_dist {
                self.node
                    .store_key_distribution_shards(domain, new_head, &sealed.shards)
                    .await?;
            }
            self.prune_evicted_obligations(domain).await?;

            // Release temporary ObjectLease if a DomainRoot was just anchored.
            if let Some(root_obj) = anchored_root_obj {
                let lid = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|mut st| st.pending_object_leases.remove(&(domain, root_obj)));
                if let Some(lid) = lid {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort release of temporary root object lease after SetDomainRoot"
                    )]
                    let _ = self.node.release_object_lease(lid);
                }
            }

            let mut after_members = BTreeSet::new();
            if let Some(after_dom) = self.node.domain_state(domain)? {
                for &u in after_dom.members().keys() {
                    if self.node.effective_role(domain, u)?.is_some() {
                        after_members.insert(u);
                    }
                }
            }
            let rotated_secret = next_secret.clone();
            self.node
                .register_phase_secret(domain, new_head, next_secret)
                .await?;
            self.refresh_or_leave_domain_topic(domain).await?;

            // Small-domain fast path (`<= 64` recipients): best-effort HPKE Drop(user) fan-out.
            // Large domains (`> 64` recipients) skip O(M) per-user Drop fan-out and serve
            // content-addressed 64-recipient shards on demand via `PeerLinkReq::FetchKeyShard`!
            let total_recipients = sealed_key_dist
                .as_ref()
                .map_or(after_members.len(), |(_, count)| *count);
            if rotated
                && !after_members.is_empty()
                && total_recipients <= KEY_DIST_INLINE_MAX_RECIPIENTS
            {
                let custodians = self.known_peers_snapshot();
                if !custodians.is_empty() {
                    let drop_parent = parent_domain.unwrap_or(domain);
                    let controls = self.node.domain_control_records(domain)?;
                    let payload = crate::drop::UserDropPayloadV1::PhaseSecretUpdate {
                        domain,
                        domain_controls: controls,
                        phase_secrets: BTreeMap::from([(new_head, rotated_secret)]),
                    };
                    for &member in &after_members {
                        for &custodian in &custodians {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort async HPKE phase secret drop fan-out; online Sync also distributes rotated secrets"
                            )]
                            let _ = self
                                .send_user_drop_hpke(
                                    custodian,
                                    drop_parent,
                                    member,
                                    &payload,
                                    DropTtlMs::default_ttl(),
                                )
                                .await;
                        }
                    }
                }
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort drain of staged Drop pending dependencies after domain control update"
            )]
            let _ = self.drain_pending_dependencies().await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                domain,
                head: new_head,
            });
            Ok(new_head)
        })
    }

    fn create_invitation(
        &self,
        domain: AccessDomainId,
        space: Option<node_substrate::SpaceId>,
        role: GrantableRole,
        audience: node_substrate::GrantAudience,
        expires_at_unix_secs: Option<NonZeroU64>,
        hint_space_name: Option<String>,
    ) -> FabricFuture<
        '_,
        Result<
            (
                node_substrate::InvitationId,
                node_substrate::InvitationBundleV1,
            ),
            FabricError,
        >,
    > {
        Box::pin(async move {
            self.create_invitation_impl(
                domain,
                space,
                role,
                audience,
                expires_at_unix_secs,
                hint_space_name,
            )
            .await
        })
    }

    fn claim_invitation(
        &self,
        bundle: node_substrate::InvitationBundleV1,
    ) -> FabricFuture<'_, Result<PendingInvitationSnapshot, FabricError>> {
        Box::pin(async move { self.claim_invitation_impl(bundle).await })
    }

    fn list_pending_invitations(
        &self,
    ) -> FabricFuture<'_, Result<Vec<PendingInvitationSnapshot>, FabricError>> {
        Box::pin(async move {
            let guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            Ok(guard
                .pending_invitations
                .values()
                .map(crate::ceremonies::PendingInvitationEntry::snapshot)
                .collect())
        })
    }

    fn cancel_pending_invitation(
        &self,
        invitation_id: node_substrate::InvitationId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.pending_invitations.remove(&invitation_id);
            Ok(())
        })
    }

    fn list_domain_grants(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Vec<node_substrate::JoinGrantState>, FabricError>> {
        Box::pin(async move {
            let dom = self
                .node
                .domain_state(domain)?
                .ok_or(KernelError::UnknownDomain)?;
            Ok(dom.join_grants().values().cloned().collect())
        })
    }

    fn revoke_domain_grant(
        &self,
        domain: AccessDomainId,
        grant_id: node_substrate::InvitationId,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>> {
        Box::pin(async move {
            if let Ok(mut guard) = self.ceremonies.lock() {
                guard.issued_invitation_secrets.remove(&grant_id);
            }
            self.persist_issued_invitation_secrets().await?;
            self.apply_domain_control(domain, DomainControlOp::RevokeJoinGrant { grant_id })
                .await
        })
    }

    fn invite_child_members(
        &self,
        parent_domain: AccessDomainId,
        child_domain: AccessDomainId,
        members: Vec<UserId>,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let dom = self
                .node
                .domain_state(child_domain)?
                .ok_or(KernelError::UnknownDomain)?;
            let parent_state = self.node.domain_state(parent_domain)?;
            let all_phase_secrets = self.node.domain_all_phase_secrets(child_domain)?;
            if all_phase_secrets.is_empty() {
                return Err(KernelError::MissingPhaseSecret.into());
            }
            let controls = self.node.domain_control_records(child_domain)?;
            let root_object = dom.domain_roots().iter().next().copied();
            let custodians: Vec<EndpointId> = self
                .state
                .lock()
                .map(|st| st.known_peers.iter().copied().collect())
                .unwrap_or_default();
            for member in members {
                // Only disclose phase secrets for phases where `member` actually held an effective role!
                let member_secrets: BTreeMap<DomainControlId, PhaseSecret> = all_phase_secrets
                    .iter()
                    .filter(|&(cid, _)| {
                        dom.effective_role_at_phase(member, *cid, parent_state.as_ref())
                            .is_some()
                    })
                    .map(|(&cid, sec)| (cid, sec.clone()))
                    .collect();
                if member_secrets.is_empty() {
                    continue;
                }
                let payload = crate::drop::UserDropPayloadV1::ChildDomainInvite {
                    child_domain,
                    parent_domain,
                    domain_controls: controls.clone(),
                    phase_secrets: member_secrets,
                    root_object,
                };
                for &custodian in &custodians {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort drop replication across known custodians"
                    )]
                    let _ = self
                        .send_user_drop_hpke(
                            custodian,
                            parent_domain,
                            member,
                            &payload,
                            DropTtlMs::default_ttl(),
                        )
                        .await;
                }
            }
            Ok(())
        })
    }

    fn create_object(
        &self,
        domain: AccessDomainId,
        spec: ObjectGenesisV1,
        initial: Option<RecordPayloadV1>,
        retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
    ) -> FabricFuture<'_, Result<(ObjectId, RecordId), FabricError>> {
        Box::pin(async move {
            let object_id = spec.derive_object_id(domain);
            let storage_epoch = StorageEpoch::from_unix_ms(self.node.env().wall_clock_ms());
            let plaintext =
                RecordPlaintextV1::genesis(storage_epoch, spec, initial, retained_refs)?;
            // Acquire a temporary ObjectLease covering `(domain, object_id)` until linked in parent dir or anchored as DomainRoot!
            let obj_lease_id = self.node.acquire_object_lease(ObjectLease {
                objects: [(domain, object_id)].into_iter().collect(),
                chunks: BTreeSet::new(),
            })?;
            let res = self
                .commit_local_record(domain, object_id, BoundedCanonicalSet::default(), plaintext)
                .await;
            match res {
                Ok(record_id) => {
                    let prev_lease = self.state.lock().ok().and_then(|mut st| {
                        st.pending_object_leases
                            .insert((domain, object_id), obj_lease_id)
                    });
                    if let Some(old_lid) = prev_lease {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort release of superseded temporary object lease"
                        )]
                        let _ = self.node.release_object_lease(old_lid);
                    }
                    Ok((object_id, record_id))
                }
                Err(err) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "cleanup temporary lease on failed create_object"
                    )]
                    let _ = self.node.release_object_lease(obj_lease_id);
                    Err(err)
                }
            }
        })
    }

    fn append_record(
        &self,
        req: AppendRecordRequest,
    ) -> FabricFuture<'_, Result<RecordId, FabricError>> {
        Box::pin(async move {
            let storage_epoch = StorageEpoch::from_unix_ms(self.node.env().wall_clock_ms());
            let plaintext = RecordPlaintextV1::append(
                storage_epoch,
                req.subkey,
                req.payload,
                req.retained_refs,
            )?;
            self.commit_local_record(req.domain, req.object, req.parents, plaintext)
                .await
        })
    }

    fn read_tips(
        &self,
        query: TipsQuery,
    ) -> FabricFuture<'_, Result<RecordSummaryPage, FabricError>> {
        Box::pin(async move { Ok(self.node.read_tips(query)?) })
    }

    fn get_record(
        &self,
        domain: AccessDomainId,
        record: RecordId,
    ) -> FabricFuture<'_, Result<Option<OpenedRecord>, FabricError>> {
        Box::pin(async move {
            Ok(self.node.get_record_async(domain, record).await?.map(
                |(signed, plaintext, scope, causal_height)| OpenedRecord {
                    record_id: record,
                    signed,
                    plaintext,
                    scope,
                    causal_height,
                },
            ))
        })
    }

    fn list_object_records(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> FabricFuture<'_, Result<Vec<OpenedRecord>, FabricError>> {
        Box::pin(async move {
            let list = self.node.object_records_async(domain, object).await?;
            Ok(list
                .into_iter()
                .map(|r| OpenedRecord {
                    record_id: r.record_id,
                    signed: r.signed,
                    plaintext: r.plaintext,
                    scope: r.scope,
                    causal_height: r.causal_height,
                })
                .collect())
        })
    }

    fn begin_blob_write(
        &self,
        domain: AccessDomainId,
        policy: BlobCompressionPolicy,
    ) -> FabricFuture<'_, Result<BlobWriteSessionId, FabricError>> {
        Box::pin(async move { Ok(self.node.begin_blob_write(domain, policy)?) })
    }

    fn write_blob_chunk(
        &self,
        session: BlobWriteSessionId,
        chunk: Bytes,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.write_blob_chunk(session, &chunk).await?) })
    }

    fn commit_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> FabricFuture<'_, Result<BlobRef, FabricError>> {
        Box::pin(async move {
            let (blob, lease_id) = self.node.commit_blob_write(session).await?;
            let chunk_ids = blob.chunk_ids();
            if chunk_ids.is_empty() {
                // 0-byte blob has no chunks to protect; release temporary lease immediately.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort release of empty blob temporary lease"
                )]
                let _ = self.node.release_object_lease(lease_id);
            } else if let Ok(mut st) = self.state.lock() {
                st.pending_blob_leases
                    .entry(chunk_ids)
                    .or_default()
                    .push(lease_id);
            }
            Ok(blob)
        })
    }

    fn abort_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.abort_blob_write(session)?) })
    }

    fn read_blob_range(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> FabricFuture<'_, Result<Vec<u8>, FabricError>> {
        let blob = blob.clone();
        Box::pin(async move { Ok(self.node.read_blob_range(&blob, offset, len).await?) })
    }

    fn watch(&self) -> broadcast::Receiver<FabricEvent> {
        self.events_tx.subscribe()
    }

    fn publish_ephemeral(
        &self,
        req: EphemeralPublishRequest,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let role = self
                .node
                .effective_role(req.domain, dev.user_id())?
                .ok_or(FabricError::Unauthorized)?;
            if let EphemeralTarget::EditDelta { object: obj_id } = req.target {
                if !role.can_edit() {
                    return Err(FabricError::Unauthorized);
                }
                if !self
                    .node
                    .can_user_edit_object(req.domain, obj_id, dev.user_id())?
                {
                    return Err(FabricError::Unauthorized);
                }
            }
            if self.is_domain_barrier_active(req.domain)? {
                return Err(FabricError::Unauthorized);
            }
            let frame = GossipFrameV1::sign_ephemeral(
                req.domain,
                req.target,
                req.channel,
                req.payload,
                &dev,
            );
            self.broadcast_gossip_frame(req.domain, &frame).await
        })
    }

    fn store_id(&self) -> [u8; 32] {
        self.node.store_id_bytes()
    }

    fn local_kv_get<'a>(
        &'a self,
        key: &'a [u8],
    ) -> FabricFuture<'a, Result<Option<Vec<u8>>, FabricError>> {
        Box::pin(async move { Ok(self.node.get_sealed_local_kv(key).await?) })
    }

    fn local_kv_put<'a>(
        &'a self,
        key: &'a [u8],
        value: &'a [u8],
    ) -> FabricFuture<'a, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.put_sealed_local_kv(key, value).await?) })
    }

    fn local_kv_delete<'a>(&'a self, key: &'a [u8]) -> FabricFuture<'a, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.delete_sealed_local_kv(key).await?) })
    }

    fn set_area_of_interest(
        &self,
        aoi: AreaOfInterest,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            if let Ok(mut st) = self.state.lock() {
                let next_ver = st
                    .aoi
                    .get(&aoi.domain)
                    .map_or(1, |(v, _)| v.saturating_add(1));
                st.aoi.insert(aoi.domain, (next_ver, aoi.scope));
                st.converged_shared.retain(|(_, d), _| *d != aoi.domain);
            }
            Ok(())
        })
    }

    fn sync_progress(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<DomainSyncProgressSnapshot, FabricError>> {
        Box::pin(async move {
            let (pending, total, has_peers) = self
                .state
                .lock()
                .map(|st| {
                    let all: Vec<_> = st
                        .obligations
                        .values()
                        .filter(|o| o.domain == domain)
                        .collect();
                    let done = all.iter().filter(|o| o.satisfied).count() as u64;
                    (
                        (all.len() as u64).saturating_sub(done),
                        all.len() as u64,
                        !st.known_peers.is_empty(),
                    )
                })
                .unwrap_or((0, 0, false));
            let phase = if pending > 0 && has_peers {
                DomainSyncPhase::SyncingMetadata
            } else {
                DomainSyncPhase::Idle
            };
            let meta = if has_peers {
                ProgressCounter::new(total.saturating_sub(pending), pending)
            } else {
                ProgressCounter::new(total, 0)
            };
            Ok(DomainSyncProgressSnapshot {
                domain,
                phase,
                meta,
                files: ProgressCounter::default(),
                bytes: ProgressCounter::default(),
            })
        })
    }

    fn trigger_sync(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            self.reconcile_obligations().await?;
            let domains = self.node.list_domains()?;
            let peers: Vec<EndpointId> = self
                .state
                .lock()
                .map(|st| st.known_peers.iter().copied().collect())
                .unwrap_or_default();
            for domain in domains {
                for &peer in &peers {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort explicit sync trigger across known peers"
                    )]
                    let _ = self.sync_with_peer(peer, domain).await;
                }
            }
            Ok(())
        })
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

        // Reboot at v1 succeeds.
        let fab2 = FabricNode::boot(Arc::clone(&local), PeerCaps::default())
            .await
            .expect("reboot fabric v1");
        drop(fab2);

        // Simulate newer fabric store version = 2.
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

        // Corrupt bytes fail closed as Store error.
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

        // Missing fabric_store_version when a fabric bucket already has rows must fail closed.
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
