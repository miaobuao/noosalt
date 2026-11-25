//! L3 Event-Driven Fabric engine (`FabricNode`, Stage 2A pure backbone without `Drop`):
//! - Bidirectional Ed25519 `PeerLink` handshake over L2 `RawNetPort`
//! - E2EE Gossip Pub/Sub (3 frames: `RecordPush`, `StateDigest`, `Ephemeral`)
//! - `Sync` + `Fetch` with Shared AOI intersection $S$ convergence cache & immediate invalidation
//! - Atomic durable `SyncObligation` persistence in `FabricKv` (survives crash/restart & silent drops)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, AeadBox, AlpnId, BlobChunkId,
    BlobCompressionPolicy, BlobRef, BlobWriteSessionId, CanonicalSet, ContentHash, Decoder,
    DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1, DomainGenesisV1,
    Ed25519Signature, Encoder, EndpointId, FabricKvOp, GcStepOutcome, HandshakeAuth,
    HandshakeHello, HistorySealV1, KernelError, LeaseId, LocalNode, LocalWorkEntry,
    MAX_INLINE_SEAL_RECORDS, MeshEvent, NodeError, ObjectGenesisV1, ObjectId, ObjectLease,
    ObjectNonce, PhaseSecret, RecordBodyV1, RecordContextV1, RecordId, RecordPayloadV1,
    RecordPlaintextV1, RecordSummaryPage, RetentionPinRequest, RetentionRef, Role, SchemaVersion,
    SignedRecordV1, StorageEpoch, TakeoverProof, TipsQuery, TopicId, UserId, WireValue,
    aead_decrypt, aead_encrypt, derive_content_hash, derive_history_seal_root, derive_topic_keys,
    domain_separated_hash, hpke_seal,
};
use tokio::sync::{Mutex as AsyncMutex, broadcast};
use zeroize::Zeroizing;

use crate::ceremonies::CeremonyRuntimeState;
use crate::drop::DropSubsystemState;
use crate::facade::{
    AppendRecordRequest, ApproverPairingPhase, ApproverPairingSnapshot, AreaOfInterest,
    DomainGenesisSpec, DomainInfoSnapshot, DomainSyncPhase, DomainSyncProgressSnapshot,
    EnrolleePairingSnapshot, EphemeralMessage, EphemeralPublishRequest, FabricEvent, FabricFacade,
    FabricFuture, FabricNodeStatus, OpenedRecord, PendingInvitationSnapshot,
};
use crate::wire::{
    AckCoverageKind, DurableAckV1, EphemeralClass, GossipFrameV1, PEER_LINK_ALPN, PeerCaps,
    PeerLinkReq, PeerLinkResp, StorageClass, SyncResponsePayload, VerifiedFabricPeerLink,
};

const FABRIC_BUCKET_OBLIGATIONS: u8 = 1;
const PURPOSE_SYNC_PHASE_SECRET_INFO: &[u8] = b"noosalt/sync-phase-secret-info/v1";
const PURPOSE_SYNC_PHASE_SECRET_AAD: &[u8] = b"noosalt/sync-phase-secret-aad/v1";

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
    RoutedToLocalWork(KernelError),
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
    pub requires_blobs: bool,
    pub satisfied: bool,
}

impl WireValue for SyncObligationEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.record_id.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        encoder.boolean(self.requires_blobs);
        encoder.boolean(self.satisfied);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, node_substrate::DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            record_id: RecordId::decode(decoder)?,
            domain: AccessDomainId::decode(decoder)?,
            object: ObjectId::decode(decoder)?,
            requires_blobs: decoder.boolean()?,
            satisfied: decoder.boolean()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ConvergedSharedCache {
    shared_scope_hash: ContentHash,
    shared_objects: Option<CanonicalSet<ObjectId>>,
    peer_control_head: DomainControlId,
    peer_aoi_version: u64,
    local_aoi_version: u64,
    peer_digest: ContentHash,
    converged_shared_root: ContentHash,
}

#[derive(Default)]
struct FabricRuntimeState {
    known_peers: BTreeSet<EndpointId>,
    /// Active topic mapping: `TopicId -> (AccessDomainId, DomainControlId, SymmetricKey)`.
    active_topics: BTreeMap<
        TopicId,
        (
            AccessDomainId,
            DomainControlId,
            node_substrate::SymmetricKey,
        ),
    >,
    domain_topic: BTreeMap<AccessDomainId, (TopicId, node_substrate::SymmetricKey)>,
    /// Local AreaOfInterest per domain + monotonic version.
    aoi: BTreeMap<AccessDomainId, (u64, Option<CanonicalSet<ObjectId>>)>,
    /// Shared AOI intersection $S$ convergence cache.
    converged_shared: BTreeMap<(EndpointId, AccessDomainId), ConvergedSharedCache>,
    /// Durable SyncObligations mirrored in memory and persisted in `FabricKv`.
    obligations: BTreeMap<RecordId, SyncObligationEntry>,
    /// Last received durable acks per `(peer, domain)`.
    peer_acks: BTreeMap<(EndpointId, AccessDomainId), DurableAckV1>,
    /// Automatic runtime ObjectLeases bridging `commit_blob_write -> admit_record` (P0-1).
    pending_blob_leases: BTreeMap<Vec<BlobChunkId>, LeaseId>,
    /// Automatic runtime ObjectLeases bridging `create_object -> link_child_in_dir / SetDomainRoot` (P0-1 / P1-4.1).
    pending_object_leases: BTreeMap<(AccessDomainId, ObjectId), LeaseId>,
}

pub struct FabricNode {
    pub(crate) node: Arc<LocalNode>,
    pub(crate) caps: PeerCaps,
    state: Mutex<FabricRuntimeState>,
    pub(crate) drop: Mutex<DropSubsystemState>,
    pub(crate) ceremonies: Mutex<CeremonyRuntimeState>,
    pub(crate) drop_write_gate: AsyncMutex<()>,
    pub(crate) drop_recv_gate: AsyncMutex<()>,
    pub(crate) events_tx: broadcast::Sender<FabricEvent>,
}

impl FabricNode {
    /// Boots L3 `FabricNode` over an L2 `LocalNode`, automatically recovering all durable
    /// `SyncObligation` entries and isolated `Drop` subsystem state from `FabricKv` after crash/restart (`INV-17` / `INV-25`).
    pub async fn boot(node: Arc<LocalNode>, caps: PeerCaps) -> Result<Arc<Self>, FabricError> {
        let (events_tx, _) = broadcast::channel(512);
        let mut st = FabricRuntimeState::default();

        // Recover durable SyncObligations from FabricKv
        let kv = node.fabric_kv();
        let mut cursor = None;
        loop {
            let page = kv
                .scan_prefix(FABRIC_BUCKET_OBLIGATIONS, Vec::new(), cursor, 256)
                .await?;
            for (_, val) in page.entries {
                if let Ok(entry) = SyncObligationEntry::from_canonical_bytes(&val) {
                    st.obligations.insert(entry.record_id, entry);
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        let fabric = Arc::new(Self {
            node,
            caps,
            state: Mutex::new(st),
            drop: Mutex::new(DropSubsystemState::with_default_quota()),
            ceremonies: Mutex::new(CeremonyRuntimeState::default()),
            drop_write_gate: AsyncMutex::new(()),
            drop_recv_gate: AsyncMutex::new(()),
            events_tx,
        });

        // Recover isolated Drop custodian items, cursors, PendingDependency queue, and OfflineDeliveryObligations
        fabric.boot_drop_subsystem().await?;

        // Rejoin gossip topics for all recovered domains
        for domain in fabric.node.list_domains()? {
            fabric.join_domain_topic(domain).await?;
        }
        Ok(fabric)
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

    /// Joins the current `PhaseSecret`-derived E2EE topic for `domain`.
    pub async fn join_domain_topic(&self, domain: AccessDomainId) -> Result<(), FabricError> {
        let Some(dom_state) = self.node.domain_state(domain)? else {
            return Ok(());
        };
        let Some(secret) = self.node.domain_phase_secret(domain, dom_state.head)? else {
            return Ok(());
        };
        let (topic_id, aead_key) = derive_topic_keys(domain, &secret).map_err(KernelError::from)?;
        let peers: Vec<EndpointId> = self
            .state
            .lock()
            .map(|st| st.known_peers.iter().copied().collect())
            .unwrap_or_default();
        let old_topic = if let Ok(mut st) = self.state.lock() {
            let prev = st.domain_topic.get(&domain).map(|(t, _)| *t);
            if let Some(old_t) = prev
                && old_t != topic_id
            {
                st.active_topics.remove(&old_t);
            }
            st.active_topics
                .insert(topic_id, (domain, dom_state.head, aead_key.clone()));
            st.domain_topic.insert(domain, (topic_id, aead_key));
            prev.filter(|&t| t != topic_id)
        } else {
            None
        };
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
    /// belongs to `scope_objects` (`None` = entire domain).
    fn compute_scoped_root(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<(ContentHash, ContentHash), FabricError> {
        let mut scope_enc = Encoder::default();
        domain.encode(&mut scope_enc);
        scope_enc.option(scope_objects);
        let scope_hash = derive_content_hash(&scope_enc.into_bytes());

        let records = self.node.domain_records(domain)?;
        let mut ids: Vec<RecordId> = records
            .into_iter()
            .filter(|r| scope_objects.is_none_or(|set| set.contains(&r.context.object)))
            .map(|r| r.record_id())
            .collect();
        ids.sort();
        ids.dedup();

        let mut root_enc = Encoder::default();
        root_enc.array(ids.len() as u64);
        for id in ids {
            id.encode(&mut root_enc);
        }
        let sync_root = derive_content_hash(&root_enc.into_bytes());
        Ok((scope_hash, sync_root))
    }

    fn intersect_aoi(
        local: Option<&CanonicalSet<ObjectId>>,
        remote: Option<&CanonicalSet<ObjectId>>,
    ) -> Option<CanonicalSet<ObjectId>> {
        match (local, remote) {
            (None, None) => None,
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (Some(a), Some(b)) => {
                let common: Vec<ObjectId> = a.iter().filter(|id| b.contains(id)).copied().collect();
                Some(CanonicalSet::new(common))
            }
        }
    }

    fn invalidate_shared_cache_for_object(&self, domain: AccessDomainId, object: ObjectId) {
        if let Ok(mut st) = self.state.lock() {
            // Invalidate converged_shared_root immediately for any peer whose shared intersection S contains `object`!
            st.converged_shared.retain(|(_, d), cache| {
                if *d != domain {
                    return true;
                }
                cache
                    .shared_objects
                    .as_ref()
                    .is_some_and(|set| !set.contains(&object))
            });
        }
    }

    async fn broadcast_gossip_frame(
        &self,
        domain: AccessDomainId,
        frame: &GossipFrameV1,
    ) -> Result<(), FabricError> {
        let topic_info = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.domain_topic.get(&domain).cloned());
        let Some((topic_id, key)) = topic_info else {
            return Ok(());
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
            .unwrap_or((0, None));
        let (aoi_scope_hash, scoped_sync_root) =
            self.compute_scoped_root(domain, local_aoi.as_ref())?;
        let digest = GossipFrameV1::StateDigest {
            domain,
            control_head: dom.head,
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
        while let Some(inbound) = net.accept_raw_stream().await {
            let handler = Arc::clone(&self);
            #[cfg(not(target_arch = "wasm32"))]
            tokio::spawn(async move {
                if let Err(err) = handler.handle_inbound_stream(inbound).await {
                    let _ = err;
                }
            });
            #[cfg(target_arch = "wasm32")]
            if let Err(err) = handler.handle_inbound_stream(inbound).await {
                let _ = err;
            }
        }
    }

    /// Processes one inbound `MeshEvent` (exposed for deterministic single-threaded DST event pumps).
    pub async fn process_mesh_event(&self, event: MeshEvent) -> Result<(), FabricError> {
        self.handle_mesh_event(event).await
    }

    /// Portable async loop draining inbound `RawNetPort` mesh events (for `node-bootstrap` on native & Web).
    pub async fn run_mesh_event_loop(self: Arc<Self>) {
        let net = self.node.raw_net();
        while let Some(event) = net.next_mesh_event().await {
            if let Err(err) = self.handle_mesh_event(event).await {
                let _ = err;
            }
        }
    }

    async fn handle_inbound_stream(
        &self,
        inbound: node_substrate::InboundRawStream,
    ) -> Result<(), FabricError> {
        match inbound.alpn.0.as_slice() {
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
        // Step 1: Receive Client Hello -> run L2/L1 bidirectional Ed25519 handshake!
        let Some(hello_bytes) = inbound
            .stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Ok(());
        };
        let client_hello =
            HandshakeHello::from_canonical_bytes(&hello_bytes).map_err(KernelError::from)?;
        let _client_caps =
            PeerCaps::from_canonical_bytes(&client_hello.peer_meta).map_err(KernelError::from)?;
        let (responder, server_auth) = self
            .node
            .respond_handshake(self.caps.to_canonical_bytes(), client_hello)?;
        inbound
            .stream
            .send_frame(Bytes::from(server_auth.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let Some(client_sig_bytes) = inbound
            .stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Ok(());
        };
        let client_sig =
            Ed25519Signature::from_canonical_bytes(&client_sig_bytes).map_err(KernelError::from)?;
        let verified = self
            .node
            .finish_responder_handshake(responder, &client_sig)?;

        // Step 2: Receive authenticated PeerLinkReq (`Sync`, `FetchChunks`, `DropPut`, or `DropSubscribe`)
        let Some(req_bytes) = inbound
            .stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Ok(());
        };
        let req = PeerLinkReq::from_canonical_bytes(&req_bytes).map_err(KernelError::from)?;
        if let PeerLinkReq::DropSubscribe {
            parent_domain,
            subscriptions,
        } = req
        {
            return self
                .handle_drop_subscribe_stream(
                    verified.peer,
                    inbound.stream,
                    parent_domain,
                    subscriptions,
                )
                .await;
        }
        let resp = self.process_peer_request(verified.peer, req).await?;
        inbound
            .stream
            .send_frame(Bytes::from(resp.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        inbound.stream.close().await;
        Ok(())
    }

    async fn process_peer_request(
        &self,
        peer: node_substrate::DeviceRef,
        req: PeerLinkReq,
    ) -> Result<PeerLinkResp, FabricError> {
        match req {
            PeerLinkReq::Sync {
                domain,
                aoi_objects,
                known_record_ids,
                offered_records,
                offered_domain_controls,
                offered_user_controls,
            } => {
                // Apply offered user controls first (enables learning new devices)
                for uc in offered_user_controls {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort gossip/sync intake of peer user controls"
                    )]
                    let _ = self.node.apply_user_control(uc).await;
                }
                // Only accept domain controls belonging to `domain` or its parent anchor!
                let parent_domain = self
                    .node
                    .domain_state(domain)?
                    .and_then(|d| d.genesis.parent_domain);
                for dc in offered_domain_controls {
                    let dc_domain = dc.domain;
                    if dc_domain != domain && Some(dc_domain) != parent_domain {
                        continue;
                    }
                    if let Ok(head) = self.node.apply_domain_control(dc).await {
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
                // Check peer's effective authorization in `domain` (INV-26: domain-scoped check!)
                if self.node.effective_role(domain, peer.user)?.is_none() {
                    return Ok(PeerLinkResp::Unauthorized);
                }

                // Admit any offered records in causal order
                let mut pending = offered_records;
                for _ in 0..8 {
                    if pending.is_empty() {
                        break;
                    }
                    let mut next_pending = Vec::new();
                    let mut progressed = false;
                    for rec in pending {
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
                                progressed = true;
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

                // Compute intersection S = local_aoi \cap remote_aoi
                let (local_aoi_version, local_aoi) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).cloned())
                    .unwrap_or((0, None));
                let shared_s = Self::intersect_aoi(local_aoi.as_ref(), aoi_objects.as_ref());
                let (shared_scope_hash, shared_scope_root) =
                    self.compute_scoped_root(domain, shared_s.as_ref())?;
                let (_, peer_aoi_digest) = self.compute_scoped_root(domain, local_aoi.as_ref())?;

                // Return records missing from requester within shared_s
                let all_local_records = self.node.domain_records(domain)?;
                let missing_records: Vec<SignedRecordV1> = all_local_records
                    .into_iter()
                    .filter(|r| {
                        shared_s
                            .as_ref()
                            .is_none_or(|set| set.contains(&r.context.object))
                            && !known_record_ids.contains(&r.record_id())
                    })
                    .collect();

                // Collect LIVE blob chunks referenced in shared_s and verify local residency +
                // register a domain-agnostic L2 RetentionPin BEFORE issuing FullClosureWithBlobs DurableAckV1 (D2)!
                let (all_blobs_present, shared_chunks) = self
                    .collect_blobs_for_domain(domain, shared_s.as_ref())
                    .await?;
                let dev = self.node.local_device()?;
                let default_ttl_ms = 3_600_000u64;
                let durable_ack = if self.caps.storage_class == StorageClass::Ephemeral {
                    None
                } else if all_blobs_present {
                    if !shared_chunks.is_empty() {
                        let pin_id = RecordId::from_bytes(*shared_scope_root.as_bytes());
                        match self
                            .node
                            .pin_retention(
                                RetentionPinRequest {
                                    pin_id,
                                    protected_chunks: shared_chunks,
                                    ttl_ms: default_ttl_ms,
                                },
                                Vec::new(),
                            )
                            .await
                        {
                            Ok(receipt) => Some(DurableAckV1::sign(
                                &dev,
                                domain,
                                shared_scope_root,
                                AckCoverageKind::FullClosureWithBlobs,
                                receipt.remaining_ttl_ms,
                            )),
                            Err(_) => Some(DurableAckV1::sign(
                                &dev,
                                domain,
                                shared_scope_root,
                                AckCoverageKind::RecordsOnly,
                                default_ttl_ms,
                            )),
                        }
                    } else {
                        Some(DurableAckV1::sign(
                            &dev,
                            domain,
                            shared_scope_root,
                            AckCoverageKind::FullClosureWithBlobs,
                            default_ttl_ms,
                        ))
                    }
                } else {
                    Some(DurableAckV1::sign(
                        &dev,
                        domain,
                        shared_scope_root,
                        AckCoverageKind::RecordsOnly,
                        default_ttl_ms,
                    ))
                };

                // Also include parent domain control chain if `domain` is a managed child domain
                let mut domain_controls = Vec::new();
                let mut phase_secret_envelopes = Vec::new();
                let dom_opt = self.node.domain_state(domain)?;
                let remote_control_head = dom_opt.as_ref().map(|d| d.head);
                if let Some(dom) = dom_opt {
                    let parent_state = match dom.genesis.parent_domain {
                        Some(pid) => {
                            domain_controls.extend(self.node.domain_control_records(pid)?);
                            self.node.domain_state(pid)?
                        }
                        None => None,
                    };
                    // S3: HPKE-seal rotated PhaseSecrets for the verified active member device
                    // ONLY for phases where `peer.user` was genuinely an authorized member!
                    if let Some(peer_hpke) = self.node.active_device_hpke_key(peer)? {
                        let mut phases_to_seal = BTreeSet::new();
                        phases_to_seal.insert(dom.head);
                        for rec in &missing_records {
                            phases_to_seal.insert(rec.context.policy_phase);
                        }
                        for phase_cid in phases_to_seal.into_iter().take(64) {
                            let authorized_at_phase = dom
                                .effective_role_at_phase(
                                    peer.user,
                                    phase_cid,
                                    parent_state.as_ref(),
                                )
                                .is_some();
                            if !authorized_at_phase {
                                continue;
                            }
                            if let Some(secret) =
                                self.node.domain_phase_secret(domain, phase_cid)?
                            {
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
                                    phase_secret_envelopes.push((phase_cid, boxed));
                                }
                            }
                        }
                    }
                    domain_controls.extend(dom.control_records);
                }

                Ok(PeerLinkResp::Sync(Box::new(SyncResponsePayload {
                    user_controls: self.node.domain_member_user_controls(domain)?,
                    domain_controls,
                    missing_records,
                    remote_control_head,
                    shared_scope_hash,
                    shared_scope_root,
                    shared_objects: shared_s,
                    peer_aoi_digest,
                    remote_aoi_version: local_aoi_version,
                    durable_ack,
                    phase_secret_envelopes,
                })))
            }
            PeerLinkReq::FetchChunks { domain, chunk_ids } => {
                if self.node.effective_role(domain, peer.user)?.is_none() {
                    return Ok(PeerLinkResp::Unauthorized);
                }
                let mut chunks = Vec::new();
                for id in chunk_ids {
                    if self.node.domain_owns_blob_chunk(domain, id)?
                        && let Some(raw) = self.node.get_raw_blob_chunk(id).await?
                    {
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
        }
    }

    async fn collect_blobs_for_domain(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<(bool, BTreeSet<BlobChunkId>), FabricError> {
        let needed = self.node.domain_live_blob_chunks(domain, scope_objects)?;
        if needed.is_empty() {
            return Ok((true, needed));
        }
        let ids: Vec<BlobChunkId> = needed.iter().copied().collect();
        let present = self.node.has_blob_chunks(&ids).await?;
        Ok((present.into_iter().all(|b| b), needed))
    }

    pub(crate) async fn open_authenticated_peer_stream(
        &self,
        peer: EndpointId,
    ) -> Result<(VerifiedFabricPeerLink, Box<dyn node_substrate::ByteStream>), FabricError> {
        let stream = self
            .node
            .raw_net()
            .open_raw_stream(peer, AlpnId::from_bytes(PEER_LINK_ALPN))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        // Bidirectional Ed25519 PeerLink handshake
        let (initiator, client_hello) =
            self.node.start_handshake(self.caps.to_canonical_bytes())?;
        stream
            .send_frame(Bytes::from(client_hello.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let server_auth_bytes = stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
            .ok_or_else(|| FabricError::Transport("handshake closed".into()))?;
        let server_auth =
            HandshakeAuth::from_canonical_bytes(&server_auth_bytes).map_err(KernelError::from)?;
        let (verified, client_sig) = self
            .node
            .finish_initiator_handshake(initiator, &server_auth)?;
        let peer_caps =
            PeerCaps::from_canonical_bytes(&verified.peer_meta).map_err(KernelError::from)?;
        stream
            .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        Ok((
            VerifiedFabricPeerLink {
                peer: verified.peer,
                caps: peer_caps,
            },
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
        let resp_bytes = stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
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

    /// Executes an authenticated `Sync` (+ on-demand `Fetch` for missing Blob chunks) with `peer`
    /// for `domain`, updating the Shared AOI $S$ convergence cache and satisfying `SyncObligation`s.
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
                .effective_role(domain, verified.peer.user)?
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
            .unwrap_or((0, None));
        let known_ids = self.node.domain_record_ids(domain)?;
        let offered_records: Vec<SignedRecordV1> = self
            .node
            .domain_records(domain)?
            .into_iter()
            .filter(|r| {
                local_aoi
                    .as_ref()
                    .is_none_or(|set| set.contains(&r.context.object))
            })
            .collect();

        let mut offered_domain_controls = Vec::new();
        if let Some(dom) = self.node.domain_state(domain)? {
            if let Some(pid) = dom.genesis.parent_domain {
                offered_domain_controls.extend(self.node.domain_control_records(pid)?);
            }
            offered_domain_controls.extend(dom.control_records);
        }

        let req = PeerLinkReq::Sync {
            domain,
            aoi_objects: local_aoi.clone(),
            known_record_ids: CanonicalSet::new(known_ids.into_iter().collect()),
            offered_records,
            offered_domain_controls,
            offered_user_controls: self.node.domain_member_user_controls(domain)?,
        };
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let resp_bytes = stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
            .ok_or_else(|| FabricError::Transport("stream closed before response".into()))?;
        stream.close().await;
        let resp = PeerLinkResp::from_canonical_bytes(&resp_bytes).map_err(KernelError::from)?;
        let PeerLinkResp::Sync(sync_payload) = resp else {
            return Err(FabricError::Unauthorized);
        };
        let SyncResponsePayload {
            user_controls,
            domain_controls,
            missing_records,
            remote_control_head,
            shared_scope_hash,
            shared_scope_root,
            shared_objects,
            peer_aoi_digest,
            remote_aoi_version,
            durable_ack,
            phase_secret_envelopes,
        } = *sync_payload;

        for uc in user_controls {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort intake of already-known or future user control records"
            )]
            let _ = self.node.apply_user_control(uc).await;
        }
        for dc in domain_controls {
            if let Ok(head) = self.node.apply_domain_control(dc).await {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self
                    .events_tx
                    .send(FabricEvent::DomainControlUpdated { domain, head });
            }
        }

        // S3: Open any HPKE-sealed rotated PhaseSecrets BEFORE admitting missing_records!
        if !phase_secret_envelopes.is_empty()
            && let Ok(local_dev) = self.node.local_device()
        {
            let mut secrets_updated = false;
            let local_ref = local_dev.device_ref();
            for (phase_cid, hpke_box) in phase_secret_envelopes {
                if self.node.domain_phase_secret(domain, phase_cid)?.is_some() {
                    continue;
                }
                let aad = sync_phase_secret_aad(domain, phase_cid, local_ref);
                if let Ok(plain) =
                    local_dev
                        .hpke_key
                        .open(&hpke_box, PURPOSE_SYNC_PHASE_SECRET_INFO, &aad)
                    && let Ok(raw) = <[u8; 32]>::try_from(plain.as_slice())
                    && self
                        .node
                        .register_phase_secret(domain, phase_cid, PhaseSecret::from_bytes(raw))
                        .await
                        .is_ok()
                {
                    secrets_updated = true;
                }
            }
            if secrets_updated {
                self.join_domain_topic(domain).await?;
            }
        }

        // Admit pulled records & collect any missing blob chunk IDs
        let mut needed_chunks = BTreeSet::new();
        let mut pending = missing_records;
        for _ in 0..8 {
            if pending.is_empty() {
                break;
            }
            let mut next_pending = Vec::new();
            let mut progressed = false;
            for rec in pending {
                let obj_id = rec.context.object;
                let rid = rec.record_id();
                match self
                    .node
                    .admit_record_with_fabric_ops(rec.clone(), AdmissionOrigin::Remote, Vec::new())
                    .await?
                {
                    AcceptOutcome::Admitted { record_id, .. } => {
                        progressed = true;
                        if let Some((_, pt, _, _)) = self.node.get_record(domain, rid)? {
                            for r in pt.retained_refs.iter() {
                                if let RetentionRef::Blob(blob) = r {
                                    for cid in blob.chunk_ids() {
                                        needed_chunks.insert(cid);
                                    }
                                }
                            }
                        }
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

        // Pull missing Blob chunks via FetchChunks
        if !needed_chunks.is_empty() {
            let ids: Vec<BlobChunkId> = needed_chunks.into_iter().collect();
            let has = self.node.has_blob_chunks(&ids).await?;
            let missing_chunks: Vec<BlobChunkId> = ids
                .into_iter()
                .zip(has)
                .filter(|(_, present)| !present)
                .map(|(id, _)| id)
                .collect();
            if !missing_chunks.is_empty() {
                self.fetch_chunks_from_peer(peer, domain, missing_chunks)
                    .await?;
            }
        }

        // Update Shared AOI intersection $S$ convergence cache ONLY when root_A(S) == root_B(S)!
        let (_, local_shared_root_after) =
            self.compute_scoped_root(domain, shared_objects.as_ref())?;
        let converged_in_shared = local_shared_root_after == shared_scope_root;
        let shared_objects_for_obl = shared_objects.clone();

        // Check DurableAckV1 honesty (D2 / Assertion #3 / #13 & P1-4.2 monotonic TTL):
        // Ephemeral peers, unconverged roots, out-of-scope objects, or RecordsOnly acks NEVER
        // discharge durable / FullClosureWithBlobs obligations!
        let mut satisfied_ops = Vec::new();
        if let Ok(mut st) = self.state.lock() {
            if converged_in_shared
                && verified.caps.storage_class != StorageClass::Ephemeral
                && let Some(ref ack) = durable_ack
                && ack.ack_node == verified.peer
                && ack.verify()
                && ack.domain == domain
                && ack.frontier_root == shared_scope_root
                && ack.ttl_ms > 0
            {
                st.peer_acks.insert((peer, domain), ack.clone());
                for obl in st.obligations.values_mut() {
                    if obl.domain != domain || obl.satisfied {
                        continue;
                    }
                    if !shared_objects
                        .as_ref()
                        .is_none_or(|set| set.contains(&obl.object))
                    {
                        continue;
                    }
                    let coverage_ok = !obl.requires_blobs
                        || ack.coverage == AckCoverageKind::FullClosureWithBlobs;
                    if coverage_ok {
                        obl.satisfied = true;
                        satisfied_ops.push(FabricKvOp::Put {
                            bucket: FABRIC_BUCKET_OBLIGATIONS,
                            key: obl.record_id.as_bytes().to_vec(),
                            value: Bytes::from(obl.to_canonical_bytes()),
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
                        shared_objects,
                        peer_control_head: remote_head,
                        peer_aoi_version: remote_aoi_version,
                        local_aoi_version,
                        peer_digest: peer_aoi_digest,
                        converged_shared_root: local_shared_root_after,
                    },
                );
            }
        }
        if !satisfied_ops.is_empty() {
            self.node.fabric_kv().commit(satisfied_ops).await?;
        }
        let _ = self.drain_pending_dependencies().await?;
        self.on_peer_sync_completed(
            peer,
            verified,
            domain,
            shared_objects_for_obl.as_ref(),
            converged_in_shared,
            shared_scope_root,
            durable_ack.as_ref(),
        )
        .await?;
        Ok(())
    }

    pub async fn fetch_chunks_from_peer(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    ) -> Result<(), FabricError> {
        let resp = self
            .send_peer_request(peer, PeerLinkReq::FetchChunks { domain, chunk_ids })
            .await?;
        if let PeerLinkResp::FetchChunks { chunks } = resp {
            for (id, raw) in chunks {
                self.node.put_raw_blob_chunk(id, Bytes::from(raw)).await?;
            }
        }
        Ok(())
    }

    /// Reconciles all pending durable `SyncObligation`s across known peers (recovers from offline
    /// partition, crash/restart, and silent Gossip drops without `Lagged`).
    pub async fn reconcile_obligations(&self) -> Result<(), FabricError> {
        let (domains, peers): (BTreeSet<AccessDomainId>, Vec<EndpointId>) = {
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
        for domain in domains {
            for &peer in &peers {
                if let Err(err) = self.sync_with_peer(peer, domain).await {
                    let _ = err;
                }
            }
        }
        Ok(())
    }

    async fn handle_mesh_event(&self, event: MeshEvent) -> Result<(), FabricError> {
        match event {
            MeshEvent::Message { topic, from, frame } => {
                let topic_entry = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.active_topics.get(&topic).cloned());
                let Some((domain, _phase, key)) = topic_entry else {
                    return Ok(());
                };
                let Ok(boxed) = AeadBox::from_canonical_bytes(&frame) else {
                    return Ok(());
                };
                let Ok(plain) = aead_decrypt(&key, &boxed, topic.as_bytes()) else {
                    return Ok(());
                };
                let Ok(gossip) = GossipFrameV1::from_canonical_bytes(&plain) else {
                    return Ok(());
                };
                match gossip {
                    GossipFrameV1::RecordPushFull(rec) => {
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
                                    for r in pt.retained_refs.iter() {
                                        if let RetentionRef::Blob(blob) = r {
                                            let ids = blob.chunk_ids();
                                            let has = self.node.has_blob_chunks(&ids).await?;
                                            for (cid, ok) in ids.into_iter().zip(has) {
                                                if !ok {
                                                    missing.push(cid);
                                                }
                                            }
                                        }
                                    }
                                    if !missing.is_empty() {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "best-effort eager fetch on gossip push; sync obligation reconciles on failure"
                                        )]
                                        let _ = self
                                            .fetch_chunks_from_peer(from, domain, missing)
                                            .await;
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
                                // Edge-triggered Sync to fill missing causal parent / control chain!
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort edge-triggered dependency backfill"
                                )]
                                let _ = self.sync_with_peer(from, domain).await;
                            }
                            AcceptOutcome::RoutedToLocalWork(_)
                            | AcceptOutcome::DeterministicallyRejected(_) => {}
                        }
                    }
                    GossipFrameV1::RecordPushAnnounce { record_id, .. } => {
                        if self.node.get_record(domain, record_id)?.is_none() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort announce pull; obligations reconcile on failure"
                            )]
                            let _ = self.sync_with_peer(from, domain).await;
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
                            return Ok(());
                        }
                        self.handle_inbound_state_digest(
                            from,
                            domain,
                            control_head,
                            aoi_version,
                            aoi_scope_hash,
                            scoped_sync_root,
                        )
                        .await?;
                    }
                    GossipFrameV1::Ephemeral {
                        class,
                        channel,
                        object,
                        author,
                        payload,
                        signature,
                    } => {
                        if !GossipFrameV1::verify_ephemeral_sig(
                            domain, class, &channel, object, author, &payload, &signature,
                        ) {
                            return Ok(());
                        }
                        if !self.node.is_device_active(author)? {
                            return Ok(());
                        }
                        let Some(role) = self.node.effective_role(domain, author.user)? else {
                            return Ok(());
                        };
                        // EditDelta strictly rejects read-only Viewer!
                        if class == EphemeralClass::EditDelta && !role.can_edit() {
                            return Ok(());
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
                                    class,
                                    object,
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
                    .and_then(|st| st.active_topics.get(&topic).cloned())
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
                    .and_then(|st| st.active_topics.get(&topic).cloned())
                {
                    let peers: Vec<EndpointId> = self
                        .state
                        .lock()
                        .map(|st| st.known_peers.iter().copied().collect())
                        .unwrap_or_default();
                    for p in peers {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort lag recovery sync across neighbors"
                        )]
                        let _ = self.sync_with_peer(p, domain).await;
                    }
                }
            }
            MeshEvent::NeighborDown { .. } | MeshEvent::NetworkChanged => {}
        }
        Ok(())
    }

    async fn handle_inbound_state_digest(
        &self,
        from: EndpointId,
        domain: AccessDomainId,
        peer_control_head: DomainControlId,
        peer_aoi_version: u64,
        peer_aoi_scope_hash: ContentHash,
        peer_scoped_root: ContentHash,
    ) -> Result<(), FabricError> {
        let Some(local_dom) = self.node.domain_state(domain)? else {
            return Ok(());
        };
        let (local_aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, None));
        let (local_scope_hash, local_scoped_root) =
            self.compute_scoped_root(domain, local_aoi.as_ref())?;

        // Fast path 1: exact same control head, AOI scope, and sync root -> ZERO Sync streams!
        if local_dom.head == peer_control_head
            && local_scope_hash == peer_aoi_scope_hash
            && local_scoped_root == peer_scoped_root
        {
            return Ok(());
        }

        // Fast path 2 (Assertion #7 & #15): Different AOI, check converged_shared_root cache!
        let cached = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.converged_shared.get(&(from, domain)).cloned());
        if let Some(c) = cached {
            let (_, current_local_shared_root) =
                self.compute_scoped_root(domain, c.shared_objects.as_ref())?;
            if c.peer_control_head == peer_control_head
                && c.peer_aoi_version == peer_aoi_version
                && c.local_aoi_version == local_aoi_version
                && c.peer_digest == peer_scoped_root
                && c.converged_shared_root == current_local_shared_root
                && local_dom.head == peer_control_head
            {
                return Ok(());
            }
        }

        // Otherwise reconcile via Sync!
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort digest-triggered reconciliation"
        )]
        let _ = self.sync_with_peer(from, domain).await;
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal single-transaction local record commit helper"
    )]
    async fn commit_local_record(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        parents: CanonicalSet<RecordId>,
        subkey: Option<node_substrate::SubkeyClaimV1>,
        content_root: ContentHash,
        body: RecordBodyV1,
        retained_refs: CanonicalSet<RetentionRef>,
    ) -> Result<RecordId, FabricError> {
        let dom = self
            .node
            .domain_state(domain)?
            .ok_or(KernelError::UnknownDomain)?;
        let phase = dom.head;
        let secret = self
            .node
            .domain_phase_secret(domain, phase)?
            .ok_or(KernelError::MissingPhaseSecret)?;
        let dev = self.node.local_device()?;
        let storage_epoch = StorageEpoch::from_unix_ms(self.node.env().wall_clock_ms());

        let context = RecordContextV1 {
            domain,
            object,
            author: dev.device_ref(),
            policy_phase: phase,
            parents,
            write_grant: None,
        };
        let plaintext = RecordPlaintextV1 {
            storage_epoch,
            subkey,
            content_root,
            body,
            retained_refs: retained_refs.clone(),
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

        let requires_blobs = retained_refs
            .iter()
            .any(|r| matches!(r, RetentionRef::Blob(_)));
        let obl = SyncObligationEntry {
            record_id,
            domain,
            object,
            requires_blobs,
            satisfied: false,
        };
        let fabric_op = FabricKvOp::Put {
            bucket: FABRIC_BUCKET_OBLIGATIONS,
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
                            if let Some(lid) = st.pending_blob_leases.remove(&blob.chunk_ids()) {
                                leases_to_release.push(lid);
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
                // Assertion #15: Immediately invalidate converged_shared_root for local writes in S!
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
        Box::pin(async move { Ok(self.node.local_device()?.user_id) })
    }

    fn status(&self) -> FabricFuture<'_, Result<FabricNodeStatus, FabricError>> {
        Box::pin(async move {
            let net = self.node.raw_net();
            Ok(FabricNodeStatus {
                unlocked: self.node.is_unlocked(),
                user: self.node.local_user_opt(),
                device: self.node.local_device_opt(),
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
            let user = self.node.local_device()?.user_id;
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
                    device: dev.device_id,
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
            let rec = self
                .node
                .apply_local_user_control(node_substrate::UserControlOp::RetireDevice { device })
                .await?;
            if device == local_dev.device_id {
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
                    if self.node.effective_role(domain, local_dev.user_id)? == Some(Role::Owner) {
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
                .map(|e| ApproverPairingSnapshot {
                    ceremony: e.ceremony,
                    phase: e.phase,
                    verified: matches!(
                        e.phase,
                        ApproverPairingPhase::Verified | ApproverPairingPhase::Approved
                    ),
                    candidate_user: e.candidate_user,
                    candidate_device: e.candidate_device,
                })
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
                entry.phase = ApproverPairingPhase::Rejected;
                ApproverPairingSnapshot {
                    ceremony: entry.ceremony,
                    phase: entry.phase,
                    verified: false,
                    candidate_user: entry.candidate_user,
                    candidate_device: entry.candidate_device,
                }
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
            let parent_anchor = match spec.parent_domain {
                None => None,
                Some(pid) => Some(
                    self.node
                        .domain_state(pid)?
                        .ok_or(KernelError::MissingParentControlAnchor)?
                        .head,
                ),
            };
            let genesis = DomainGenesisV1 {
                domain: spec.domain,
                visibility: spec.visibility,
                parent_domain: spec.parent_domain,
                parent_control_anchor: parent_anchor,
                founder: dev.user_id,
            };
            let record = DomainControlRecordV1::sign(
                spec.domain,
                None,
                0,
                0,
                parent_anchor,
                DomainControlOp::Genesis {
                    spec: genesis,
                    initial_members: spec.initial_members,
                },
                &dev,
            );
            let head = self.node.apply_domain_control(record).await?;
            let mut secret_bytes = [0u8; 32];
            self.node.env().fill_random(&mut secret_bytes);
            self.node
                .register_phase_secret(spec.domain, head, PhaseSecret::from_bytes(secret_bytes))
                .await?;
            self.join_domain_topic(spec.domain).await?;
            Ok(spec.domain)
        })
    }

    fn list_domains(&self) -> FabricFuture<'_, Result<Vec<AccessDomainId>, FabricError>> {
        Box::pin(async move { Ok(self.node.list_domains()?) })
    }

    fn domain_info(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Option<DomainInfoSnapshot>, FabricError>> {
        Box::pin(async move {
            let Some(dom) = self.node.domain_state(domain)? else {
                return Ok(None);
            };
            let parent_state = match dom.genesis.parent_domain {
                Some(pid) => self.node.domain_state(pid)?,
                None => None,
            };
            let local_user = self.node.local_user_opt();
            let local_role = match local_user {
                Some(u) => self.node.effective_role(domain, u)?,
                None => None,
            };
            let mut members = Vec::new();
            let mut removed_members = Vec::new();
            for (&u, &local_r) in &dom.members {
                match self.node.effective_role(domain, u)? {
                    Some(eff) => members.push((u, eff)),
                    None => {
                        let _ = local_r;
                        removed_members.push(u);
                    }
                }
            }
            let parent_access_blocked = local_user.is_some_and(|u| {
                dom.genesis.parent_domain.is_some()
                    && (dom.frozen
                        || dom.has_unrotated_parent_revocation(parent_state.as_ref())
                        || parent_state
                            .as_ref()
                            .is_some_and(|p| !p.members.contains_key(&u)))
            });
            let crypto_ready = self.node.domain_phase_secret(domain, dom.head)?.is_some();
            Ok(Some(DomainInfoSnapshot {
                domain,
                parent_domain: dom.genesis.parent_domain,
                owner: dom.current_owner,
                local_role,
                member_count: members.len() as u64,
                members,
                frozen: dom.frozen,
                parent_access_blocked,
                removed_members,
                domain_roots: dom.domain_roots.into_iter().collect(),
                label: dom.label,
                app_tag: dom.app_tag,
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
            let mut out = Vec::new();
            for d in self.node.list_domains()? {
                if let Some(info) = self.domain_info(d).await?
                    && info.parent_domain == Some(parent)
                    && (app_tag.is_none() || info.app_tag == app_tag)
                {
                    out.push(info);
                }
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
            let mut out = Vec::new();
            for &u in dom.members.keys() {
                if let Some(eff) = self.node.effective_role(domain, u)? {
                    out.push((u, eff));
                }
            }
            Ok(out)
        })
    }

    fn apply_domain_control(
        &self,
        domain: AccessDomainId,
        mut op: DomainControlOp,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let dom = self
                .node
                .domain_state(domain)?
                .ok_or(KernelError::UnknownDomain)?;
            let parent_state = match dom.genesis.parent_domain {
                None => None,
                Some(pid) => Some(
                    self.node
                        .domain_state(pid)?
                        .ok_or(KernelError::MissingParentControlAnchor)?,
                ),
            };
            let parent_anchor = parent_state.as_ref().map(|p| p.head);
            let existing_prev_secret = self.node.domain_phase_secret(domain, dom.head)?;

            let mut before_members = BTreeSet::new();
            for &u in dom.members.keys() {
                if self.node.effective_role(domain, u)?.is_some() {
                    before_members.insert(u);
                }
            }
            let parent_strips_member = dom.genesis.parent_domain.is_some()
                && parent_state
                    .as_ref()
                    .is_some_and(|p| dom.members.keys().any(|u| !p.members.contains_key(u)));
            let admit_without_history = matches!(
                &op,
                DomainControlOp::AdmitByGrant { grant_id, .. }
                    if dom
                        .join_grants
                        .get(grant_id)
                        .is_some_and(|g| !g.spec.include_history)
            );

            // Resolve base control, seq, owner_epoch, sealing & rotation policy (S2/S3/D3).
            let is_takeover = matches!(&op, DomainControlOp::ClaimTakeover { .. });
            let (mut prev_cid, mut next_seq, owner_epoch, must_rotate_secret, needs_seal) =
                match &mut op {
                    DomainControlOp::ClaimTakeover {
                        proof,
                        sealed_records,
                    } => {
                        let base_cid = match *proof {
                            TakeoverProof::DesignatedSuccessor => dom.head,
                            TakeoverProof::ParentArbitration {
                                parent_grant_control,
                            } => {
                                let target_epoch = dom.owner_epoch.saturating_add(1);
                                parent_state
                                    .as_ref()
                                    .and_then(|p| {
                                        p.child_takeover_grants.get(&(domain, target_epoch))
                                    })
                                    .filter(|g| g.grant_control_id == parent_grant_control)
                                    .map_or(dom.head, |g| g.base_control)
                            }
                        };
                        *sealed_records = CanonicalSet::default();
                        let base_idx = dom.seq_by_control.get(&base_cid).copied().unwrap_or(0);
                        let base_epoch = dom.epoch_by_control.get(&base_cid).copied().unwrap_or(0);
                        (
                            Some(base_cid),
                            (base_idx as u64).saturating_add(1),
                            base_epoch.saturating_add(1),
                            true,
                            true,
                        )
                    }
                    DomainControlOp::RemoveMember {
                        seal_prev_phase,
                        sealed_records,
                        ..
                    } => {
                        *seal_prev_phase = true;
                        *sealed_records = CanonicalSet::default();
                        (
                            Some(dom.head),
                            dom.control_records.len() as u64,
                            dom.owner_epoch,
                            true,
                            true,
                        )
                    }
                    DomainControlOp::AdvanceParentAnchor {
                        seal_prev_phase,
                        sealed_records,
                    } => {
                        if parent_strips_member {
                            *seal_prev_phase = true;
                        }
                        *sealed_records = CanonicalSet::default();
                        let do_seal = *seal_prev_phase;
                        (
                            Some(dom.head),
                            dom.control_records.len() as u64,
                            dom.owner_epoch,
                            true,
                            do_seal,
                        )
                    }
                    DomainControlOp::RotatePhase => (
                        Some(dom.head),
                        dom.control_records.len() as u64,
                        dom.owner_epoch,
                        true,
                        true,
                    ),
                    DomainControlOp::SetMemberRole { user, role } => {
                        let is_downgrade = dom.members.get(user).is_some_and(|old| *old > *role);
                        (
                            Some(dom.head),
                            dom.control_records.len() as u64,
                            dom.owner_epoch,
                            parent_strips_member,
                            is_downgrade || parent_strips_member,
                        )
                    }
                    DomainControlOp::SetGroupMember { present: false, .. }
                    | DomainControlOp::RevokeWriteGrant { .. } => (
                        Some(dom.head),
                        dom.control_records.len() as u64,
                        dom.owner_epoch,
                        parent_strips_member,
                        true,
                    ),
                    _ => (
                        Some(dom.head),
                        dom.control_records.len() as u64,
                        dom.owner_epoch,
                        parent_strips_member || admit_without_history,
                        parent_strips_member || admit_without_history,
                    ),
                };

            // Build bounded verifiable HistorySealV1 (Inline <= 4096 or Chunked via SealHistoryChunk).
            let history_seal = if needs_seal {
                let unsealed = self
                    .node
                    .admitted_records_in_unsealed_phases(domain, prev_cid)?;
                if unsealed.len() <= MAX_INLINE_SEAL_RECORDS || is_takeover {
                    Some(HistorySealV1::Inline(CanonicalSet::new(unsealed)))
                } else {
                    let chunk_vecs: Vec<Vec<RecordId>> = unsealed
                        .chunks(MAX_INLINE_SEAL_RECORDS)
                        .map(|slice| {
                            let set = CanonicalSet::new(slice.to_vec());
                            set.as_slice().to_vec()
                        })
                        .collect();
                    let seal_root = derive_history_seal_root(&chunk_vecs);
                    let total_chunks = u32::try_from(chunk_vecs.len())
                        .map_err(|_| KernelError::InvalidControlChain)?;
                    for (idx, chunk_records) in chunk_vecs.into_iter().enumerate() {
                        let chunk_index =
                            u32::try_from(idx).map_err(|_| KernelError::InvalidControlChain)?;
                        let chunk_rec = DomainControlRecordV1::sign(
                            domain,
                            prev_cid,
                            next_seq,
                            owner_epoch,
                            parent_anchor,
                            DomainControlOp::SealHistoryChunk {
                                seal_root,
                                chunk_index,
                                total_chunks,
                                records: CanonicalSet::new(chunk_records),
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

            let record = DomainControlRecordV1::sign_with_seal(
                domain,
                prev_cid,
                next_seq,
                owner_epoch,
                parent_anchor,
                op,
                history_seal,
                &dev,
            );
            let new_head = self.node.apply_domain_control(record).await?;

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

            // S3: Determine actual post-control active member set; rotate PhaseSecret on any
            // explicit rotation, membership contraction, or include_history=false join!
            let mut after_members = BTreeSet::new();
            if let Some(after_dom) = self.node.domain_state(domain)? {
                for &u in after_dom.members.keys() {
                    if self.node.effective_role(domain, u)?.is_some() {
                        after_members.insert(u);
                    }
                }
            }
            let members_contracted = before_members.iter().any(|u| !after_members.contains(u));
            let should_rotate = must_rotate_secret || members_contracted || admit_without_history;

            let (next_secret, rotated) = if should_rotate {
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
            let rotated_raw = *next_secret.expose_secret();
            self.node
                .register_phase_secret(domain, new_head, next_secret)
                .await?;
            self.join_domain_topic(domain).await?;

            // S3: Best-effort HPKE Drop(user) distribution of rotated PhaseSecret to remaining
            // active members so offline/async peers recover without manual intervention!
            if rotated && !after_members.is_empty() {
                let custodians = self.known_peers_snapshot();
                if !custodians.is_empty() {
                    let drop_parent = dom.genesis.parent_domain.unwrap_or(domain);
                    let controls = self.node.domain_control_records(domain)?;
                    let payload = crate::drop::UserDropPayloadV1::PhaseSecretUpdate {
                        domain,
                        domain_controls: controls,
                        phase_secrets: vec![(new_head, rotated_raw)],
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
                                    crate::drop::DEFAULT_DROP_TTL_MS,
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
        role: Role,
        audience: node_substrate::GrantAudience,
        expires_at_unix_secs: Option<u64>,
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
                .map(|e| PendingInvitationSnapshot {
                    invitation_id: e.invitation_id,
                    domain: e.domain,
                    space: e.space,
                    hint_space_name: e.hint_space_name.clone(),
                    role: e.role,
                    include_history: e.include_history,
                    phase: e.phase,
                    expires_at_unix_secs: e.expires_at_unix_secs,
                    inviter: e.inviter,
                })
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
            Ok(dom.join_grants.into_values().collect())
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
            let phase_secrets = self.node.domain_all_phase_secrets(child_domain)?;
            if phase_secrets.is_empty() {
                return Err(KernelError::MissingPhaseSecret.into());
            }
            let controls = self.node.domain_control_records(child_domain)?;
            let payload = crate::drop::UserDropPayloadV1::ChildDomainInvite {
                child_domain,
                parent_domain,
                domain_controls: controls,
                phase_secrets,
                root_object: dom.domain_roots.iter().next().copied(),
            };
            let custodians: Vec<EndpointId> = self
                .state
                .lock()
                .map(|st| st.known_peers.iter().copied().collect())
                .unwrap_or_default();
            for member in members {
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
                            crate::drop::DEFAULT_DROP_TTL_MS,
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
        retained_refs: CanonicalSet<RetentionRef>,
    ) -> FabricFuture<'_, Result<(ObjectId, RecordId), FabricError>> {
        Box::pin(async move {
            let object_id = spec.derive_object_id(domain);
            // Acquire a temporary ObjectLease covering `(domain, object_id)` until linked in parent dir or anchored as DomainRoot!
            let obj_lease_id = self.node.acquire_object_lease(ObjectLease {
                objects: [(domain, object_id)].into_iter().collect(),
                chunks: BTreeSet::new(),
            })?;
            let content_root = initial
                .as_ref()
                .map_or_else(|| derive_content_hash(&[]), RecordPayloadV1::content_root);
            let body = RecordBodyV1::Genesis {
                spec,
                initial_payload: initial,
            };
            let res = self
                .commit_local_record(
                    domain,
                    object_id,
                    CanonicalSet::default(),
                    None,
                    content_root,
                    body,
                    retained_refs,
                )
                .await;
            match res {
                Ok(record_id) => {
                    if let Ok(mut st) = self.state.lock() {
                        st.pending_object_leases
                            .insert((domain, object_id), obj_lease_id);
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
            let content_root = req.payload.content_root();
            let body = RecordBodyV1::Append {
                payload: req.payload,
            };
            self.commit_local_record(
                req.domain,
                req.object,
                req.parents,
                req.subkey,
                content_root,
                body,
                req.retained_refs,
            )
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
            Ok(self.node.get_record(domain, record)?.map(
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
            let list = self.node.object_records(domain, object)?;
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
            if let Ok(mut st) = self.state.lock() {
                st.pending_blob_leases.insert(blob.chunk_ids(), lease_id);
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
                .effective_role(req.domain, dev.user_id)?
                .ok_or(FabricError::Unauthorized)?;
            if req.class == EphemeralClass::EditDelta && !role.can_edit() {
                return Err(FabricError::Unauthorized);
            }
            let frame = GossipFrameV1::sign_ephemeral(
                req.domain,
                req.class,
                req.channel,
                req.object,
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
                st.aoi.insert(aoi.domain, (next_ver, aoi.objects));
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
                        all.len() as u64 - done,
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
            Ok(DomainSyncProgressSnapshot {
                domain,
                phase,
                meta_done: if has_peers {
                    total.saturating_sub(pending)
                } else {
                    total
                },
                meta_total: total,
                files_done: 0,
                files_total: 0,
                bytes_done: 0,
                bytes_total: 0,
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
