//! Multi-topic E2EE Gossip mesh management (`TopicScope::DomainRoot` + HKDF-separated
//! `TopicScope::Object(ObjectId)` sub-topics), 2-second retiring-topic drain on benign rotation,
//! domain-member-filtered bootstrap capping (`<= 8`), `BlobWant`/`BlobHave` with cross-domain
//! oracle guard and storm suppression, and bounded concurrent mesh follow-up dispatch.

use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use bytes::Bytes;
#[cfg(target_arch = "wasm32")]
use n0_future::task::spawn;
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, AeadBox, BlobChunkId, ContentHash,
    DomainControlId, EndpointId, KernelError, MeshEvent, ObjectId, ObjectNonce, RetentionRef,
    TopicScope, WireValue, aead_decrypt, aead_encrypt, derive_scoped_topic_keys,
};

use crate::control_sync::domain_frontier_id;
use crate::engine::{
    FabricError, FabricNode, HAVE_SUPPRESSION_WINDOW_MS, MAX_GOSSIP_BOOTSTRAP_PEERS,
    MeshFollowupAction, RETIRING_TOPIC_DRAIN_MS,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::engine::{
    InFlightBlobFetchGuard, InFlightSyncGuard, MAX_CONCURRENT_MESH_BLOB_FETCHES_PER_DOMAIN,
    MAX_CONCURRENT_MESH_SYNCS_PER_DOMAIN,
};
#[cfg(target_arch = "wasm32")]
use crate::engine::{MAX_CONCURRENT_MESH_SYNCS, drive_concurrent_tasks};
use crate::facade::{EphemeralMessage, FabricEvent};
use crate::wire::{EphemeralTarget, GossipFrameV1, ObjectScope};

const HAVE_SUPPRESSION_THRESHOLD: u8 = 2;
const BLOB_HAVE_MIN_JITTER_MS: u64 = 20;
const BLOB_HAVE_JITTER_SPAN_MS: u64 = 130;

impl FabricNode {
    /// Immediately leaves ALL active & retiring topics (DomainRoot + Object sub-topics) for `domain`
    /// with zero drain window (used on revocation, domain loss, or local lock).
    pub async fn leave_domain_topic(&self, domain: AccessDomainId) {
        let removed_topics = self
            .state
            .lock()
            .ok()
            .map(|mut st| {
                st.last_emitted_digest.remove(&domain);
                st.chunk_providers.remove_domain(domain);
                let removed = st.topics.remove_domain_all(domain);
                for &t in &removed {
                    st.topic_bootstrapped_peers.remove(&t);
                }
                removed
            })
            .unwrap_or_default();
        for old_t in removed_topics {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort leave of revoked or rotated gossip topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        }
    }

    async fn prune_expired_retiring_topics(&self) {
        let now_ms = self.node.env().monotonic_ms();
        let expired = self
            .state
            .lock()
            .ok()
            .map(|mut st| {
                let list = st.topics.prune_expired_retiring(now_ms);
                for &t in &list {
                    st.topic_bootstrapped_peers.remove(&t);
                }
                list
            })
            .unwrap_or_default();
        for old_t in expired {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort leave of expired retiring gossip topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        }
    }

    /// Selects up to `MAX_GOSSIP_BOOTSTRAP_PEERS` (8) bootstrap peers for `domain`, preferring
    /// peers whose authenticated `DeviceRef.user` is an active member of `domain`.
    /// Read-only against `already_bootstrapped` so failed `join_topic` calls never poison state.
    fn select_domain_bootstrap_peers(
        &self,
        domain: AccessDomainId,
        known_peers: &[EndpointId],
        peer_caps: &std::collections::BTreeMap<
            EndpointId,
            (node_substrate::DeviceRef, crate::wire::PeerCaps),
        >,
        already_bootstrapped: &std::collections::BTreeSet<EndpointId>,
    ) -> Vec<EndpointId> {
        let mut member_peers = Vec::new();
        let mut fallback_peers = Vec::new();
        for &ep in known_peers {
            if already_bootstrapped.contains(&ep) {
                continue;
            }
            if let Some((dev, _)) = peer_caps.get(&ep) {
                if self
                    .node
                    .effective_role(domain, dev.user)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    member_peers.push(ep);
                }
            } else {
                fallback_peers.push(ep);
            }
        }
        let budget = MAX_GOSSIP_BOOTSTRAP_PEERS.saturating_sub(already_bootstrapped.len());
        if budget == 0 {
            return Vec::new();
        }
        if !member_peers.is_empty() {
            member_peers.into_iter().take(budget).collect()
        } else {
            fallback_peers.into_iter().take(budget).collect()
        }
    }

    fn schedule_retiring_topic_drain(&self) {
        let weak = self.weak_self();
        #[cfg(not(target_arch = "wasm32"))]
        {
            let task = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(RETIRING_TOPIC_DRAIN_MS)).await;
                if let Some(fabric) = weak.upgrade() {
                    fabric.prune_expired_retiring_topics().await;
                }
            });
            self.register_mesh_task(task.abort_handle());
        }
        #[cfg(target_arch = "wasm32")]
        {
            let env = self.node.env();
            let task = spawn(async move {
                env.sleep_ms(RETIRING_TOPIC_DRAIN_MS).await;
                if let Some(fabric) = weak.upgrade() {
                    fabric.prune_expired_retiring_topics().await;
                }
            });
            drop(task);
        }
    }

    /// Refreshes `DomainRoot` AND every active `Object(oid)` sub-topic for `domain`, immediately
    /// leaving all topics (0ms drain) if the local user lost membership OR lacks the current phase
    /// secret. Uses a 2s retiring drain window for benign rotations.
    pub async fn refresh_or_leave_domain_topic(
        &self,
        domain: AccessDomainId,
    ) -> Result<(), FabricError> {
        self.refresh_or_leave_domain_topic_with_drain(domain, true)
            .await
    }

    /// Refreshes or leaves all topics for `domain`; when `benign_drain` is `false` (e.g. member
    /// revocation or demotion), displaced topics are left immediately with 0ms drain.
    pub(crate) async fn refresh_or_leave_domain_topic_with_drain(
        &self,
        domain: AccessDomainId,
        benign_drain: bool,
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
        self.join_domain_topic_with_drain(domain, benign_drain)
            .await
    }

    pub(crate) fn is_domain_barrier_active(
        &self,
        domain: AccessDomainId,
    ) -> Result<bool, FabricError> {
        let Some(dom) = self.node.domain_state(domain)? else {
            return Ok(true);
        };
        let parent_state = match dom.genesis().parent_domain() {
            Some(pid) => self.node.domain_state(pid)?,
            None => None,
        };
        Ok(dom.has_unrotated_parent_revocation(parent_state.as_ref()))
    }

    /// Joins (or rotates with 2s retiring drain) one `(domain, scope)` E2EE topic.
    pub(crate) async fn join_scoped_topic(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> Result<(), FabricError> {
        self.join_scoped_topic_with_drain(domain, scope, true).await
    }

    async fn join_scoped_topic_with_drain(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
        benign_drain: bool,
    ) -> Result<(), FabricError> {
        self.prune_expired_retiring_topics().await;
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
        let phase_head = dom_state.head();
        let (topic_id, aead_key) =
            derive_scoped_topic_keys(domain, scope, &secret).map_err(KernelError::from)?;

        // Compute delta bootstrap peers WITHOUT mutating TopicRegistry yet so a failed `join_topic`
        // never poisons local topic state or bootstrap sets.
        let (already_joined, delta_peers) = {
            let st = self
                .state
                .lock()
                .map_err(|_| FabricError::Transport("fabric state lock poisoned".into()))?;
            let prev = st.topics.get_by_scope(domain, scope).map(|(t, _, _)| t);
            let was_same_topic = prev == Some(topic_id);
            let known: Vec<EndpointId> = st.known_peers.iter().copied().collect();
            let empty = std::collections::BTreeSet::new();
            let seen = st.topic_bootstrapped_peers.get(&topic_id).unwrap_or(&empty);
            let delta = self.select_domain_bootstrap_peers(domain, &known, &st.peer_caps, seen);
            (was_same_topic, delta)
        };
        if already_joined && delta_peers.is_empty() {
            return Ok(());
        }

        self.node
            .raw_net()
            .join_topic(topic_id, delta_peers.clone())
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let now_ms = self.node.env().monotonic_ms();
        let drain_until = if benign_drain {
            Some(now_ms.saturating_add(RETIRING_TOPIC_DRAIN_MS))
        } else {
            None
        };
        let (rotated_into_drain, evicted_topic) = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| FabricError::Transport("fabric state lock poisoned".into()))?;
            let prev = st.topics.get_by_scope(domain, scope).map(|(t, _, _)| t);
            let rotated = prev.is_some_and(|old_t| old_t != topic_id);
            let evicted =
                st.topics
                    .set_scope(domain, scope, topic_id, phase_head, aead_key, drain_until);
            if let Some(old_t) = evicted {
                st.topic_bootstrapped_peers.remove(&old_t);
            }
            if rotated && scope == TopicScope::DomainRoot {
                st.last_emitted_digest.remove(&domain);
            }
            let seen = st.topic_bootstrapped_peers.entry(topic_id).or_default();
            for ep in delta_peers {
                seen.insert(ep);
            }
            (rotated && evicted.is_none(), evicted)
        };
        if let Some(old_t) = evicted_topic {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort immediate leave of revoked or demoted gossip topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        } else if rotated_into_drain {
            self.schedule_retiring_topic_drain();
        }
        Ok(())
    }

    /// Joins (or rotates) the `DomainRoot` topic AND automatically rotates all active
    /// `TopicScope::Object(oid)` sub-topics belonging to `domain` onto the current `PhaseSecret`.
    pub async fn join_domain_topic(&self, domain: AccessDomainId) -> Result<(), FabricError> {
        self.join_domain_topic_with_drain(domain, true).await
    }

    async fn join_domain_topic_with_drain(
        &self,
        domain: AccessDomainId,
        benign_drain: bool,
    ) -> Result<(), FabricError> {
        self.join_scoped_topic_with_drain(domain, TopicScope::DomainRoot, benign_drain)
            .await?;
        let active_objects: Vec<ObjectId> = self
            .state
            .lock()
            .ok()
            .map(|st| st.topics.active_object_scopes(domain))
            .unwrap_or_default();
        for oid in active_objects {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort automatic rotation of active object sub-topic on phase change"
            )]
            let _ = self
                .join_scoped_topic_with_drain(domain, TopicScope::Object(oid), benign_drain)
                .await;
        }
        Ok(())
    }

    /// Reference-counted subscription to a domain root or per-object ephemeral sub-topic.
    pub async fn subscribe_ephemeral_scope(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> Result<(), FabricError> {
        let local_dev = self.node.local_device()?;
        if self
            .node
            .effective_role(domain, local_dev.user_id())?
            .is_none()
        {
            return Err(FabricError::Unauthorized);
        }
        match scope {
            TopicScope::DomainRoot => self.join_scoped_topic(domain, TopicScope::DomainRoot).await,
            TopicScope::Object(oid) => {
                {
                    let mut st = self
                        .state
                        .lock()
                        .map_err(|_| FabricError::Transport("fabric state lock poisoned".into()))?;
                    let _ = st.topics.inc_object_sub(domain, oid)?;
                }
                if let Err(err) = self
                    .join_scoped_topic(domain, TopicScope::Object(oid))
                    .await
                {
                    if let Ok(mut st) = self.state.lock() {
                        let _ = st.topics.dec_object_sub(domain, oid);
                    }
                    return Err(err);
                }
                Ok(())
            }
        }
    }

    /// Decrements reference count for an object sub-topic and leaves it once no local subscribers remain.
    pub async fn unsubscribe_ephemeral_scope(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> Result<(), FabricError> {
        let TopicScope::Object(oid) = scope else {
            return Ok(());
        };
        let topic_to_leave = self.state.lock().ok().and_then(|mut st| {
            let remaining = st.topics.dec_object_sub(domain, oid);
            if remaining == 0 {
                let removed = st.topics.remove_scope(domain, TopicScope::Object(oid));
                if let Some(t) = removed {
                    st.topic_bootstrapped_peers.remove(&t);
                }
                removed
            } else {
                None
            }
        });
        if let Some(old_t) = topic_to_leave {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort leave of unreferenced object sub-topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        }
        Ok(())
    }

    pub(crate) async fn broadcast_gossip_frame(
        &self,
        domain: AccessDomainId,
        frame: &GossipFrameV1,
    ) -> Result<(), FabricError> {
        self.broadcast_scoped_gossip_frame(domain, TopicScope::DomainRoot, frame)
            .await
    }

    pub(crate) async fn broadcast_scoped_gossip_frame(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
        frame: &GossipFrameV1,
    ) -> Result<(), FabricError> {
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
            .and_then(|st| st.topics.get_by_scope(domain, scope));
        let (topic_id, key) = match topic_info {
            Some((t, phase, k)) if phase == dom.head() => (t, k),
            _ => {
                if let TopicScope::Object(_) = scope {
                    let over_cap = self.state.lock().ok().is_some_and(|st| {
                        st.topics.get_by_scope(domain, scope).is_none()
                            && st.topics.active_object_subtopic_count()
                                >= crate::engine::MAX_ACTIVE_OBJECT_SUBTOPICS
                    });
                    if over_cap {
                        return Err(FabricError::Transport(
                            "active object sub-topic limit reached".into(),
                        ));
                    }
                }
                self.join_scoped_topic(domain, scope).await?;
                let refreshed = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_scope(domain, scope));
                match refreshed {
                    Some((t, phase, k)) if phase == dom.head() => (t, k),
                    _ => return Ok(()),
                }
            }
        };
        if let TopicScope::Object(oid) = scope {
            let deadline = self
                .node
                .env()
                .monotonic_ms()
                .saturating_add(RETIRING_TOPIC_DRAIN_MS);
            let scheduled = self.state.lock().ok().is_some_and(|mut st| {
                st.topics
                    .mark_unreferenced_object_retiring(domain, oid, deadline)
            });
            if scheduled {
                self.schedule_retiring_topic_drain();
            }
        }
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

    /// Broadcasts a lightweight E2EE `StateDigest` over Gossip carrying the full DAG frontier ID.
    pub async fn emit_state_digest(&self, domain: AccessDomainId) -> Result<(), FabricError> {
        self.emit_state_digest_inner(domain, false).await
    }

    async fn emit_state_digest_inner(
        &self,
        domain: AccessDomainId,
        skip_if_unchanged: bool,
    ) -> Result<(), FabricError> {
        let Some(dom) = self.node.domain_state(domain)? else {
            return Ok(());
        };
        let control_head = domain_frontier_id(&dom);
        let (aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, ObjectScope::All));
        let (aoi_scope_hash, scoped_sync_root) =
            self.compute_scoped_root(domain, &local_aoi).await?;
        let stamp = crate::engine::EmittedDigestStamp {
            control_head,
            aoi_version,
            aoi_scope_hash,
            scoped_sync_root,
        };
        if let Ok(mut st) = self.state.lock() {
            if skip_if_unchanged && st.last_emitted_digest.get(&domain) == Some(&stamp) {
                return Ok(());
            }
            st.last_emitted_digest.insert(domain, stamp);
        }
        let digest = GossipFrameV1::StateDigest {
            domain,
            control_head,
            aoi_version,
            aoi_scope_hash,
            scoped_sync_root,
        };
        self.broadcast_gossip_frame(domain, &digest).await
    }

    /// Processes one inbound `MeshEvent` synchronously (exposed for deterministic single-threaded DST pumps).
    pub async fn process_mesh_event(&self, event: MeshEvent) -> Result<(), FabricError> {
        let actions = self.handle_mesh_event_local(event).await?;
        for action in actions {
            self.run_mesh_followup(action).await;
        }
        Ok(())
    }

    /// Portable async loop draining inbound `RawNetPort` mesh events.
    pub async fn run_mesh_event_loop(self: Arc<Self>) {
        let _shutdown_guard = self.make_mesh_shutdown_guard();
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

    async fn emit_suppressed_blob_have(&self, domain: AccessDomainId, chunk_ids: Vec<BlobChunkId>) {
        let now_ms = self.node.env().monotonic_ms();
        let self_ep = self.endpoint_id();
        let unsuppressed: Vec<BlobChunkId> =
            self.state
                .lock()
                .ok()
                .map(|mut st| {
                    let mut out = Vec::new();
                    for cid in chunk_ids {
                        let suppressed = st.recent_blob_haves.get(&(domain, cid)).is_some_and(
                            |(ts, senders)| {
                                now_ms.saturating_sub(*ts) < HAVE_SUPPRESSION_WINDOW_MS
                                    && (senders.len() >= usize::from(HAVE_SUPPRESSION_THRESHOLD)
                                        || senders.contains(&self_ep))
                            },
                        );
                        if !suppressed {
                            out.push(cid);
                            let entry = st
                                .recent_blob_haves
                                .entry((domain, cid))
                                .or_insert_with(|| (now_ms, Vec::new()));
                            if now_ms.saturating_sub(entry.0) >= HAVE_SUPPRESSION_WINDOW_MS {
                                entry.0 = now_ms;
                                entry.1.clear();
                            } else {
                                entry.0 = now_ms;
                            }
                            if !entry.1.contains(&self_ep)
                                && entry.1.len() < usize::from(HAVE_SUPPRESSION_THRESHOLD)
                            {
                                entry.1.push(self_ep);
                            }
                        }
                    }
                    out
                })
                .unwrap_or_default();
        if unsuppressed.is_empty() {
            return;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort domain E2EE BlobHave hint broadcast"
        )]
        let _ = self
            .broadcast_gossip_frame(
                domain,
                &GossipFrameV1::BlobHave {
                    domain,
                    chunk_ids: unsuppressed,
                },
            )
            .await;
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
                object,
                record_id,
                chunk_ids,
            } => {
                let fetched_direct = self
                    .fetch_chunks_from_peer_counted(peer, domain, chunk_ids)
                    .await
                    .unwrap_or(0);
                if fetched_direct > 0 {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "watch channel may have no subscribers"
                    )]
                    let _ = self.events_tx.send(FabricEvent::RecordAccepted {
                        domain,
                        object,
                        record_id,
                    });
                }
            }
            MeshFollowupAction::ReplyBlobHave {
                domain,
                chunk_ids,
                jitter_ms,
            } => {
                #[cfg(target_arch = "wasm32")]
                self.node.env().sleep_ms(jitter_ms).await;
                #[cfg(not(target_arch = "wasm32"))]
                let _ = jitter_ms;
                self.emit_suppressed_blob_have(domain, chunk_ids).await;
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn spawn_mesh_followup(self: &Arc<Self>, action: MeshFollowupAction) {
        match action {
            MeshFollowupAction::Sync { peer, domain } => {
                let admitted = self
                    .state
                    .lock()
                    .map(|mut st| {
                        let dom_active = st
                            .in_flight_syncs_per_domain
                            .get(&domain)
                            .copied()
                            .unwrap_or(0);
                        if dom_active >= MAX_CONCURRENT_MESH_SYNCS_PER_DOMAIN {
                            return false;
                        }
                        if !st.in_flight_syncs.insert((peer, domain)) {
                            return false;
                        }
                        st.in_flight_syncs_per_domain
                            .insert(domain, dom_active.saturating_add(1));
                        true
                    })
                    .unwrap_or(false);
                if !admitted {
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
                let task = tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort background mesh sync"
                    )]
                    let _ = fabric.sync_with_peer(peer, domain).await;
                });
                self.register_mesh_task(task.abort_handle());
            }
            MeshFollowupAction::FetchChunks {
                peer,
                domain,
                object,
                record_id,
                chunk_ids,
            } => {
                let admitted = self
                    .state
                    .lock()
                    .map(|mut st| {
                        let dom_active = st
                            .in_flight_blob_fetches_per_domain
                            .get(&domain)
                            .copied()
                            .unwrap_or(0);
                        if dom_active >= MAX_CONCURRENT_MESH_BLOB_FETCHES_PER_DOMAIN {
                            return false;
                        }
                        st.in_flight_blob_fetches_per_domain
                            .insert(domain, dom_active.saturating_add(1));
                        true
                    })
                    .unwrap_or(false);
                if !admitted {
                    return;
                }
                let blob_guard = InFlightBlobFetchGuard {
                    fabric: Arc::clone(self),
                    domain,
                };
                let Ok(permit) = Arc::clone(&self.mesh_blob_semaphore).try_acquire_owned() else {
                    drop(blob_guard);
                    return;
                };
                let fabric = Arc::clone(self);
                let task = tokio::spawn(async move {
                    let _permit = permit;
                    let _blob_guard = blob_guard;
                    let fetched_direct = fabric
                        .fetch_chunks_from_peer_counted(peer, domain, chunk_ids)
                        .await
                        .unwrap_or(0);
                    if fetched_direct > 0 {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ = fabric.events_tx.send(FabricEvent::RecordAccepted {
                            domain,
                            object,
                            record_id,
                        });
                    }
                });
                self.register_mesh_task(task.abort_handle());
            }
            MeshFollowupAction::ReplyBlobHave {
                domain,
                chunk_ids,
                jitter_ms,
            } => {
                let Ok(permit) = Arc::clone(&self.blob_have_semaphore).try_acquire_owned() else {
                    return;
                };
                let weak = Arc::downgrade(self);
                let task = tokio::spawn(async move {
                    let _permit = permit;
                    tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                    if let Some(fabric) = weak.upgrade() {
                        fabric.emit_suppressed_blob_have(domain, chunk_ids).await;
                    }
                });
                self.register_mesh_task(task.abort_handle());
            }
        }
    }

    async fn handle_mesh_event_local(
        &self,
        event: MeshEvent,
    ) -> Result<Vec<MeshFollowupAction>, FabricError> {
        self.prune_expired_retiring_topics().await;
        let mut followups = Vec::new();
        match event {
            MeshEvent::Message { topic, from, frame } => {
                if topic == crate::drop::blind_volunteer_topic_id() {
                    self.handle_volunteer_gossip_message(&frame).await;
                    return Ok(followups);
                }
                let topic_entry = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic));
                let Some((domain, scope, _phase, key)) = topic_entry else {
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
                        if scope != TopicScope::DomainRoot || rec.context.domain != domain {
                            return Ok(followups);
                        }
                        if self
                            .node
                            .get_record_async(domain, rec.record_id())
                            .await?
                            .is_some()
                        {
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
                                if let Some((_, pt, _, _)) =
                                    self.node.get_record_async(domain, record_id).await?
                                {
                                    let mut missing = Vec::new();
                                    for r in pt.retained_refs().iter() {
                                        if let RetentionRef::Blob(blob) = r {
                                            let ids = node_substrate::BlobSyncMode::SmallInlineAndRootsOnly
                                                .eager_chunk_ids(blob);
                                            if ids.is_empty() {
                                                continue;
                                            }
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
                                            object: obj_id,
                                            record_id,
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
                        if scope != TopicScope::DomainRoot {
                            return Ok(followups);
                        }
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
                        if scope != TopicScope::DomainRoot || d != domain {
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
                        if self.is_domain_barrier_active(domain)? {
                            return Ok(followups);
                        }
                        // Enforce scope matching so object-scoped traffic cannot spoof a different object's sub-topic.
                        let expected_scope = match target.object() {
                            Some(oid) => TopicScope::Object(oid),
                            None => TopicScope::DomainRoot,
                        };
                        if scope != expected_scope {
                            return Ok(followups);
                        }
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
                        if let EphemeralTarget::EditDelta { object: obj_id } = target {
                            if !role.can_edit() {
                                return Ok(followups);
                            }
                            if !self
                                .node
                                .can_user_edit_object(domain, obj_id, author.user)
                                .await?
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
                    GossipFrameV1::BlobWant {
                        domain: req_domain,
                        chunk_ids,
                    } => {
                        if scope != TopicScope::DomainRoot
                            || req_domain != domain
                            || self.is_domain_barrier_active(domain)?
                        {
                            return Ok(followups);
                        }
                        let unique_ids: Vec<BlobChunkId> = chunk_ids
                            .into_iter()
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        let present = self.node.has_blob_chunks(&unique_ids).await?;
                        let mut owned_present = Vec::new();
                        for cid in unique_ids {
                            if !present.contains(&cid) {
                                continue;
                            }
                            // Cross-domain chunk oracle guard: ONLY advertise chunks owned by `domain`!
                            if self.node.domain_owns_blob_chunk_async(domain, cid).await? {
                                owned_present.push(cid);
                            }
                        }
                        if !owned_present.is_empty() {
                            let mut rnd = [0u8; 8];
                            self.node.env().fill_random(&mut rnd);
                            let jitter_ms = BLOB_HAVE_MIN_JITTER_MS
                                + (u64::from_le_bytes(rnd) % BLOB_HAVE_JITTER_SPAN_MS);
                            followups.push(MeshFollowupAction::ReplyBlobHave {
                                domain,
                                chunk_ids: owned_present,
                                jitter_ms,
                            });
                        }
                    }
                    GossipFrameV1::BlobHave {
                        domain: adv_domain,
                        chunk_ids,
                    } => {
                        if scope != TopicScope::DomainRoot || adv_domain != domain {
                            return Ok(followups);
                        }
                        let unique_ids: Vec<BlobChunkId> = chunk_ids
                            .into_iter()
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        let now_ms = self.node.env().monotonic_ms();
                        if let Ok(mut st) = self.state.lock() {
                            st.known_peers.insert(from);
                            if st.recent_blob_haves.len() >= 1_024 {
                                st.recent_blob_haves.retain(|_, (ts, _)| {
                                    now_ms.saturating_sub(*ts) < HAVE_SUPPRESSION_WINDOW_MS
                                });
                                if st.recent_blob_haves.len() >= 1_024 {
                                    st.recent_blob_haves.clear();
                                }
                            }
                            for cid in unique_ids {
                                st.chunk_providers.record(domain, cid, from);
                                let entry = st
                                    .recent_blob_haves
                                    .entry((domain, cid))
                                    .or_insert_with(|| (now_ms, Vec::new()));
                                if now_ms.saturating_sub(entry.0) >= HAVE_SUPPRESSION_WINDOW_MS {
                                    entry.0 = now_ms;
                                    entry.1.clear();
                                } else {
                                    entry.0 = now_ms;
                                }
                                if !entry.1.contains(&from)
                                    && entry.1.len() < usize::from(HAVE_SUPPRESSION_THRESHOLD)
                                {
                                    entry.1.push(from);
                                }
                            }
                        }
                        self.blob_have_notify.notify_waiters();
                    }
                }
            }
            MeshEvent::NeighborUp { topic, peer } => {
                if topic == crate::drop::blind_volunteer_topic_id() {
                    self.handle_volunteer_neighbor_up(peer).await;
                    return Ok(followups);
                }
                if let Some((domain, scope, _, _)) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic))
                {
                    self.add_peer(peer);
                    if scope == TopicScope::DomainRoot {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort neighbor-up digest hint"
                        )]
                        let _ = self.emit_state_digest_inner(domain, true).await;
                        if let Some(fabric) = self.weak_self().upgrade() {
                            drop(n0_future::task::spawn(async move {
                                fabric.reconcile_volunteer_mesh().await;
                            }));
                        }
                    }
                }
            }
            MeshEvent::Lagged { topic } => {
                if let Some((domain, scope, _, _)) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic))
                    && scope == TopicScope::DomainRoot
                {
                    if let Ok(mut st) = self.state.lock() {
                        st.last_emitted_digest.remove(&domain);
                    }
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
            MeshEvent::NeighborDown { topic, .. } => {
                if let Ok(mut st) = self.state.lock()
                    && let Some((domain, TopicScope::DomainRoot, _, _)) =
                        st.topics.get_by_topic(topic)
                {
                    st.last_emitted_digest.remove(&domain);
                }
            }
            MeshEvent::NetworkChanged => {
                if let Ok(mut st) = self.state.lock() {
                    st.last_emitted_digest.clear();
                }
            }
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
        let local_frontier = domain_frontier_id(&local_dom);
        let (local_aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, ObjectScope::All));
        let (local_scope_hash, local_scoped_root) =
            self.compute_scoped_root(domain, &local_aoi).await?;

        if local_frontier == peer_control_head
            && local_scope_hash == peer_aoi_scope_hash
            && local_scoped_root == peer_scoped_root
        {
            return Ok(false);
        }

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
                && local_frontier == peer_control_head
            {
                return Ok(false);
            }
        }

        Ok(true)
    }
}
