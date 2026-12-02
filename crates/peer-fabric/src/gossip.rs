//! E2EE Gossip mesh topic management, `RecordPush` / `StateDigest` / `Ephemeral` handling,
//! and bounded concurrent mesh follow-up dispatch.

use std::sync::Arc;

use bytes::Bytes;
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, AeadBox, ContentHash, DomainControlId,
    EndpointId, KernelError, MeshEvent, ObjectNonce, RetentionRef, WireValue, aead_decrypt,
    aead_encrypt, derive_topic_keys,
};

use crate::control_sync::domain_frontier_id;
use crate::engine::{FabricError, FabricNode, MeshFollowupAction};
#[cfg(not(target_arch = "wasm32"))]
use crate::engine::{
    InFlightBlobFetchGuard, InFlightSyncGuard, MAX_CONCURRENT_MESH_BLOB_FETCHES_PER_DOMAIN,
    MAX_CONCURRENT_MESH_SYNCS_PER_DOMAIN,
};
#[cfg(target_arch = "wasm32")]
use crate::engine::{MAX_CONCURRENT_MESH_SYNCS, drive_concurrent_tasks};
use crate::facade::{EphemeralMessage, FabricEvent};
use crate::wire::{EphemeralTarget, GossipFrameV1, ObjectScope};

impl FabricNode {
    /// Leaves any active gossip topic for `domain`.
    pub async fn leave_domain_topic(&self, domain: AccessDomainId) {
        let old_topic = self.state.lock().ok().and_then(|mut st| {
            st.last_emitted_digest.remove(&domain);
            let removed = st.topics.remove_domain(domain);
            if let Some(t) = removed {
                st.topic_bootstrapped_peers.remove(&t);
            }
            removed
        });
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
        let (old_topic, already_joined, delta_peers) = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| FabricError::Transport("fabric state lock poisoned".into()))?;
            let was_same_topic = st
                .topics
                .get_by_domain(domain)
                .is_some_and(|(cur_t, _, _)| cur_t == topic_id);
            let displaced = st.topics.set(domain, topic_id, dom_state.head(), aead_key);
            if let Some(old_t) = displaced {
                st.last_emitted_digest.remove(&domain);
                st.topic_bootstrapped_peers.remove(&old_t);
            }
            let known: Vec<EndpointId> = st.known_peers.iter().copied().collect();
            let seen = st.topic_bootstrapped_peers.entry(topic_id).or_default();
            let delta: Vec<EndpointId> = known.into_iter().filter(|p| seen.insert(*p)).collect();
            (displaced, was_same_topic, delta)
        };
        if let Some(old_t) = old_topic {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort leave of superseded rotated topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        }
        if already_joined && delta_peers.is_empty() {
            return Ok(());
        }
        self.node
            .raw_net()
            .join_topic(topic_id, delta_peers)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        Ok(())
    }

    pub(crate) async fn broadcast_gossip_frame(
        &self,
        domain: AccessDomainId,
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
                // Pull inline chunks (small attachments) or the single Merkle tree root branch
                // eagerly without flooding unsolicited multi-GB leaf downloads over gossip;
                // range-selective reads pull intersecting tree leaves on demand.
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
                object,
                record_id,
                chunk_ids,
            } => {
                // Dedicated blob-fetch permit pool + per-domain fair concurrency cap prevent
                // one hot Space downloading blobs from starving control/chat/blob sync of other
                // online Spaces.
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
                tokio::spawn(async move {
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
                        if rec.context.domain != domain {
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
                    let _ = self.emit_state_digest_inner(domain, true).await;
                }
            }
            MeshEvent::Lagged { topic } => {
                if let Some((domain, _, _)) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic))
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
                    && let Some((domain, _, _)) = st.topics.get_by_topic(topic)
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
