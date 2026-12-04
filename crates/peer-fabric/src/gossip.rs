//! Multi-topic E2EE Gossip mesh management (`TopicScope::DomainRoot` + HKDF-separated
//! `TopicScope::Object(ObjectId)` sub-topics), 2-second retiring-topic drain on benign rotation,
//! domain-member-filtered bootstrap capping (`<= 8` for `DomainRoot`), unified sparse discovery
//! (`PeerQuery`/`PeerOffer` with cross-domain oracle guards, storm suppression, and targeted
//! object sub-topic weaving), and bounded concurrent mesh follow-up dispatch.

use std::collections::{BTreeMap, BTreeSet};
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
use crate::direct::DirectStreamFilter;
use crate::engine::{
    FabricError, FabricNode, MAX_GOSSIP_BOOTSTRAP_PEERS, MAX_RECENT_PEER_QUERIES,
    MeshFollowupAction, OFFER_SUPPRESSION_WINDOW_MS, PEER_QUERY_COOLDOWN_MS,
    RETIRING_TOPIC_DRAIN_MS,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::engine::{
    InFlightBlobFetchGuard, InFlightSyncGuard, MAX_CONCURRENT_MESH_BLOB_FETCHES_PER_DOMAIN,
    MAX_CONCURRENT_MESH_SYNCS_PER_DOMAIN,
};
#[cfg(target_arch = "wasm32")]
use crate::engine::{MAX_CONCURRENT_MESH_SYNCS, drive_concurrent_tasks};
use crate::facade::{EphemeralMessage, FabricEvent};
use crate::wire::{
    EphemeralTarget, GossipFrameV1, MAX_GOSSIP_PEER_QUERY_TARGETS, ObjectScope, PeerQueryTargetV1,
};

const OFFER_SUPPRESSION_THRESHOLD: u8 = 2;
const PEER_OFFER_MIN_JITTER_MS: u64 = 20;
const PEER_OFFER_JITTER_SPAN_MS: u64 = 130;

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
                st.sparse_peers.remove_domain(domain);
                st.recent_peer_offers.retain(|(d, _), _| *d != domain);
                st.recent_peer_queries.retain(|(d, _), _| *d != domain);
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
        if !self.is_domain_in_hot_set(domain)? {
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
        // - `DomainRoot` (dense mesh): select up to `MAX_GOSSIP_BOOTSTRAP_PEERS` (8) domain members.
        // - `Object(oid)` (sparse mesh): NEVER blindly dial unrelated Space members; use ONLY
        //   targeted peers discovered via `PeerQuery`/`PeerOffer` or observed on the sub-topic.
        let self_ep = self.endpoint_id();
        let (already_joined, delta_peers) = {
            let st = self
                .state
                .lock()
                .map_err(|_| FabricError::Transport("fabric state lock poisoned".into()))?;
            let prev = st.topics.get_by_scope(domain, scope).map(|(t, _, _)| t);
            let was_same_topic = prev == Some(topic_id);
            let empty = BTreeSet::new();
            let seen = st.topic_bootstrapped_peers.get(&topic_id).unwrap_or(&empty);
            let delta = match scope {
                TopicScope::DomainRoot => {
                    let known: Vec<EndpointId> = st.known_peers.iter().copied().collect();
                    self.select_domain_bootstrap_peers(domain, &known, &st.peer_caps, seen)
                }
                TopicScope::Object(oid) => {
                    let budget = MAX_GOSSIP_BOOTSTRAP_PEERS.saturating_sub(seen.len());
                    if budget == 0 {
                        Vec::new()
                    } else {
                        let target = PeerQueryTargetV1::ObjectSubtopic(oid);
                        st.sparse_peers
                            .get(domain, &target)
                            .into_iter()
                            .filter(|ep| *ep != self_ep && !seen.contains(ep))
                            .take(budget)
                            .collect()
                    }
                }
            };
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

    pub(crate) async fn join_domain_topic_with_drain(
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
            TopicScope::DomainRoot => {
                {
                    let mut st = self
                        .state
                        .lock()
                        .map_err(|_| FabricError::Transport("fabric state lock poisoned".into()))?;
                    let _ = st.topics.inc_domain_root_ephemeral(domain);
                }
                let drop_mode = if self.has_blind_drop_targets() {
                    crate::hot_cold::DropReconcileMode::AwaitOnChange
                } else {
                    crate::hot_cold::DropReconcileMode::None
                };
                if let Err(err) = self
                    .record_domain_activity_and_reconcile(domain, drop_mode)
                    .await
                {
                    if let Ok(mut st) = self.state.lock() {
                        let _ = st.topics.dec_domain_root_ephemeral(domain);
                    }
                    return Err(err);
                }
                if let Err(err) = self.join_scoped_topic(domain, TopicScope::DomainRoot).await {
                    if let Ok(mut st) = self.state.lock() {
                        let _ = st.topics.dec_domain_root_ephemeral(domain);
                    }
                    return Err(err);
                }
                Ok(())
            }
            TopicScope::Object(oid) => {
                let refcount = {
                    let mut st = self
                        .state
                        .lock()
                        .map_err(|_| FabricError::Transport("fabric state lock poisoned".into()))?;
                    st.topics.inc_object_sub(domain, oid)?
                };
                let drop_mode = if self.has_blind_drop_targets() {
                    crate::hot_cold::DropReconcileMode::AwaitOnChange
                } else {
                    crate::hot_cold::DropReconcileMode::None
                };
                if let Err(err) = self
                    .record_domain_activity_and_reconcile(domain, drop_mode)
                    .await
                {
                    if let Ok(mut st) = self.state.lock() {
                        let _ = st.topics.dec_object_sub(domain, oid);
                    }
                    return Err(err);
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
                if refcount == 1 && !self.is_domain_barrier_active(domain)? {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort sparse PeerQuery discovery for newly subscribed object sub-topic"
                    )]
                    let _ = self
                        .emit_peer_query(domain, vec![PeerQueryTargetV1::ObjectSubtopic(oid)], true)
                        .await;
                }
                Ok(())
            }
        }
    }

    /// Decrements reference count for an ephemeral scope and leaves unreferenced object sub-topics.
    /// Releases the ephemeral hot-set pin once no local ephemeral subscribers remain on `domain`.
    pub async fn unsubscribe_ephemeral_scope(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> Result<(), FabricError> {
        let (topic_to_leave, unpinned) = match scope {
            TopicScope::DomainRoot => {
                let unpinned = self.state.lock().ok().is_some_and(|mut st| {
                    let _ = st.topics.dec_domain_root_ephemeral(domain);
                    !st.topics.has_domain_ephemeral_subscribers(domain)
                });
                (None, unpinned)
            }
            TopicScope::Object(oid) => self
                .state
                .lock()
                .ok()
                .map(|mut st| {
                    let remaining = st.topics.dec_object_sub(domain, oid);
                    let removed = if remaining == 0 {
                        let r = st.topics.remove_scope(domain, TopicScope::Object(oid));
                        if let Some(t) = r {
                            st.topic_bootstrapped_peers.remove(&t);
                        }
                        r
                    } else {
                        None
                    };
                    let unpinned = !st.topics.has_domain_ephemeral_subscribers(domain);
                    (removed, unpinned)
                })
                .unwrap_or((None, false)),
        };
        if let Some(old_t) = topic_to_leave {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort leave of unreferenced object sub-topic"
            )]
            let _ = self.node.raw_net().leave_topic(old_t).await;
        }
        if unpinned {
            let changed = {
                let _gate = self.hot_reconcile_gate.lock().await;
                self.reconcile_hot_domains_locked(true).await?
            };
            if changed && let Some(fabric) = self.weak_self().upgrade() {
                fabric.reconcile_drop_subscriptions().await;
            }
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
                if scope == TopicScope::DomainRoot && !self.is_domain_in_hot_set(domain)? {
                    return Ok(());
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

    /// Incrementally weaves newly discovered peers into an already-subscribed `Object(oid)`
    /// sub-topic via `RawNetPort::join_topic` (delegates to `sender.join_peers` in `driver-iroh`).
    pub(crate) async fn join_object_subtopic_peers(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        peers: Vec<EndpointId>,
    ) {
        if peers.is_empty() {
            return;
        }
        let self_ep = self.endpoint_id();
        let join_plan = self.state.lock().ok().and_then(|st| {
            if !st.topics.has_object_subscribers(domain, object) {
                return None;
            }
            let (topic_id, _, _) = st.topics.get_by_scope(domain, TopicScope::Object(object))?;
            let empty = BTreeSet::new();
            let seen = st.topic_bootstrapped_peers.get(&topic_id).unwrap_or(&empty);
            let budget = MAX_GOSSIP_BOOTSTRAP_PEERS.saturating_sub(seen.len());
            if budget == 0 {
                return None;
            }
            let mut dedup = BTreeSet::new();
            let delta: Vec<EndpointId> = peers
                .into_iter()
                .filter(|ep| *ep != self_ep && !seen.contains(ep) && dedup.insert(*ep))
                .take(budget)
                .collect();
            (!delta.is_empty()).then_some((topic_id, delta))
        });
        let Some((topic_id, delta_peers)) = join_plan else {
            return;
        };
        if self
            .node
            .raw_net()
            .join_topic(topic_id, delta_peers.clone())
            .await
            .is_ok()
            && let Ok(mut st) = self.state.lock()
            && st
                .topics
                .get_by_scope(domain, TopicScope::Object(object))
                .is_some_and(|(active_t, _, _)| active_t == topic_id)
        {
            let seen = st.topic_bootstrapped_peers.entry(topic_id).or_default();
            for ep in delta_peers {
                seen.insert(ep);
            }
        }
    }

    /// Broadcasts one bounded `GossipFrameV1::PeerQuery` on `domain`'s `DomainRoot` topic,
    /// optionally enforcing per-target outbound cooldown.
    pub(crate) async fn emit_peer_query(
        &self,
        domain: AccessDomainId,
        targets: Vec<PeerQueryTargetV1>,
        respect_cooldown: bool,
    ) -> Result<bool, FabricError> {
        if self.is_domain_barrier_active(domain)? {
            return Ok(false);
        }
        let unique: Vec<PeerQueryTargetV1> = targets
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(MAX_GOSSIP_PEER_QUERY_TARGETS)
            .collect();
        if unique.is_empty() {
            return Ok(false);
        }
        let now_ms = self.node.env().monotonic_ms();
        let to_send: Vec<PeerQueryTargetV1> = self
            .state
            .lock()
            .ok()
            .map(|mut st| {
                if st.recent_peer_queries.len() >= MAX_RECENT_PEER_QUERIES {
                    st.recent_peer_queries
                        .retain(|_, ts| now_ms.saturating_sub(*ts) < PEER_QUERY_COOLDOWN_MS);
                    if st.recent_peer_queries.len() >= MAX_RECENT_PEER_QUERIES {
                        st.recent_peer_queries.clear();
                    }
                }
                let mut out = Vec::with_capacity(unique.len());
                for target in unique {
                    let key = (domain, target.clone());
                    let cooled_down = st
                        .recent_peer_queries
                        .get(&key)
                        .is_none_or(|ts| now_ms.saturating_sub(*ts) >= PEER_QUERY_COOLDOWN_MS);
                    if !respect_cooldown || cooled_down {
                        st.recent_peer_queries.insert(key, now_ms);
                        out.push(target);
                    }
                }
                out
            })
            .unwrap_or_default();
        if to_send.is_empty() {
            return Ok(false);
        }
        self.broadcast_gossip_frame(
            domain,
            &GossipFrameV1::PeerQuery {
                domain,
                targets: to_send,
            },
        )
        .await?;
        Ok(true)
    }

    /// Unified sparse peer discovery entry point across `BlobChunk`, `ObjectSubtopic`, and
    /// `DirectListener`: checks `sparse_peers` hints, issues one domain-E2EE `PeerQuery` on
    /// `DomainRoot` when requested, and awaits incoming `PeerOffer` notifications up to `wait_ms`.
    pub async fn query_sparse_peers(
        &self,
        domain: AccessDomainId,
        targets: Vec<PeerQueryTargetV1>,
        wait_ms: u64,
    ) -> Result<BTreeMap<PeerQueryTargetV1, Vec<EndpointId>>, FabricError> {
        if self.is_domain_barrier_active(domain)? {
            return Ok(BTreeMap::new());
        }
        let unique: Vec<PeerQueryTargetV1> = targets
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(MAX_GOSSIP_PEER_QUERY_TARGETS)
            .collect();
        if unique.is_empty() {
            return Ok(BTreeMap::new());
        }

        let notified = self.peer_offer_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let sent = self
            .emit_peer_query(domain, unique.clone(), false)
            .await
            .unwrap_or(false);
        if sent && wait_ms > 0 {
            #[cfg(not(target_arch = "wasm32"))]
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "timeout expiry returns whatever sparse peers arrived within the wait budget"
                )]
                let _ = tokio::time::timeout(Duration::from_millis(wait_ms), notified).await;
            }
            #[cfg(target_arch = "wasm32")]
            {
                let env = self.node.env();
                tokio::select! {
                    () = notified => {}
                    () = env.sleep_ms(wait_ms) => {}
                }
            }
        }

        let mut out = BTreeMap::new();
        if let Ok(st) = self.state.lock() {
            for target in unique {
                let peers = st.sparse_peers.get(domain, &target);
                if !peers.is_empty() {
                    out.insert(target, peers);
                }
            }
        }
        Ok(out)
    }

    async fn emit_suppressed_peer_offer(
        &self,
        domain: AccessDomainId,
        requester: EndpointId,
        targets: Vec<PeerQueryTargetV1>,
    ) {
        let now_ms = self.node.env().monotonic_ms();
        let self_ep = self.endpoint_id();
        let unsuppressed: Vec<PeerQueryTargetV1> = self
            .state
            .lock()
            .ok()
            .map(|mut st| {
                let mut out = Vec::new();
                for target in targets {
                    let key = (domain, target.clone());
                    let suppressed =
                        st.recent_peer_offers
                            .get(&key)
                            .is_some_and(|(ts, senders)| {
                                now_ms.saturating_sub(*ts) < OFFER_SUPPRESSION_WINDOW_MS
                                    && (senders.len() >= usize::from(OFFER_SUPPRESSION_THRESHOLD)
                                        || senders.contains(&self_ep))
                            });
                    if !suppressed {
                        out.push(target);
                        let entry = st
                            .recent_peer_offers
                            .entry(key)
                            .or_insert_with(|| (now_ms, Vec::new()));
                        if now_ms.saturating_sub(entry.0) >= OFFER_SUPPRESSION_WINDOW_MS {
                            entry.0 = now_ms;
                            entry.1.clear();
                        } else {
                            entry.0 = now_ms;
                        }
                        if !entry.1.contains(&self_ep)
                            && entry.1.len() < usize::from(OFFER_SUPPRESSION_THRESHOLD)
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
            reason = "best-effort domain E2EE PeerOffer routing hint broadcast"
        )]
        let _ = self
            .broadcast_gossip_frame(
                domain,
                &GossipFrameV1::PeerOffer {
                    domain,
                    targets: unsuppressed.clone(),
                },
            )
            .await;
        // Only suppression winners proactively weave `requester` into matching active `Object(oid)`
        // sub-topics, ensuring NAT symmetry while preventing N-to-1 inbound dial storms.
        for target in unsuppressed {
            if let PeerQueryTargetV1::ObjectSubtopic(oid) = target {
                self.join_object_subtopic_peers(domain, oid, vec![requester])
                    .await;
            }
        }
    }

    async fn refresh_active_object_subtopics_after_network_change(&self) {
        let grouped: BTreeMap<AccessDomainId, Vec<PeerQueryTargetV1>> = self
            .state
            .lock()
            .ok()
            .map(|st| {
                let mut by_dom: BTreeMap<AccessDomainId, Vec<PeerQueryTargetV1>> = BTreeMap::new();
                for (dom, oid) in st.topics.active_subscribed_objects() {
                    by_dom
                        .entry(dom)
                        .or_default()
                        .push(PeerQueryTargetV1::ObjectSubtopic(oid));
                }
                by_dom
            })
            .unwrap_or_default();
        for (domain, targets) in grouped {
            for chunk in targets.chunks(MAX_GOSSIP_PEER_QUERY_TARGETS) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort sub-topic bridge PeerQuery on NetworkChanged"
                )]
                let _ = self.emit_peer_query(domain, chunk.to_vec(), true).await;
            }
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
            MeshFollowupAction::ReplyPeerOffer {
                domain,
                requester,
                targets,
                jitter_ms,
            } => {
                #[cfg(target_arch = "wasm32")]
                self.node.env().sleep_ms(jitter_ms).await;
                #[cfg(not(target_arch = "wasm32"))]
                let _ = jitter_ms;
                self.emit_suppressed_peer_offer(domain, requester, targets)
                    .await;
            }
            MeshFollowupAction::JoinObjectSubtopicPeers {
                domain,
                object,
                peers,
            } => {
                self.join_object_subtopic_peers(domain, object, peers).await;
            }
            MeshFollowupAction::RefreshActiveObjectSubtopics => {
                self.refresh_active_object_subtopics_after_network_change()
                    .await;
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn spawn_mesh_followup(self: &Arc<Self>, action: MeshFollowupAction) {
        match action {
            MeshFollowupAction::Sync { peer, domain } => {
                let (admitted, started_domain_sync) = self
                    .state
                    .lock()
                    .map(|mut st| {
                        let dom_active = st
                            .in_flight_syncs_per_domain
                            .get(&domain)
                            .copied()
                            .unwrap_or(0);
                        if dom_active >= MAX_CONCURRENT_MESH_SYNCS_PER_DOMAIN {
                            return (false, false);
                        }
                        if !st.in_flight_syncs.insert((peer, domain)) {
                            return (false, false);
                        }
                        st.in_flight_syncs_per_domain
                            .insert(domain, dom_active.saturating_add(1));
                        (true, dom_active == 0)
                    })
                    .unwrap_or((false, false));
                if !admitted {
                    return;
                }
                if started_domain_sync {
                    self.emit_network_state_changed();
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
            MeshFollowupAction::ReplyPeerOffer {
                domain,
                requester,
                targets,
                jitter_ms,
            } => {
                let Ok(permit) = Arc::clone(&self.peer_offer_semaphore).try_acquire_owned() else {
                    return;
                };
                let weak = Arc::downgrade(self);
                let task = tokio::spawn(async move {
                    let _permit = permit;
                    tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                    if let Some(fabric) = weak.upgrade() {
                        fabric
                            .emit_suppressed_peer_offer(domain, requester, targets)
                            .await;
                    }
                });
                self.register_mesh_task(task.abort_handle());
            }
            MeshFollowupAction::JoinObjectSubtopicPeers {
                domain,
                object,
                peers,
            } => {
                let Ok(permit) = Arc::clone(&self.peer_offer_semaphore).try_acquire_owned() else {
                    return;
                };
                let weak = Arc::downgrade(self);
                let task = tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(fabric) = weak.upgrade() {
                        fabric
                            .join_object_subtopic_peers(domain, object, peers)
                            .await;
                    }
                });
                self.register_mesh_task(task.abort_handle());
            }
            MeshFollowupAction::RefreshActiveObjectSubtopics => {
                let Ok(permit) = Arc::clone(&self.peer_offer_semaphore).try_acquire_owned() else {
                    return;
                };
                let weak = Arc::downgrade(self);
                let task = tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(fabric) = weak.upgrade() {
                        fabric
                            .refresh_active_object_subtopics_after_network_change()
                            .await;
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
                        if self.node.has_record_async(domain, rec.record_id()).await? {
                            return Ok(followups);
                        }
                        let obj_id = rec.context.object;
                        match self
                            .node
                            .admit_record_with_fabric_ops_and_refs(
                                rec,
                                AdmissionOrigin::Remote,
                                Vec::new(),
                            )
                            .await?
                        {
                            (
                                AcceptOutcome::Admitted {
                                    record_id,
                                    is_genesis_idempotent_replay,
                                    ..
                                },
                                retained_refs_opt,
                            ) => {
                                if !is_genesis_idempotent_replay {
                                    let drop_mode = if self.has_blind_drop_targets() {
                                        crate::hot_cold::DropReconcileMode::SpawnOnChange
                                    } else {
                                        crate::hot_cold::DropReconcileMode::None
                                    };
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "best-effort domain LRU refresh after admitting new gossip record"
                                    )]
                                    let _ = self
                                        .record_domain_activity_and_reconcile(domain, drop_mode)
                                        .await;
                                }
                                if let Some(retained_refs) = retained_refs_opt {
                                    let mut missing = Vec::new();
                                    for r in retained_refs {
                                        if let RetentionRef::Blob(blob) = r {
                                            let ids = node_substrate::BlobSyncMode::SmallInlineAndRootsOnly
                                                .eager_chunk_ids(&blob);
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
                            (AcceptOutcome::PendingDependency { .. }, _) => {
                                followups.push(MeshFollowupAction::Sync { peer: from, domain });
                            }
                            (
                                AcceptOutcome::RoutedToLocalWork(_)
                                | AcceptOutcome::DeterministicallyRejected(_),
                                _,
                            ) => {}
                        }
                    }
                    GossipFrameV1::RecordPushAnnounce { record_id, .. } => {
                        if scope != TopicScope::DomainRoot {
                            return Ok(followups);
                        }
                        if !self.node.has_record_async(domain, record_id).await? {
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
                    GossipFrameV1::PeerQuery {
                        domain: req_domain,
                        targets,
                    } => {
                        if scope != TopicScope::DomainRoot
                            || req_domain != domain
                            || self.is_domain_barrier_active(domain)?
                        {
                            return Ok(followups);
                        }
                        let unique_targets: Vec<PeerQueryTargetV1> = targets
                            .into_iter()
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .take(MAX_GOSSIP_PEER_QUERY_TARGETS)
                            .collect();
                        let blob_ids: Vec<BlobChunkId> = unique_targets
                            .iter()
                            .filter_map(|t| match t {
                                PeerQueryTargetV1::BlobChunk(cid) => Some(*cid),
                                _ => None,
                            })
                            .collect();
                        let present_blobs = if blob_ids.is_empty() {
                            BTreeSet::new()
                        } else {
                            self.node.has_blob_chunks(&blob_ids).await?
                        };
                        let self_ep = self.endpoint_id();
                        let mut matched_targets = Vec::new();
                        for target in unique_targets {
                            match target {
                                PeerQueryTargetV1::BlobChunk(cid) => {
                                    if !present_blobs.contains(&cid) {
                                        continue;
                                    }
                                    // Cross-domain chunk oracle guard: ONLY advertise chunks owned by `domain`!
                                    if self.node.domain_owns_blob_chunk_async(domain, cid).await? {
                                        matched_targets.push(PeerQueryTargetV1::BlobChunk(cid));
                                    }
                                }
                                PeerQueryTargetV1::ObjectSubtopic(oid) => {
                                    // Cross-domain sub-topic guard: ONLY advertise if subscribed on `domain`!
                                    let is_subscribed =
                                        self.state.lock().ok().is_some_and(|mut st| {
                                            if from != self_ep {
                                                st.known_peers.insert(from);
                                                st.sparse_peers.record(
                                                    domain,
                                                    PeerQueryTargetV1::ObjectSubtopic(oid),
                                                    from,
                                                );
                                            }
                                            st.topics.has_object_subscribers(domain, oid)
                                        });
                                    if is_subscribed {
                                        matched_targets
                                            .push(PeerQueryTargetV1::ObjectSubtopic(oid));
                                    }
                                }
                                PeerQueryTargetV1::DirectListener { object, channel } => {
                                    // Cross-domain listener guard: ONLY advertise listeners registered on `domain`!
                                    let filter = DirectStreamFilter {
                                        domain,
                                        object,
                                        channel: channel.clone(),
                                    };
                                    let has_listener = self
                                        .direct_listeners
                                        .lock()
                                        .ok()
                                        .is_some_and(|reg| reg.has_active_listener(&filter));
                                    if has_listener {
                                        matched_targets.push(PeerQueryTargetV1::DirectListener {
                                            object,
                                            channel,
                                        });
                                    }
                                }
                            }
                        }
                        if !matched_targets.is_empty() {
                            let mut rnd = [0u8; 8];
                            self.node.env().fill_random(&mut rnd);
                            let jitter_ms = PEER_OFFER_MIN_JITTER_MS
                                + (u64::from_le_bytes(rnd) % PEER_OFFER_JITTER_SPAN_MS);
                            followups.push(MeshFollowupAction::ReplyPeerOffer {
                                domain,
                                requester: from,
                                targets: matched_targets,
                                jitter_ms,
                            });
                        }
                    }
                    GossipFrameV1::PeerOffer {
                        domain: adv_domain,
                        targets,
                    } => {
                        if scope != TopicScope::DomainRoot || adv_domain != domain {
                            return Ok(followups);
                        }
                        let unique_targets: Vec<PeerQueryTargetV1> = targets
                            .into_iter()
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .take(MAX_GOSSIP_PEER_QUERY_TARGETS)
                            .collect();
                        let now_ms = self.node.env().monotonic_ms();
                        let self_ep = self.endpoint_id();
                        let mut subtopics_to_join = Vec::new();
                        if let Ok(mut st) = self.state.lock() {
                            if from != self_ep {
                                st.known_peers.insert(from);
                            }
                            if st.recent_peer_offers.len() >= 1_024 {
                                st.recent_peer_offers.retain(|_, (ts, _)| {
                                    now_ms.saturating_sub(*ts) < OFFER_SUPPRESSION_WINDOW_MS
                                });
                                if st.recent_peer_offers.len() >= 1_024 {
                                    st.recent_peer_offers.clear();
                                }
                            }
                            for target in unique_targets {
                                if from != self_ep {
                                    st.sparse_peers.record(domain, target.clone(), from);
                                    if let PeerQueryTargetV1::ObjectSubtopic(oid) = target
                                        && st.topics.has_object_subscribers(domain, oid)
                                    {
                                        subtopics_to_join.push(oid);
                                    }
                                }
                                let entry = st
                                    .recent_peer_offers
                                    .entry((domain, target))
                                    .or_insert_with(|| (now_ms, Vec::new()));
                                if now_ms.saturating_sub(entry.0) >= OFFER_SUPPRESSION_WINDOW_MS {
                                    entry.0 = now_ms;
                                    entry.1.clear();
                                } else {
                                    entry.0 = now_ms;
                                }
                                if !entry.1.contains(&from)
                                    && entry.1.len() < usize::from(OFFER_SUPPRESSION_THRESHOLD)
                                {
                                    entry.1.push(from);
                                }
                            }
                        }
                        for oid in subtopics_to_join {
                            followups.push(MeshFollowupAction::JoinObjectSubtopicPeers {
                                domain,
                                object: oid,
                                peers: vec![from],
                            });
                        }
                        self.peer_offer_notify.notify_waiters();
                    }
                }
            }
            MeshEvent::NeighborUp { topic, peer } => {
                if let Some((domain, scope, _, _)) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic))
                {
                    self.add_peer(peer);
                    match scope {
                        TopicScope::DomainRoot => {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort neighbor-up digest hint"
                            )]
                            let _ = self.emit_state_digest_inner(domain, true).await;
                        }
                        TopicScope::Object(oid) => {
                            if peer != self.endpoint_id()
                                && let Ok(mut st) = self.state.lock()
                            {
                                st.sparse_peers.record(
                                    domain,
                                    PeerQueryTargetV1::ObjectSubtopic(oid),
                                    peer,
                                );
                            }
                        }
                    }
                }
            }
            MeshEvent::Lagged { topic } => {
                const MAX_LAGGED_SYNC_FANOUT_PEERS: usize = 8;
                if let Some((domain, scope, _, _)) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.topics.get_by_topic(topic))
                    && scope == TopicScope::DomainRoot
                {
                    let (preferred_sessions, topic_peers, known_with_user) = self
                        .state
                        .lock()
                        .map(|mut st| {
                            st.last_emitted_digest.remove(&domain);
                            let pref: Vec<(EndpointId, node_substrate::UserId)> = st
                                .preferred_sessions
                                .iter()
                                .map(|(&ep, sess)| (ep, sess.verified.peer().user))
                                .collect();
                            let t_peers: Vec<EndpointId> = st
                                .topic_bootstrapped_peers
                                .get(&topic)
                                .map(|s| s.iter().copied().collect())
                                .unwrap_or_default();
                            let known: Vec<(EndpointId, Option<node_substrate::UserId>)> = st
                                .known_peers
                                .iter()
                                .map(|&ep| (ep, st.peer_caps.get(&ep).map(|(dev, _)| dev.user)))
                                .collect();
                            (pref, t_peers, known)
                        })
                        .unwrap_or_default();
                    let self_ep = self.endpoint_id();
                    let mut selected: Vec<EndpointId> =
                        Vec::with_capacity(MAX_LAGGED_SYNC_FANOUT_PEERS);
                    let mut seen: BTreeSet<EndpointId> = BTreeSet::new();
                    seen.insert(self_ep);
                    // 1. Prefer connected sessions belonging to active members of `domain`.
                    for (ep, user) in preferred_sessions {
                        if selected.len() >= MAX_LAGGED_SYNC_FANOUT_PEERS {
                            break;
                        }
                        if self
                            .node
                            .effective_role(domain, user)
                            .ok()
                            .flatten()
                            .is_some()
                            && seen.insert(ep)
                        {
                            selected.push(ep);
                        }
                    }
                    // 2. Include gossip neighbors already bootstrapped on this domain's topic.
                    for ep in topic_peers {
                        if selected.len() >= MAX_LAGGED_SYNC_FANOUT_PEERS {
                            break;
                        }
                        if seen.insert(ep) {
                            selected.push(ep);
                        }
                    }
                    // 3. Fallback to domain-relevant or not-yet-identified known peers up to cap.
                    for (ep, user_opt) in known_with_user {
                        if selected.len() >= MAX_LAGGED_SYNC_FANOUT_PEERS {
                            break;
                        }
                        let relevant = match user_opt {
                            Some(user) => self
                                .node
                                .effective_role(domain, user)
                                .ok()
                                .flatten()
                                .is_some(),
                            None => true,
                        };
                        if relevant && seen.insert(ep) {
                            selected.push(ep);
                        }
                    }
                    for p in selected {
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
                let now_ms = self.node.env().monotonic_ms();
                let has_active_subtopics = self.state.lock().ok().is_some_and(|mut st| {
                    st.last_emitted_digest.clear();
                    st.hot_cold.reset_all_cold_patrols(now_ms);
                    !st.topics.active_subscribed_objects().is_empty()
                });
                if has_active_subtopics {
                    followups.push(MeshFollowupAction::RefreshActiveObjectSubtopics);
                }
                self.emit_network_state_changed();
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
