//! Hot-set / cold-domain Gossip & BlindDrop subscription lifecycle management.
//!
//! Maintains a persisted domain activity LRU (`FabricBucket::DomainActivity`) with:
//! - Personal space domain always pinned hot (never consumes an LRU slot, never evicted).
//! - Domains with active ephemeral subscriptions kept hot while subscribed.
//! - Top-K LRU hot set (`DEFAULT_HOT_DOMAIN_LIMIT = 32`, configurable for scale/tests) for all
//!   other accessible non-barrier domains.
//! - Zero persistent Gossip topics and zero persistent `BlindDrop::Subscribe` buckets for cold
//!   domains, backed by a bounded-concurrency short-connection exponential-backoff patrol queue.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use n0_future::task::spawn;
use node_substrate::{
    AccessDomainId, DecodeError, Decoder, DomainTopology, Encoder, EndpointId, FabricKv,
    FabricKvOp, HalError, KernelError, NodeError, SchemaVersion, SpaceId, WireValue,
};

use crate::drop::{
    BlindMailboxKeys, DHT_DEFAULT_REPLICATION_K, DropBucketId, derive_domain_blind_mailbox,
    derive_user_blind_mailbox,
};
use crate::engine::{FabricBucket, FabricError, FabricNode, SCAN_PAGE_LIMIT};

/// Default number of non-pinned LRU hot-domain slots per node.
pub const DEFAULT_HOT_DOMAIN_LIMIT: usize = 32;
/// Initial background patrol interval for cold domains (60 seconds monotonic).
pub const COLD_PATROL_INITIAL_INTERVAL_MS: u64 = 60_000;
/// Maximum exponential-backoff patrol interval for quiet cold domains (15 minutes monotonic).
pub const COLD_PATROL_MAX_INTERVAL_MS: u64 = 900_000;
/// Node-wide concurrency cap on simultaneous cold-domain short-connection patrols.
pub const MAX_CONCURRENT_COLD_PATROLS: usize = 2;
/// Maximum number of due cold domains checked during one patrol tick.
pub const MAX_COLD_DOMAINS_PER_PATROL_TICK: usize = 4;

/// Persisted canonical CBOR record in `FabricBucket::DomainActivity` storing a domain's most
/// recent genuine activity tick (`SchemaVersion = 1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainActivityEntryV1 {
    pub last_active_tick: u64,
}

impl WireValue for DomainActivityEntryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.unsigned(self.last_active_tick);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let last_active_tick = decoder.unsigned()?;
        Ok(Self { last_active_tick })
    }
}

/// Summary returned by [`FabricNode::run_cold_domain_patrol_tick`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ColdPatrolTickReport {
    pub checked: usize,
    pub promoted: Vec<AccessDomainId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ColdPatrolEntry {
    pub(crate) interval_ms: u64,
    pub(crate) next_due_ms: u64,
}

pub(crate) struct HotColdDomainState {
    pub(crate) hot_limit: usize,
    pub(crate) activity_clock: u64,
    pub(crate) activity_ticks: BTreeMap<AccessDomainId, u64>,
    pub(crate) cold_patrol_initial_ms: u64,
    pub(crate) cold_patrol_max_ms: u64,
    pub(crate) cold_patrols: BTreeMap<AccessDomainId, ColdPatrolEntry>,
    pub(crate) in_flight_cold_patrols: BTreeSet<AccessDomainId>,
}

impl Default for HotColdDomainState {
    fn default() -> Self {
        Self {
            hot_limit: DEFAULT_HOT_DOMAIN_LIMIT,
            activity_clock: 0,
            activity_ticks: BTreeMap::new(),
            cold_patrol_initial_ms: COLD_PATROL_INITIAL_INTERVAL_MS,
            cold_patrol_max_ms: COLD_PATROL_MAX_INTERVAL_MS,
            cold_patrols: BTreeMap::new(),
            in_flight_cold_patrols: BTreeSet::new(),
        }
    }
}

impl HotColdDomainState {
    pub(crate) fn with_limit(limit: usize) -> Self {
        Self {
            hot_limit: limit,
            ..Self::default()
        }
    }

    pub(crate) fn reset_domain_cold_patrol(&mut self, domain: AccessDomainId, now_ms: u64) {
        let initial = self.cold_patrol_initial_ms.max(1);
        self.cold_patrols.insert(
            domain,
            ColdPatrolEntry {
                interval_ms: initial,
                next_due_ms: now_ms.saturating_add(initial),
            },
        );
    }

    pub(crate) fn reset_all_cold_patrols(&mut self, now_ms: u64) {
        let initial = self.cold_patrol_initial_ms.max(1);
        for entry in self.cold_patrols.values_mut() {
            entry.interval_ms = initial;
            entry.next_due_ms = now_ms.saturating_add(initial);
        }
    }

    pub(crate) fn record_empty_patrol(&mut self, domain: AccessDomainId, now_ms: u64) {
        let initial = self.cold_patrol_initial_ms.max(1);
        let max_ms = self.cold_patrol_max_ms.max(initial);
        let next_interval = self
            .cold_patrols
            .get(&domain)
            .map_or(initial, |e| e.interval_ms.saturating_mul(2).min(max_ms));
        self.cold_patrols.insert(
            domain,
            ColdPatrolEntry {
                interval_ms: next_interval,
                next_due_ms: now_ms.saturating_add(next_interval),
            },
        );
    }

    pub(crate) fn sync_cold_patrol_set(
        &mut self,
        cold_set: &BTreeSet<AccessDomainId>,
        now_ms: u64,
    ) {
        self.cold_patrols.retain(|d, _| cold_set.contains(d));
        let initial = self.cold_patrol_initial_ms.max(1);
        for &domain in cold_set {
            self.cold_patrols
                .entry(domain)
                .or_insert_with(|| ColdPatrolEntry {
                    interval_ms: initial,
                    next_due_ms: now_ms.saturating_add(initial),
                });
        }
    }

    pub(crate) fn select_due_cold_domains(
        &mut self,
        cold_set: &BTreeSet<AccessDomainId>,
        now_ms: u64,
        max_per_tick: usize,
    ) -> Vec<AccessDomainId> {
        self.sync_cold_patrol_set(cold_set, now_ms);
        let mut due: Vec<(u64, AccessDomainId)> = self
            .cold_patrols
            .iter()
            .filter_map(|(&domain, entry)| {
                (entry.next_due_ms <= now_ms && !self.in_flight_cold_patrols.contains(&domain))
                    .then_some((entry.next_due_ms, domain))
            })
            .collect();
        due.sort_unstable();
        let selected: Vec<AccessDomainId> = due
            .into_iter()
            .take(max_per_tick)
            .map(|(_, domain)| domain)
            .collect();
        for &domain in &selected {
            self.in_flight_cold_patrols.insert(domain);
        }
        selected
    }

    pub(crate) fn clear_runtime_patrols(&mut self) {
        self.cold_patrols.clear();
        self.in_flight_cold_patrols.clear();
    }

    pub(crate) fn remove_domains(&mut self, domains: &BTreeSet<AccessDomainId>) {
        self.activity_ticks.retain(|d, _| !domains.contains(d));
        self.cold_patrols.retain(|d, _| !domains.contains(d));
        self.in_flight_cold_patrols.retain(|d| !domains.contains(d));
    }
}

/// Pure deterministic hot/cold partition function:
/// - `personal_domain` (if eligible) is ALWAYS pinned hot without consuming one of the `hot_limit`
///   LRU slots.
/// - Every eligible domain in `ephemeral_pinned` is ALWAYS kept hot while subscribed.
/// - Remaining `hot_limit.saturating_sub(ephemeral_non_personal_count)` slots are awarded to the
///   highest-`last_active_tick` eligible domains (tie-broken canonically by `AccessDomainId`).
/// - All remaining eligible domains form the cold set.
pub(crate) fn compute_hot_domains(
    eligible_domains: &BTreeSet<AccessDomainId>,
    personal_domain: Option<AccessDomainId>,
    ephemeral_pinned: &BTreeSet<AccessDomainId>,
    activity_ticks: &BTreeMap<AccessDomainId, u64>,
    hot_limit: usize,
) -> (BTreeSet<AccessDomainId>, BTreeSet<AccessDomainId>) {
    let mut hot = BTreeSet::new();

    if let Some(personal) = personal_domain
        && eligible_domains.contains(&personal)
    {
        hot.insert(personal);
    }

    let mut ephemeral_non_personal_count = 0usize;
    for &domain in ephemeral_pinned {
        if eligible_domains.contains(&domain) && hot.insert(domain) {
            ephemeral_non_personal_count = ephemeral_non_personal_count.saturating_add(1);
        }
    }

    let mut ranked_candidates: Vec<(Reverse<u64>, AccessDomainId)> = eligible_domains
        .iter()
        .copied()
        .filter(|d| !hot.contains(d))
        .map(|d| (Reverse(activity_ticks.get(&d).copied().unwrap_or(0)), d))
        .collect();
    ranked_candidates.sort_unstable();

    let remaining_slots = hot_limit.saturating_sub(ephemeral_non_personal_count);
    for (_, domain) in ranked_candidates.into_iter().take(remaining_slots) {
        hot.insert(domain);
    }

    let cold: BTreeSet<AccessDomainId> = eligible_domains
        .iter()
        .copied()
        .filter(|d| !hot.contains(d))
        .collect();
    (hot, cold)
}

/// RAII guard removing a cold domain from `in_flight_cold_patrols` even if a patrol task aborts.
struct InFlightColdPatrolGuard {
    fabric: Arc<FabricNode>,
    domain: AccessDomainId,
}

impl Drop for InFlightColdPatrolGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fabric.state.lock() {
            st.hot_cold.in_flight_cold_patrols.remove(&self.domain);
        }
    }
}

pub(crate) async fn load_domain_activity_from_kv(
    kv: &FabricKv,
) -> Result<(BTreeMap<AccessDomainId, u64>, u64), FabricError> {
    let mut activity_ticks = BTreeMap::new();
    let mut max_tick = 0u64;
    let mut cursor = None;
    loop {
        let (entries, next_cursor) = kv
            .scan_prefix(
                FabricBucket::DomainActivity as u8,
                Vec::new(),
                cursor,
                SCAN_PAGE_LIMIT,
            )
            .await?
            .into_parts();
        for (key, val) in entries {
            let raw_id = <[u8; 32]>::try_from(key.as_slice()).map_err(|_| {
                FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                    "corrupt DomainActivity key length {} during boot",
                    key.len()
                ))))
            })?;
            let entry = DomainActivityEntryV1::from_canonical_bytes(&val).map_err(|e| {
                FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                    "corrupt DomainActivity row during boot: {e:?}"
                ))))
            })?;
            max_tick = max_tick.max(entry.last_active_tick);
            activity_ticks.insert(AccessDomainId::from_bytes(raw_id), entry.last_active_tick);
        }
        match next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok((activity_ticks, max_tick))
}

/// Controls whether `record_domain_activity_and_reconcile` updates live BlindDrop streams inline
/// or spawns the update asynchronously (preventing self-deadlock inside stream reader loops).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropReconcileMode {
    None,
    SpawnOnChange,
    AwaitOnChange,
    AwaitAlways,
}

impl FabricNode {
    /// Configures the maximum number of non-pinned LRU hot domains (`Personal` is always pinned
    /// outside this limit).
    pub fn set_hot_domain_limit(&self, limit: usize) {
        if let Ok(mut st) = self.state.lock() {
            st.hot_cold.hot_limit = limit;
        }
    }

    pub fn hot_domain_limit(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.hot_cold.hot_limit)
            .unwrap_or(DEFAULT_HOT_DOMAIN_LIMIT)
    }

    /// Configures cold-domain background patrol backoff bounds (milliseconds monotonic).
    pub fn set_cold_patrol_intervals(&self, initial_ms: u64, max_ms: u64) {
        let initial = initial_ms.max(1);
        let max_val = max_ms.max(initial);
        if let Ok(mut st) = self.state.lock() {
            st.hot_cold.cold_patrol_initial_ms = initial;
            st.hot_cold.cold_patrol_max_ms = max_val;
        }
    }

    /// Returns the persisted LRU activity tick recorded for `domain`, if any.
    pub fn domain_activity_tick(&self, domain: AccessDomainId) -> Option<u64> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.hot_cold.activity_ticks.get(&domain).copied())
    }

    /// Returns the current cold-domain patrol backoff interval for `domain` (when cold).
    pub fn cold_domain_patrol_interval_ms(&self, domain: AccessDomainId) -> Option<u64> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.hot_cold.cold_patrols.get(&domain).map(|e| e.interval_ms))
    }

    /// Returns the next monotonic deadline (ms) at which cold `domain` is due for patrol.
    pub fn cold_domain_patrol_next_due_ms(&self, domain: AccessDomainId) -> Option<u64> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.hot_cold.cold_patrols.get(&domain).map(|e| e.next_due_ms))
    }

    /// Returns all domains currently joined on a `DomainRoot` Gossip topic.
    pub fn active_gossip_domain_topics(&self) -> BTreeSet<AccessDomainId> {
        self.state
            .lock()
            .map(|st| st.topics.active_domain_roots())
            .unwrap_or_default()
    }

    /// Returns the total number of active scoped Gossip topics joined on this node.
    pub fn active_gossip_topic_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.topics.active_scope_count())
            .unwrap_or(0)
    }

    /// Returns a snapshot of currently subscribed `BlindDrop::Subscribe` buckets per custodian.
    pub async fn subscribed_drop_buckets_snapshot(
        &self,
    ) -> BTreeMap<EndpointId, BTreeSet<DropBucketId>> {
        let subs = self.drop_subscriptions.lock().await;
        subs.iter()
            .map(|(&ep, sub)| (ep, sub.buckets.clone()))
            .collect()
    }

    /// Returns the current computed hot-domain set (`Personal` pinned + ephemeral pinned + Top-K LRU).
    pub fn hot_domains_snapshot(&self) -> Result<BTreeSet<AccessDomainId>, FabricError> {
        let (hot, _) = self.compute_hot_cold_sets()?;
        Ok(hot)
    }

    /// Returns the current computed cold-domain set.
    pub fn cold_domains_snapshot(&self) -> Result<BTreeSet<AccessDomainId>, FabricError> {
        let (_, cold) = self.compute_hot_cold_sets()?;
        Ok(cold)
    }

    pub(crate) fn compute_hot_cold_sets(
        &self,
    ) -> Result<(BTreeSet<AccessDomainId>, BTreeSet<AccessDomainId>), FabricError> {
        let Some(local_user) = self.node.local_user_opt() else {
            return Ok((BTreeSet::new(), BTreeSet::new()));
        };
        if !self.is_local_device_unlocked_and_active() {
            return Ok((BTreeSet::new(), BTreeSet::new()));
        }
        let personal_domain = Some(SpaceId::personal(local_user).default_domain());
        let mut eligible = BTreeSet::new();
        for domain in self.node.list_domains()? {
            let Some(dom_state) = self.node.domain_state(domain)? else {
                continue;
            };
            if self.node.effective_role(domain, local_user)?.is_none() {
                continue;
            }
            if self
                .node
                .domain_phase_secret(domain, dom_state.head())?
                .is_none()
            {
                continue;
            }
            if self.is_domain_barrier_active(domain)? {
                continue;
            }
            eligible.insert(domain);
        }
        let st = self.lock_state()?;
        let ephemeral_pinned = st.topics.ephemeral_pinned_domains();
        Ok(compute_hot_domains(
            &eligible,
            personal_domain,
            &ephemeral_pinned,
            &st.hot_cold.activity_ticks,
            st.hot_cold.hot_limit,
        ))
    }

    pub(crate) fn is_domain_in_hot_set(&self, domain: AccessDomainId) -> Result<bool, FabricError> {
        let (hot, _) = self.compute_hot_cold_sets()?;
        Ok(hot.contains(&domain))
    }

    /// Recomputes the hot/cold partition, joins Gossip topics ONLY for hot domains, immediately
    /// leaves Gossip topics for any evicted/cold domain, and synchronizes cold patrol schedules.
    pub async fn reconcile_hot_domains(&self) -> Result<(), FabricError> {
        let _gate = self.hot_reconcile_gate.lock().await;
        let _ = self.reconcile_hot_domains_locked(true).await?;
        Ok(())
    }

    /// Reconciles active Gossip topics against the computed hot set while holding
    /// `self.hot_reconcile_gate`. Returns `true` if any domain entered or left the hot topic set.
    pub(crate) async fn reconcile_hot_domains_locked(
        &self,
        benign_drain: bool,
    ) -> Result<bool, FabricError> {
        let (hot_set, cold_set) = self.compute_hot_cold_sets()?;
        let now_ms = self.node.env().monotonic_ms();
        let tracked_topic_domains: BTreeSet<AccessDomainId> = {
            let st = self.lock_state()?;
            st.topics.tracked_domains()
        };

        let mut membership_changed = false;
        let mut evicted_to_cold = Vec::new();
        for domain in &tracked_topic_domains {
            if !hot_set.contains(domain) {
                self.leave_domain_topic(*domain).await;
                membership_changed = true;
                if cold_set.contains(domain) {
                    evicted_to_cold.push(*domain);
                }
            }
        }

        {
            let mut st = self.lock_state()?;
            st.hot_cold.sync_cold_patrol_set(&cold_set, now_ms);
            for evicted in evicted_to_cold {
                st.hot_cold.reset_domain_cold_patrol(evicted, now_ms);
            }
        }

        for domain in hot_set {
            if !tracked_topic_domains.contains(&domain) {
                membership_changed = true;
            }
            self.join_domain_topic_with_drain(domain, benign_drain)
                .await?;
        }
        Ok(membership_changed)
    }

    /// Persists a fresh monotonic LRU activity tick for `domain`, reconciles hot/cold Gossip
    /// membership, and updates live `BlindDrop::Subscribe` streams according to `drop_mode`.
    pub(crate) async fn record_domain_activity_and_reconcile(
        &self,
        domain: AccessDomainId,
        drop_mode: DropReconcileMode,
    ) -> Result<bool, FabricError> {
        let promoted_or_changed = {
            let _gate = self.hot_reconcile_gate.lock().await;
            if self.node.domain_state(domain)?.is_none() {
                return Ok(false);
            }
            let Some(local_user) = self.node.local_user_opt() else {
                return Ok(false);
            };
            if self.node.effective_role(domain, local_user)?.is_none()
                || self.is_domain_barrier_active(domain)?
            {
                return Ok(false);
            }
            let next_tick = {
                let st = self.lock_state()?;
                st.hot_cold.activity_clock.saturating_add(1)
            };
            let entry = DomainActivityEntryV1 {
                last_active_tick: next_tick,
            };
            self.node
                .fabric_kv()
                .commit(vec![FabricKvOp::Put {
                    bucket: FabricBucket::DomainActivity as u8,
                    key: domain.as_bytes().to_vec(),
                    value: Bytes::from(entry.to_canonical_bytes()),
                }])
                .await?;
            {
                let mut st = self.lock_state()?;
                st.hot_cold.activity_clock = st.hot_cold.activity_clock.max(next_tick);
                st.hot_cold.activity_ticks.insert(domain, next_tick);
                st.hot_cold.cold_patrols.remove(&domain);
            }
            self.reconcile_hot_domains_locked(true).await?
        };

        if let Some(fabric) = self.weak_self().upgrade() {
            match drop_mode {
                DropReconcileMode::None => {}
                DropReconcileMode::SpawnOnChange => {
                    if promoted_or_changed {
                        #[cfg(not(target_arch = "wasm32"))]
                        let can_spawn = tokio::runtime::Handle::try_current().is_ok();
                        #[cfg(target_arch = "wasm32")]
                        let can_spawn = true;
                        if can_spawn {
                            drop(spawn(async move {
                                fabric.reconcile_drop_subscriptions().await;
                            }));
                        }
                    }
                }
                DropReconcileMode::AwaitOnChange => {
                    if promoted_or_changed {
                        fabric.reconcile_drop_subscriptions().await;
                    }
                }
                DropReconcileMode::AwaitAlways => {
                    fabric.reconcile_drop_subscriptions().await;
                }
            }
        }
        Ok(promoted_or_changed)
    }

    /// Explicitly promotes `domain` into the hot set (e.g. on user open/focus):
    /// 1. Persists a fresh `DomainActivityEntryV1` tick and recomputes the hot set (evicting the
    ///    coldest non-pinned non-ephemeral domain if over `hot_domain_limit`, leaving its Gossip
    ///    topic and resetting its cold patrol schedule).
    /// 2. Immediately joins `domain`'s Gossip topic.
    /// 3. Incrementally reconciles `BlindDrop::Subscribe` (`AddBuckets` / `RemoveBuckets` over
    ///    existing live custodian streams with zero reconnect).
    /// 4. Launches an immediate non-blocking catchup sync over connected member sessions and
    ///    announces `StateDigest`.
    pub async fn touch_domain_hot(&self, domain: AccessDomainId) -> Result<(), FabricError> {
        let local_dev = self.node.local_device()?;
        if !self.node.is_device_active(local_dev.device_ref())? {
            return Err(FabricError::Unauthorized);
        }
        if self.node.domain_state(domain)?.is_none() {
            return Err(KernelError::UnknownDomain.into());
        }
        if self
            .node
            .effective_role(domain, local_dev.user_id())?
            .is_none()
        {
            return Err(FabricError::Unauthorized);
        }

        let _ = self
            .record_domain_activity_and_reconcile(domain, DropReconcileMode::AwaitAlways)
            .await?;

        self.spawn_on_demand_domain_catchup(domain);
        Ok(())
    }

    fn spawn_on_demand_domain_catchup(&self, domain: AccessDomainId) {
        let Some(fabric) = self.weak_self().upgrade() else {
            return;
        };
        #[cfg(not(target_arch = "wasm32"))]
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let task = spawn(async move {
            if !fabric.is_local_device_unlocked_and_active()
                || fabric.is_domain_barrier_active(domain).unwrap_or(true)
            {
                return;
            }
            let is_hot = fabric.is_domain_in_hot_set(domain).unwrap_or(false);
            if is_hot {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort Gossip StateDigest catchup on domain focus"
                )]
                let _ = fabric.emit_state_digest(domain).await;
            } else if fabric.has_blind_drop_targets() {
                // When `hot_domain_limit == 0` prevented `domain` from entering the hot set,
                // perform one bounded short-lived BlindDrop pull on explicit focus.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort one-shot BlindDrop catchup when hot_domain_limit is 0"
                )]
                let _ = Box::pin(fabric.pull_cold_domain_blind_once(domain)).await;
            }

            let connected_member_peers = fabric.connected_member_peers_for_domain(domain);
            for peer_ep in connected_member_peers.into_iter().take(2) {
                if !fabric.is_local_device_unlocked_and_active() {
                    break;
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort catchup peer sync on domain focus"
                )]
                let _ = fabric.sync_with_peer(peer_ep, domain).await;
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        self.register_mesh_task(task.abort_handle());
        #[cfg(target_arch = "wasm32")]
        drop(task);
    }

    pub(crate) fn connected_member_peers_for_domain(
        &self,
        domain: AccessDomainId,
    ) -> Vec<EndpointId> {
        let candidates: Vec<(EndpointId, node_substrate::UserId)> = self
            .state
            .lock()
            .map(|st| {
                st.preferred_sessions
                    .iter()
                    .filter(|(_, sess)| !sess.is_closed())
                    .map(|(&ep, sess)| (ep, sess.verified.peer().user))
                    .collect()
            })
            .unwrap_or_default();
        candidates
            .into_iter()
            .filter(|(_, user)| {
                self.node
                    .effective_role(domain, *user)
                    .ok()
                    .flatten()
                    .is_some()
            })
            .map(|(ep, _)| ep)
            .collect()
    }

    /// Executes one bounded-concurrency background patrol tick across due cold domains.
    ///
    /// Driven strictly by `EnvPort::monotonic_ms()` so deterministic memory-HAL tests can advance
    /// the monotonic clock and exercise exponential backoff and auto-promotion without sleeps.
    pub async fn run_cold_domain_patrol_tick(self: &Arc<Self>) -> ColdPatrolTickReport {
        if !self.is_local_device_unlocked_and_active() {
            return ColdPatrolTickReport::default();
        }
        let start_gen = *self.session_shutdown_tx.borrow();
        let Ok((_, cold_set)) = self.compute_hot_cold_sets() else {
            return ColdPatrolTickReport::default();
        };
        let now_ms = self.node.env().monotonic_ms();
        let due_domains = match self.state.lock() {
            Ok(mut st) => st.hot_cold.select_due_cold_domains(
                &cold_set,
                now_ms,
                MAX_COLD_DOMAINS_PER_PATROL_TICK,
            ),
            Err(_) => return ColdPatrolTickReport::default(),
        };
        if due_domains.is_empty() {
            return ColdPatrolTickReport::default();
        }

        let mut tasks = Vec::with_capacity(due_domains.len());
        for domain in due_domains {
            let fabric = Arc::clone(self);
            let sem = Arc::clone(&self.cold_patrol_semaphore);
            tasks.push(spawn(async move {
                let _in_flight = InFlightColdPatrolGuard {
                    fabric: Arc::clone(&fabric),
                    domain,
                };
                let Ok(_permit) = sem.acquire_owned().await else {
                    return (domain, false, false);
                };
                if !fabric.is_local_device_unlocked_and_active()
                    || *fabric.session_shutdown_tx.borrow() != start_gen
                {
                    return (domain, false, false);
                }
                let (checked, promoted) =
                    Box::pin(fabric.patrol_single_cold_domain(domain, start_gen)).await;
                (domain, checked, promoted)
            }));
        }

        let mut report = ColdPatrolTickReport::default();
        for task in tasks {
            if let Ok((domain, checked, promoted)) = task.await {
                if checked {
                    report.checked = report.checked.saturating_add(1);
                }
                if promoted {
                    report.promoted.push(domain);
                }
            }
        }
        report
    }

    /// Performs a short-lived one-shot BlindDrop pull for a single cold `domain` without
    /// registering any persistent `drop_subscriptions` entry or joining any Gossip topic.
    /// Returns the set of domains that had genuinely new record/control/secret progress.
    pub(crate) async fn pull_cold_domain_blind_once(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeSet<AccessDomainId>, FabricError> {
        let mut progressed = BTreeSet::new();
        if !self.is_local_device_unlocked_and_active() || self.is_domain_barrier_active(domain)? {
            return Ok(progressed);
        }
        let Ok(local_dev) = self.node.local_device() else {
            return Ok(progressed);
        };
        let local_user = local_dev.user_id();
        let Some(dom_state) = self.node.domain_state(domain)? else {
            return Ok(progressed);
        };
        if self.node.effective_role(domain, local_user)?.is_none() {
            return Ok(progressed);
        }
        let Some(dom_secret) = self.node.domain_phase_secret(domain, dom_state.head())? else {
            return Ok(progressed);
        };

        let mut target_mailboxes: Vec<BlindMailboxKeys> = Vec::new();
        let dom_keys = derive_domain_blind_mailbox(domain, &dom_secret);
        self.register_drop_bucket_domain(dom_keys.mailbox_id, domain);
        target_mailboxes.push(dom_keys);

        let parent_domain = match dom_state.genesis().topology {
            DomainTopology::Root => domain,
            DomainTopology::ManagedChild { parent_domain, .. } => parent_domain,
        };
        if let Ok(Some(_)) = self.node.effective_role(parent_domain, local_user)
            && let Ok(Some(parent_state)) = self.node.domain_state(parent_domain)
            && let Ok(Some(parent_secret)) = self
                .node
                .domain_phase_secret(parent_domain, parent_state.head())
        {
            let user_keys = derive_user_blind_mailbox(parent_domain, &parent_secret, local_user);
            let user_already_subscribed = {
                let subs = self.drop_subscriptions.lock().await;
                subs.values()
                    .any(|s| s.buckets.contains(&user_keys.mailbox_id))
            };
            if !user_already_subscribed {
                target_mailboxes.push(user_keys);
            }
        }

        let self_ep = self.endpoint_id();
        let mut by_custodian: BTreeMap<EndpointId, BTreeMap<DropBucketId, BlindMailboxKeys>> =
            BTreeMap::new();
        for keys in target_mailboxes {
            let custodians = self
                .discover_blind_drop_custodians_async(keys.mailbox_id, DHT_DEFAULT_REPLICATION_K)
                .await;
            for custodian in custodians {
                if custodian == self_ep {
                    continue;
                }
                by_custodian
                    .entry(custodian)
                    .or_default()
                    .entry(keys.mailbox_id)
                    .or_insert_with(|| keys.clone());
            }
        }

        for (custodian, map) in by_custodian {
            if !self.is_local_device_unlocked_and_active() {
                break;
            }
            let mailboxes: Vec<BlindMailboxKeys> = map.into_values().collect();
            if let Ok(found) = self.pull_blind_drop_once(custodian, mailboxes).await {
                progressed.extend(found);
            }
        }
        Ok(progressed)
    }

    async fn patrol_single_cold_domain(
        self: &Arc<Self>,
        domain: AccessDomainId,
        start_gen: u64,
    ) -> (bool, bool) {
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            return (false, false);
        }
        if self.is_domain_barrier_active(domain).unwrap_or(true) {
            return (false, false);
        }
        // Re-verify domain is still cold before issuing any network traffic.
        if self.is_domain_in_hot_set(domain).unwrap_or(true) {
            return (false, false);
        }

        let mut progressed_domains = Box::pin(self.pull_cold_domain_blind_once(domain))
            .await
            .unwrap_or_default();

        // If no BlindDrop items were genuinely admitted and an already-connected PeerSession
        // exists for an active member of `domain`, perform one lightweight Sync check.
        if !progressed_domains.contains(&domain)
            && self.is_local_device_unlocked_and_active()
            && *self.session_shutdown_tx.borrow() == start_gen
            && let Some(peer_ep) = self
                .connected_member_peers_for_domain(domain)
                .into_iter()
                .next()
            && self
                .sync_with_peer_counted(peer_ep, domain)
                .await
                .unwrap_or(false)
        {
            progressed_domains.insert(domain);
        }

        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            return (true, false);
        }

        for &progressed_domain in &progressed_domains {
            if progressed_domain != domain {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort promotion of newly progressed child domain discovered during cold patrol"
                )]
                let _ = self
                    .record_domain_activity_and_reconcile(
                        progressed_domain,
                        DropReconcileMode::AwaitAlways,
                    )
                    .await;
            }
        }
        if progressed_domains.contains(&domain) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort promotion of cold domain after admitting new record or control"
            )]
            let _ = self
                .record_domain_activity_and_reconcile(domain, DropReconcileMode::AwaitAlways)
                .await;
            let promoted = self.is_domain_in_hot_set(domain).unwrap_or(false);
            return (true, promoted);
        }

        // Empty patrol (or AlreadyKnown only): DO NOT refresh LRU, DO NOT promote; double backoff.
        let now_ms = self.node.env().monotonic_ms();
        if let Ok(mut st) = self.state.lock() {
            st.hot_cold.record_empty_patrol(domain, now_ms);
        }
        (true, false)
    }
}
