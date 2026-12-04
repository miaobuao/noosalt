//! Independent Push Agent ECS component (`BlindPushAgentComponent`, desktop/CLI only).
//!
//! Architectural properties:
//! - Registers a single-ALPN `NodeServiceHandler` for `"blind-push/v1"` (`ControlRpc`, `64 KiB`
//!   max frame) without modifying `peer-fabric`.
//! - Enforces 1-RTT challenge + owner-principal binding + monotonic `revision` + adaptive
//!   challenge-bound BLAKE3 PoW + 3-tier anti-abuse quotas + per-principal/per-subnet tombstone
//!   isolation + per-target token-bucket rate limits.
//! - Serializes all `ServiceKv` + in-memory state transitions under `mutation_gate` with
//!   persist-before-memory consistency, live 30-day lease expiry sweeps, and strict `lifecycle_gen`
//!   fencing on policy and lock transitions.
//! - Uses `FabricNode::subscribe_local_custodian_observer` (zero network dials) for co-located
//!   local mailboxes and decoupled, concurrency-bounded `FabricNode::open_external_blind_observer_stream`
//!   (auto-sharded `> 512` buckets, partial-shard death detection, per-custodian exponential dial
//!   backoff, debounced auto-reconnect, bypassing host `dedicated_only`) for remote custodians.
//! - Deduplicates `k=3` custodian replicas by `(reg_key, pin_id)`, coalesces bursts over a 3s
//!   monotonic window via `EnvPort`, dispatches deliveries through a bounded async pool so one slow
//!   push target never head-of-line blocks other clients, checks live caller authorization and lease
//!   expiry immediately before every delivery (and before any `413 -> Tickle` retry), enforces
//!   per-registration `NotifyOnly` stripping, and handles `404/410` (`target_revision` guard), `413`
//!   (single `Tickle` retry), `429` (`Retry-After` backoff with active-registration guard), and
//!   `401/403` (operator alert without deleting registrations).
//! - Synchronously tears down observers and zeroizes the in-memory VAPID key on `on_lock()` while
//!   retaining the sealed VAPID seed and active registrations on disk for `on_unlock()` recovery.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::task::Poll;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::{EndpointId, EnvPort, NodeError, RecordId, WireValue};
use peer_fabric::{
    BlindAccessTokenScope, BlindDropCustodianMode, DHT_DEFAULT_REPLICATION_K,
    DelegatedMailboxWatch, DropBucketId, DropCursorState, DropSubDeliveryMode,
    ExternalBlindDropEvent, ExternalBlindObserverControl, ExternalBlindWatchSpec, FabricError,
    FabricFuture, FabricNode, LocalObserverControl, MAX_BLIND_POW_DIFFICULTY_BITS,
    MAX_DROP_BUCKETS_PER_STREAM, NodeServiceHandler, ServiceInboundPool, ServiceRegistrationGuard,
    ServiceStreamContext, VerifiedBlindCaller,
};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::delivery::{PushDeliveryOutcome, PushDeliveryPort, PushDeliveryRequest};
use crate::hint::PushFrameV1;
use crate::rules::validate_push_target_url;
use crate::store::{
    MAX_PUSH_TOMBSTONES, PUSH_REGISTRATION_TTL_MS, PersistedVerifiedCaller, PushOwnerPrincipal,
    PushRegKey, StoredPushRegistration, StoredPushTombstone, agent_reg_kv_key,
    agent_tombstone_kv_key, clamp_lease_expiry_wall_ms, commit_push_lease_maintenance,
    delete_push_kv_keys, ensure_push_storage_version, load_active_push_registrations,
    load_active_push_tombstones, load_or_create_vapid_seed,
    remove_registration_and_save_tombstone_with_evictions, save_push_registration,
};
use crate::webpush_crypto::{
    DEFAULT_VAPID_JWT_TTL_SECS, VapidKeyPair, WebPushCryptoError, encrypt_webpush_aes128gcm,
};
use crate::wire::{
    BlindPushChallengeV1, BlindPushRpcReq, BlindPushRpcResp, MAX_BLIND_PUSH_RPC_FRAME_BYTES,
    MAX_PUSH_INLINE_ENVELOPE_BYTES, PushAgentMode, PushAgentPolicy, PushMailboxWatchV1,
    PushRejectReason, blind_push_service_channel_name, push_register_op_digest,
    push_unregister_op_digest, verify_push_pow,
};

/// Default monotonic burst coalescing window per registration (`3s`).
pub const DEFAULT_PUSH_COALESCE_WINDOW_MS: u64 = 3_000;
/// Default Web Push message TTL header (`12h` in seconds).
pub const DEFAULT_PUSH_TTL_SECS: u32 = 12 * 60 * 60;
/// Maximum simultaneous remote custodian observer connections maintained by one Push Agent.
pub const MAX_REMOTE_OBSERVERS: usize = 64;
/// Maximum unverified `custodian_hints` accepted per registration from a `Public` caller.
pub const MAX_PUBLIC_CUSTODIAN_HINTS_PER_REG: usize = DHT_DEFAULT_REPLICATION_K;
/// Default background lease expiry & observer health maintenance check interval (`30s`).
pub const OBSERVER_HEALTH_CHECK_INTERVAL_MS: u64 = 30_000;
/// Default backoff duration when a push service returns `429` without `Retry-After` (`30s`).
const DEFAULT_RATE_LIMIT_BACKOFF_MS: u64 = 30_000;
/// Retention window for `(reg_key, pin_id)` cross-replica deduplication (`10 min` monotonic).
const RECENT_PIN_TTL_MS: u64 = 10 * 60 * 1_000;
/// Maximum cached `(reg_key, pin_id)` entries before FIFO eviction.
const MAX_RECENT_PIN_ENTRIES: usize = 8_192;
/// Bounded internal event fan-in queue from local and remote observer readers.
const AGENT_OBSERVER_EVENT_QUEUE_CAP: usize = 256;
/// Maximum concurrent outbound remote observer dial handshakes during reconciliation.
const MAX_CONCURRENT_OBSERVER_DIALS: usize = 8;
/// Per-custodian dial timeout for remote external observer streams (`10s` via `EnvPort`).
const REMOTE_OBSERVER_DIAL_TIMEOUT_MS: u64 = 10_000;
/// Base exponential dial backoff after a failed remote custodian dial (`1s`).
const OBSERVER_DIAL_BACKOFF_BASE_MS: u64 = 1_000;
/// Maximum exponential dial backoff cap for unreachable remote custodians (`60s`).
const OBSERVER_DIAL_BACKOFF_MAX_MS: u64 = 60_000;
/// Hard bound on tracked per-custodian dial backoff entries.
const MAX_DIAL_BACKOFF_ENTRIES: usize = 256;
/// Debounce delay before attempting reconnect after an unexpected observer stream close (`1s`).
const OBSERVER_RECONNECT_DEBOUNCE_MS: u64 = 1_000;
/// Maximum concurrent in-flight outbound Web Push deliveries across all targets.
const MAX_CONCURRENT_PUSH_DELIVERIES: usize = 32;
/// Maximum queued + in-flight background delivery tasks before backpressure drops excess jobs.
const MAX_QUEUED_PUSH_DELIVERIES: usize = 256;
/// Default per-principal tombstone cap (prevents one principal from evicting others' tombstones).
const DEFAULT_MAX_TOMBSTONES_PER_PRINCIPAL: usize = 64;
/// Default per-subnet tombstone cap for public callers.
const DEFAULT_MAX_TOMBSTONES_PER_SUBNET: usize = 128;

/// 3-tier anti-abuse registration quotas, tombstone isolation caps, and per-target delivery limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PushAgentQuotas {
    pub max_regs_per_public_principal: usize,
    pub max_regs_per_privileged_principal: usize,
    pub max_regs_per_subnet: usize,
    pub max_global_regs: usize,
    pub max_global_unique_mailboxes: usize,
    pub max_tombstones_per_principal: usize,
    pub max_tombstones_per_subnet: usize,
    pub max_global_tombstones: usize,
    pub max_remote_observers: usize,
    pub target_rate_bucket_capacity: u32,
    pub target_rate_refill_interval_ms: u64,
    pub coalesce_window_ms: u64,
}

impl Default for PushAgentQuotas {
    fn default() -> Self {
        Self {
            max_regs_per_public_principal: 8,
            max_regs_per_privileged_principal: 32,
            max_regs_per_subnet: 32,
            max_global_regs: 1_024,
            max_global_unique_mailboxes: 4_096,
            max_tombstones_per_principal: DEFAULT_MAX_TOMBSTONES_PER_PRINCIPAL,
            max_tombstones_per_subnet: DEFAULT_MAX_TOMBSTONES_PER_SUBNET,
            max_global_tombstones: MAX_PUSH_TOMBSTONES,
            max_remote_observers: MAX_REMOTE_OBSERVERS,
            target_rate_bucket_capacity: 12,
            target_rate_refill_interval_ms: DEFAULT_PUSH_COALESCE_WINDOW_MS,
            coalesce_window_ms: DEFAULT_PUSH_COALESCE_WINDOW_MS,
        }
    }
}

/// Errors raised by `BlindPushAgentComponent` lifecycle and configuration methods.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PushAgentError {
    Node(NodeError),
    Fabric(FabricError),
    Crypto(WebPushCryptoError),
    InvalidPolicy(String),
}

impl From<NodeError> for PushAgentError {
    fn from(value: NodeError) -> Self {
        Self::Node(value)
    }
}

impl From<FabricError> for PushAgentError {
    fn from(value: FabricError) -> Self {
        Self::Fabric(value)
    }
}

impl From<WebPushCryptoError> for PushAgentError {
    fn from(value: WebPushCryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl fmt::Display for PushAgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PushAgentError {}

/// Observable diagnostic counters for the Push Agent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PushAgentStats {
    pub delivered_count: u64,
    pub deduped_events: u64,
    pub coalesced_events: u64,
    pub gone_removed_count: u64,
    pub gone_stale_ignored_count: u64,
    pub payload_too_large_downgrades: u64,
    pub rate_limited_count: u64,
    pub vapid_auth_rejected_count: u64,
    pub transient_error_count: u64,
    pub revoked_evictions: u64,
    pub expired_evictions: u64,
    pub observer_reconnects: u64,
    pub delivery_dropped_overloaded: u64,
}

#[derive(Default)]
struct RecentPinCache {
    seen: BTreeMap<(PushRegKey, RecordId), u64>,
    order: VecDeque<(PushRegKey, RecordId)>,
}

impl RecentPinCache {
    fn clear(&mut self) {
        self.seen.clear();
        self.order.clear();
    }

    fn remove_for_reg(&mut self, reg_key: &PushRegKey) {
        self.seen.retain(|(rk, _), _| rk != reg_key);
        self.order.retain(|(rk, _)| rk != reg_key);
    }

    /// Inserts `(reg_key, pin_id)` if unseen within `RECENT_PIN_TTL_MS`. Returns `true` if fresh,
    /// `false` if duplicate.
    fn insert_if_new(&mut self, reg_key: PushRegKey, pin_id: RecordId, now_mono: u64) -> bool {
        let key = (reg_key, pin_id);
        if let Some(&seen_at) = self.seen.get(&key) {
            if now_mono.saturating_sub(seen_at) < RECENT_PIN_TTL_MS {
                return false;
            }
            self.seen.insert(key, now_mono);
            return true;
        }
        while self.seen.len() >= MAX_RECENT_PIN_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen.insert(key, now_mono);
        self.order.push_back(key);
        true
    }
}

#[derive(Clone, Debug)]
struct TargetRateBucket {
    tokens: u32,
    last_refill_mono_ms: u64,
}

impl TargetRateBucket {
    fn new(capacity: u32, now_mono: u64) -> Self {
        Self {
            tokens: capacity,
            last_refill_mono_ms: now_mono,
        }
    }

    fn refill(&mut self, capacity: u32, interval_ms: u64, now_mono: u64) {
        if interval_ms == 0 {
            self.tokens = capacity;
            self.last_refill_mono_ms = now_mono;
            return;
        }
        let elapsed = now_mono.saturating_sub(self.last_refill_mono_ms);
        let added = elapsed / interval_ms;
        if added > 0 {
            let add_u32 = u32::try_from(added).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(add_u32).min(capacity);
            self.last_refill_mono_ms = self
                .last_refill_mono_ms
                .saturating_add(added.saturating_mul(interval_ms));
        }
    }

    fn next_ready_mono_ms(&self, interval_ms: u64, now_mono: u64) -> u64 {
        if self.tokens > 0 || interval_ms == 0 {
            return now_mono;
        }
        self.last_refill_mono_ms.saturating_add(interval_ms)
    }

    fn consume_one(&mut self) {
        self.tokens = self.tokens.saturating_sub(1);
    }
}

#[derive(Clone)]
struct PendingCoalescedEvent {
    event: ExternalBlindDropEvent,
    coalesced_count: u64,
}

#[derive(Default)]
struct CoalesceSlot {
    cooldown_until_mono_ms: u64,
    backoff_until_mono_ms: u64,
    pending: Option<PendingCoalescedEvent>,
    timer_armed: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct DialBackoffEntry {
    failures: u32,
    retry_after_mono_ms: u64,
}

struct ActiveLocalObserver {
    control: LocalObserverControl,
    watched: BTreeMap<DropBucketId, DropSubDeliveryMode>,
    _reader: AbortOnDropHandle<()>,
}

struct ActiveRemoteObserver {
    control: Arc<ExternalBlindObserverControl>,
    watched: BTreeMap<DropBucketId, DropSubDeliveryMode>,
    expected_shards: usize,
    _reader: AbortOnDropHandle<()>,
}

type DesiredWatchMap = BTreeMap<DropBucketId, (DelegatedMailboxWatch, DropSubDeliveryMode)>;

struct AgentState {
    locked: bool,
    state_hydrated: bool,
    lifecycle_gen: u64,
    session_gen: u64,
    policy: PushAgentPolicy,
    quotas: PushAgentQuotas,
    vapid_key: Option<VapidKeyPair>,
    registrations: BTreeMap<PushRegKey, StoredPushRegistration>,
    tombstones: BTreeMap<PushRegKey, StoredPushTombstone>,
    pending_kv_deletes: BTreeSet<PushRegKey>,
    recent_pins: RecentPinCache,
    coalesce: BTreeMap<PushRegKey, CoalesceSlot>,
    rate_limits: BTreeMap<PushRegKey, TargetRateBucket>,
    local_observer: Option<ActiveLocalObserver>,
    remote_observers: BTreeMap<EndpointId, ActiveRemoteObserver>,
    dial_backoff: BTreeMap<EndpointId, DialBackoffEntry>,
    event_tx: Option<mpsc::Sender<ExternalBlindDropEvent>>,
    event_loop_handle: Option<AbortOnDropHandle<()>>,
    reconcile_worker_handle: Option<AbortOnDropHandle<()>>,
    maintenance_handle: Option<AbortOnDropHandle<()>>,
    bg_tasks: Vec<tokio::task::AbortHandle>,
    stats: PushAgentStats,
    service_guard: Option<ServiceRegistrationGuard>,
}

impl AgentState {
    fn new(policy: PushAgentPolicy, quotas: PushAgentQuotas, initially_locked: bool) -> Self {
        Self {
            locked: initially_locked,
            state_hydrated: false,
            lifecycle_gen: 0,
            session_gen: 0,
            policy,
            quotas,
            vapid_key: None,
            registrations: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            pending_kv_deletes: BTreeSet::new(),
            recent_pins: RecentPinCache::default(),
            coalesce: BTreeMap::new(),
            rate_limits: BTreeMap::new(),
            local_observer: None,
            remote_observers: BTreeMap::new(),
            dial_backoff: BTreeMap::new(),
            event_tx: None,
            event_loop_handle: None,
            reconcile_worker_handle: None,
            maintenance_handle: None,
            bg_tasks: Vec::new(),
            stats: PushAgentStats::default(),
            service_guard: None,
        }
    }

    fn register_bg_task(&mut self, handle: tokio::task::AbortHandle) {
        if self.bg_tasks.len() >= 128 {
            self.bg_tasks.retain(|h| !h.is_finished());
        }
        self.bg_tasks.push(handle);
    }

    fn teardown_runtime_state(&mut self) {
        self.state_hydrated = false;
        self.session_gen = self.session_gen.wrapping_add(1);
        self.vapid_key = None;
        self.local_observer = None;
        self.remote_observers.clear();
        self.dial_backoff.clear();
        self.event_tx = None;
        self.event_loop_handle = None;
        self.reconcile_worker_handle = None;
        self.maintenance_handle = None;
        for h in self.bg_tasks.drain(..) {
            h.abort();
        }
        self.tombstones.clear();
        self.pending_kv_deletes.clear();
        self.coalesce.clear();
        self.recent_pins.clear();
        self.rate_limits.clear();
    }

    fn record_dial_failure(&mut self, custodian: EndpointId, now_mono: u64) {
        if !self.dial_backoff.contains_key(&custodian)
            && self.dial_backoff.len() >= MAX_DIAL_BACKOFF_ENTRIES
            && let Some(oldest) = self
                .dial_backoff
                .iter()
                .min_by_key(|(_, entry)| entry.retry_after_mono_ms)
                .map(|(k, _)| *k)
        {
            self.dial_backoff.remove(&oldest);
        }
        let entry = self.dial_backoff.entry(custodian).or_default();
        entry.failures = entry.failures.saturating_add(1);
        let shift = entry.failures.saturating_sub(1).min(6);
        let delay_ms = OBSERVER_DIAL_BACKOFF_BASE_MS
            .saturating_mul(1u64 << shift)
            .min(OBSERVER_DIAL_BACKOFF_MAX_MS);
        entry.retry_after_mono_ms = now_mono.saturating_add(delay_ms);
    }

    fn compute_required_pow_bits(&self) -> u8 {
        match self.policy.mode {
            PushAgentMode::Off => 0,
            PushAgentMode::Private => self.policy.private_pow_bits,
            PushAgentMode::Public => {
                let reg_count = self.registrations.len();
                let mb_count = self.unique_mailbox_count();
                let pressure_bonus: u8 = if reg_count >= 512 || mb_count >= 2_048 {
                    6
                } else if reg_count >= 256 || mb_count >= 1_024 {
                    4
                } else if reg_count >= 64 || mb_count >= 256 {
                    2
                } else {
                    0
                };
                self.policy
                    .public_base_pow_bits
                    .saturating_add(pressure_bonus)
                    .min(MAX_BLIND_POW_DIFFICULTY_BITS)
            }
        }
    }

    fn unique_mailbox_count(&self) -> usize {
        let mut set = BTreeSet::new();
        for reg in self.registrations.values() {
            for w in &reg.watches {
                set.insert(w.watch.mailbox_id());
            }
        }
        set.len()
    }

    fn check_quotas_for_registration(
        &self,
        reg_key: &PushRegKey,
        caller: &PersistedVerifiedCaller,
        accepted_watches: &[PushMailboxWatchV1],
    ) -> bool {
        let is_existing = self.registrations.contains_key(reg_key);
        let principal_limit = match caller {
            PersistedVerifiedCaller::Public { .. } => self.quotas.max_regs_per_public_principal,
            PersistedVerifiedCaller::AccountDevice(_)
            | PersistedVerifiedCaller::AccessToken { .. } => {
                self.quotas.max_regs_per_privileged_principal
            }
        };

        if !is_existing {
            // Tier 1: per-principal cap.
            let principal_count = self
                .registrations
                .keys()
                .filter(|(owner, _)| *owner == reg_key.0)
                .count();
            if principal_count >= principal_limit {
                return false;
            }

            // Tier 2: per-subnet (/24 or /48) cap for public callers.
            if let Some(subnet) = caller.public_subnet() {
                let subnet_count = self
                    .registrations
                    .values()
                    .filter(|r| r.caller.public_subnet() == Some(subnet))
                    .count();
                if subnet_count >= self.quotas.max_regs_per_subnet {
                    return false;
                }
            }

            // Tier 3a: global registration cap.
            if self.registrations.len() >= self.quotas.max_global_regs {
                return false;
            }
        }

        // Tier 3b: global unique watched mailbox cap.
        let mut unique = BTreeSet::new();
        for (k, r) in &self.registrations {
            if k == reg_key {
                continue;
            }
            for w in &r.watches {
                unique.insert(w.watch.mailbox_id());
            }
        }
        for w in accepted_watches {
            unique.insert(w.watch.mailbox_id());
        }
        unique.len() <= self.quotas.max_global_unique_mailboxes
    }

    fn is_stale_revision(&self, reg_key: &PushRegKey, revision: u64) -> bool {
        self.registrations
            .get(reg_key)
            .is_some_and(|existing| existing.revision >= revision)
            || self
                .tombstones
                .get(reg_key)
                .is_some_and(|tomb| tomb.last_revision >= revision)
    }

    /// Plans deterministic tombstone evictions enforcing per-principal, per-subnet, and global
    /// caps so no single caller or public subnet can displace another principal's tombstones.
    fn plan_tombstone_evictions(&self, tomb: &StoredPushTombstone) -> Vec<PushRegKey> {
        let target_key = tomb.reg_key();
        if self.tombstones.contains_key(&target_key) {
            return Vec::new();
        }
        let principal_cap = self.quotas.max_tombstones_per_principal.max(1);
        let subnet_cap = self.quotas.max_tombstones_per_subnet.max(1);
        let global_cap = self.quotas.max_global_tombstones.max(1);

        let mut evicted = BTreeSet::new();

        // 1. Per-principal isolation cap: evict only this principal's oldest tombstones.
        loop {
            let principal_count = self
                .tombstones
                .keys()
                .filter(|k| k.0 == tomb.owner && !evicted.contains(*k))
                .count();
            if principal_count < principal_cap {
                break;
            }
            let Some(oldest) = self
                .tombstones
                .iter()
                .filter(|(k, _)| k.0 == tomb.owner && !evicted.contains(*k))
                .min_by_key(|(k, t)| (t.expires_at_wall_ms, **k))
                .map(|(k, _)| *k)
            else {
                break;
            };
            evicted.insert(oldest);
        }

        // 2. Per-subnet isolation cap for public callers.
        if let Some(subnet) = tomb.source_subnet {
            loop {
                let subnet_count = self
                    .tombstones
                    .iter()
                    .filter(|(k, t)| t.source_subnet == Some(subnet) && !evicted.contains(*k))
                    .count();
                if subnet_count < subnet_cap {
                    break;
                }
                let Some(oldest) = self
                    .tombstones
                    .iter()
                    .filter(|(k, t)| t.source_subnet == Some(subnet) && !evicted.contains(*k))
                    .min_by_key(|(k, t)| (t.expires_at_wall_ms, **k))
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                evicted.insert(oldest);
            }
        }

        // 3. Global cap: prefer evicting this principal/subnet first, then globally oldest.
        while self.tombstones.len().saturating_sub(evicted.len()) >= global_cap {
            let candidate = self
                .tombstones
                .iter()
                .filter(|(k, _)| k.0 == tomb.owner && !evicted.contains(*k))
                .min_by_key(|(k, t)| (t.expires_at_wall_ms, **k))
                .or_else(|| {
                    tomb.source_subnet.and_then(|subnet| {
                        self.tombstones
                            .iter()
                            .filter(|(k, t)| {
                                t.source_subnet == Some(subnet) && !evicted.contains(*k)
                            })
                            .min_by_key(|(k, t)| (t.expires_at_wall_ms, **k))
                    })
                })
                .or_else(|| {
                    self.tombstones
                        .iter()
                        .filter(|(k, _)| !evicted.contains(*k))
                        .min_by_key(|(k, t)| (t.expires_at_wall_ms, **k))
                })
                .map(|(k, _)| *k);
            let Some(oldest) = candidate else {
                break;
            };
            evicted.insert(oldest);
        }

        evicted.into_iter().collect()
    }

    fn apply_tombstone_with_evictions(
        &mut self,
        tomb: StoredPushTombstone,
        evicted: &[PushRegKey],
    ) {
        for old_k in evicted {
            self.tombstones.remove(old_k);
        }
        self.tombstones.insert(tomb.reg_key(), tomb);
    }
}

#[derive(Clone, Copy)]
struct PreparedDeliveryMeta {
    lifecycle_gen: u64,
    reg_key: PushRegKey,
    target_revision: u64,
    mailbox_id: DropBucketId,
    pin_id: RecordId,
    allow_encrypted_hint: bool,
    was_encrypted_hint: bool,
}

struct PreparedDelivery {
    meta: PreparedDeliveryMeta,
    request: PushDeliveryRequest,
    tickle_fallback_request: Option<PushDeliveryRequest>,
}

async fn with_env_timeout<T, F: Future<Output = T>>(
    env: &dyn EnvPort,
    timeout_ms: u64,
    fut: F,
) -> Option<T> {
    let mut fut = std::pin::pin!(fut);
    let mut timer = std::pin::pin!(env.sleep_ms(timeout_ms));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(val) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(val));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

/// Independent ECS Push Agent component plugged into `FabricNode` over `"blind-push/v1"`.
pub struct BlindPushAgentComponent {
    fabric: Arc<FabricNode>,
    delivery: Arc<dyn PushDeliveryPort>,
    state: Mutex<AgentState>,
    mutation_gate: AsyncMutex<()>,
    local_reconcile_gate: AsyncMutex<()>,
    remote_reconcile_gate: AsyncMutex<()>,
    reconcile_notify: Arc<Notify>,
    delivery_exec_sem: Arc<Semaphore>,
    delivery_queue_sem: Arc<Semaphore>,
    self_weak: Mutex<Weak<Self>>,
}

impl BlindPushAgentComponent {
    /// Boots the Push Agent component, enforcing the `ServiceKv` storage version gate before any
    /// key creation or recovery, loading the sealed VAPID signer (when `mode != Off`), registering
    /// the `"blind-push/v1"` service handler, and restoring non-expired authorized registrations.
    pub async fn start(
        fabric: Arc<FabricNode>,
        policy: PushAgentPolicy,
        delivery: Arc<dyn PushDeliveryPort>,
    ) -> Result<Arc<Self>, PushAgentError> {
        Self::start_with_quotas(fabric, policy, PushAgentQuotas::default(), delivery).await
    }

    pub async fn start_with_quotas(
        fabric: Arc<FabricNode>,
        policy: PushAgentPolicy,
        quotas: PushAgentQuotas,
        delivery: Arc<dyn PushDeliveryPort>,
    ) -> Result<Arc<Self>, PushAgentError> {
        policy
            .validate()
            .map_err(|_| PushAgentError::InvalidPolicy("policy validation failed".into()))?;
        let local = fabric.local_node();
        let _ = ensure_push_storage_version(local).await?;
        let initially_locked = local.local_device().is_err();

        let agent = Arc::new(Self {
            fabric: Arc::clone(&fabric),
            delivery,
            state: Mutex::new(AgentState::new(policy.clone(), quotas, initially_locked)),
            mutation_gate: AsyncMutex::new(()),
            local_reconcile_gate: AsyncMutex::new(()),
            remote_reconcile_gate: AsyncMutex::new(()),
            reconcile_notify: Arc::new(Notify::new()),
            delivery_exec_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PUSH_DELIVERIES)),
            delivery_queue_sem: Arc::new(Semaphore::new(MAX_QUEUED_PUSH_DELIVERIES)),
            self_weak: Mutex::new(Weak::new()),
        });
        if let Ok(mut w) = agent.self_weak.lock() {
            *w = Arc::downgrade(&agent);
        }

        let channel_name = blind_push_service_channel_name()
            .map_err(|e| PushAgentError::InvalidPolicy(e.to_string()))?;
        let handler_weak: Weak<dyn NodeServiceHandler> =
            Arc::downgrade(&agent) as Weak<dyn NodeServiceHandler>;
        let guard = fabric.register_service_handler(channel_name, handler_weak)?;
        if let Ok(mut st) = agent.state.lock() {
            st.service_guard = Some(guard);
        }

        if policy.mode != PushAgentMode::Off && !initially_locked {
            agent.activate_unlocked_state().await?;
        }
        Ok(agent)
    }

    /// Gracefully stops observers, zeroizes in-memory VAPID key material, and unregisters the
    /// `"blind-push/v1"` service handler. Does NOT delete the persisted sealed VAPID seed.
    pub fn shutdown(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.locked = true;
            st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
            st.teardown_runtime_state();
            st.registrations.clear();
            st.service_guard = None;
        }
    }

    pub fn policy(&self) -> PushAgentPolicy {
        self.state
            .lock()
            .map(|st| st.policy.clone())
            .unwrap_or_default()
    }

    pub fn stats(&self) -> PushAgentStats {
        self.state.lock().map(|st| st.stats).unwrap_or_default()
    }

    pub fn is_locked(&self) -> bool {
        self.state.lock().map(|st| st.locked).unwrap_or(true)
    }

    pub fn vapid_public_key(&self) -> Option<[u8; 65]> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.vapid_key.as_ref().map(|k| *k.public_key_bytes()))
    }

    pub fn active_registration_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.registrations.len())
            .unwrap_or(0)
    }

    pub fn tombstone_count(&self) -> usize {
        self.state.lock().map(|st| st.tombstones.len()).unwrap_or(0)
    }

    pub fn coalesce_slot_count(&self) -> usize {
        self.state.lock().map(|st| st.coalesce.len()).unwrap_or(0)
    }

    pub fn active_remote_observer_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.remote_observers.len())
            .unwrap_or(0)
    }

    pub fn active_unique_mailbox_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.unique_mailbox_count())
            .unwrap_or(0)
    }

    pub fn has_local_observer(&self) -> bool {
        self.state
            .lock()
            .map(|st| {
                st.local_observer
                    .as_ref()
                    .is_some_and(|obs| obs.control.is_alive())
            })
            .unwrap_or(false)
    }

    pub async fn remote_observer_shard_count(&self, custodian: EndpointId) -> usize {
        let ctrl = self.state.lock().ok().and_then(|st| {
            st.remote_observers
                .get(&custodian)
                .map(|o| Arc::clone(&o.control))
        });
        match ctrl {
            Some(c) => c.shard_count().await,
            None => 0,
        }
    }

    /// Updates runtime policy (`Off | Private | Public`, rules, preview toggle, etc.).
    ///
    /// Transitioning to `Off` immediately tears down observers and zeroizes the in-memory VAPID
    /// signer WITHOUT deleting the persisted sealed VAPID seed from disk. Tightening policy while
    /// active immediately fences in-flight work (`lifecycle_gen`) and evicts registrations that
    /// are no longer authorized or whose target URL is no longer permitted.
    pub async fn set_policy(&self, policy: PushAgentPolicy) -> Result<(), PushAgentError> {
        policy
            .validate()
            .map_err(|_| PushAgentError::InvalidPolicy("policy validation failed".into()))?;
        let local = self.fabric.local_node();

        enum PolicyFollowup {
            Done,
            Activate,
            Reconcile,
        }

        let followup = {
            let _mutation = self.mutation_gate.lock().await;
            self.flush_pending_kv_deletes_under_mutation_gate().await;

            enum LockedAction {
                Done,
                Activate,
                Prune(Vec<PushRegKey>),
            }

            let action = {
                let Ok(mut st) = self.state.lock() else {
                    return Err(PushAgentError::InvalidPolicy("agent state poisoned".into()));
                };
                st.policy = policy.clone();
                st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
                if policy.mode == PushAgentMode::Off {
                    st.teardown_runtime_state();
                    st.registrations.clear();
                    LockedAction::Done
                } else if st.locked {
                    LockedAction::Done
                } else if !st.state_hydrated || st.vapid_key.is_none() {
                    LockedAction::Activate
                } else {
                    let access_policy = policy.access_policy();
                    let allow_lan = policy.effective_allow_private_lan_targets();
                    let pruned: Vec<PushRegKey> = st
                        .registrations
                        .iter()
                        .filter(|(_, reg)| {
                            !self.fabric.is_verified_blind_caller_authorized_with_policy(
                                reg.caller.to_verified(),
                                access_policy,
                                BlindAccessTokenScope::PushAgent,
                            ) || validate_push_target_url(
                                &reg.target.endpoint,
                                policy.mode,
                                &policy.allowed_rules,
                                allow_lan,
                            )
                            .is_err()
                        })
                        .map(|(k, _)| *k)
                        .collect();
                    LockedAction::Prune(pruned)
                }
            };

            match action {
                LockedAction::Done => PolicyFollowup::Done,
                LockedAction::Activate => PolicyFollowup::Activate,
                LockedAction::Prune(pruned) => {
                    if !pruned.is_empty() {
                        let kv_keys: Vec<Vec<u8>> = pruned.iter().map(agent_reg_kv_key).collect();
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort durable pruning of registrations disallowed by updated policy"
                        )]
                        let _ = delete_push_kv_keys(local, kv_keys).await;
                        if let Ok(mut st) = self.state.lock() {
                            for key in &pruned {
                                if st.registrations.remove(key).is_some() {
                                    st.coalesce.remove(key);
                                    st.rate_limits.remove(key);
                                    st.recent_pins.remove_for_reg(key);
                                    st.stats.revoked_evictions =
                                        st.stats.revoked_evictions.saturating_add(1);
                                }
                            }
                        }
                    }
                    PolicyFollowup::Reconcile
                }
            }
        };

        match followup {
            PolicyFollowup::Done => Ok(()),
            PolicyFollowup::Activate => self.activate_unlocked_state().await,
            PolicyFollowup::Reconcile => {
                self.reconcile_local_observer_only().await?;
                self.schedule_remote_reconcile();
                Ok(())
            }
        }
    }

    /// Reloads the sealed VAPID signer and non-expired authorized registrations after unlock.
    /// Serialized with background `on_unlock()` hydration so concurrent calls never overwrite
    /// freshly accepted registrations.
    pub async fn sync_after_unlock(&self) -> Result<(), PushAgentError> {
        let _ = self.fabric.local_node().local_device()?;
        {
            let Ok(mut st) = self.state.lock() else {
                return Err(PushAgentError::InvalidPolicy("agent state poisoned".into()));
            };
            st.locked = false;
            if st.policy.mode == PushAgentMode::Off {
                return Ok(());
            }
        }
        self.activate_unlocked_state().await
    }

    /// Sweeps any registrations whose caller is no longer authorized, deleting them from sealed
    /// storage and reconciling observers.
    pub async fn sweep_revoked_registrations(&self) {
        {
            let _mutation = self.mutation_gate.lock().await;
            let _ = self.evict_revoked_in_memory();
            self.flush_pending_kv_deletes_under_mutation_gate().await;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort local observer reconciliation after access revocation"
        )]
        let _ = self.reconcile_local_observer_only().await;
        self.schedule_remote_reconcile();
    }

    /// Live-sweeps any expired registrations and tombstones against current wall-clock time,
    /// deleting expired rows from `ServiceKv`, reclaiming quota slots, and reconciling observers.
    pub async fn sweep_expired(&self) -> usize {
        let removed_regs = {
            let _mutation = self.mutation_gate.lock().await;
            self.sweep_expired_under_mutation_gate().await
        };
        if removed_regs > 0 {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort local observer reconciliation after live expiry sweep"
            )]
            let _ = self.reconcile_local_observer_only().await;
            self.schedule_remote_reconcile();
        }
        removed_regs
    }

    async fn sweep_expired_under_mutation_gate(&self) -> usize {
        let local = self.fabric.local_node();
        let now_wall = local.env().wall_clock_ms();

        let (expired_regs, expired_tombs, clamped_regs, clamped_tombs) = {
            let Ok(st) = self.state.lock() else {
                return 0;
            };
            if st.locked || st.policy.mode == PushAgentMode::Off {
                return 0;
            }
            let mut expired_regs = Vec::new();
            let mut clamped_regs = Vec::new();
            for (k, reg) in &st.registrations {
                let clamped = clamp_lease_expiry_wall_ms(reg.expires_at_wall_ms, now_wall);
                if clamped <= now_wall {
                    expired_regs.push(*k);
                } else if clamped < reg.expires_at_wall_ms {
                    let mut updated = reg.clone();
                    updated.expires_at_wall_ms = clamped;
                    clamped_regs.push(updated);
                }
            }
            let mut expired_tombs = Vec::new();
            let mut clamped_tombs = Vec::new();
            for (k, tomb) in &st.tombstones {
                let clamped = clamp_lease_expiry_wall_ms(tomb.expires_at_wall_ms, now_wall);
                if clamped <= now_wall {
                    expired_tombs.push(*k);
                } else if clamped < tomb.expires_at_wall_ms {
                    let mut updated = *tomb;
                    updated.expires_at_wall_ms = clamped;
                    clamped_tombs.push(updated);
                }
            }
            (expired_regs, expired_tombs, clamped_regs, clamped_tombs)
        };

        if expired_regs.is_empty()
            && expired_tombs.is_empty()
            && clamped_regs.is_empty()
            && clamped_tombs.is_empty()
        {
            return 0;
        }

        let mut kv_keys = Vec::with_capacity(expired_regs.len() + expired_tombs.len());
        for key in &expired_regs {
            kv_keys.push(agent_reg_kv_key(key));
        }
        for key in &expired_tombs {
            kv_keys.push(agent_tombstone_kv_key(key));
        }
        if commit_push_lease_maintenance(local, kv_keys, &clamped_regs, &clamped_tombs)
            .await
            .is_err()
        {
            return 0;
        }

        let Ok(mut st) = self.state.lock() else {
            return 0;
        };
        if st.locked {
            return 0;
        }
        let mut removed_count = 0usize;
        for key in &expired_regs {
            let still_expired = st.registrations.get(key).is_some_and(|reg| {
                clamp_lease_expiry_wall_ms(reg.expires_at_wall_ms, now_wall) <= now_wall
            });
            if still_expired && st.registrations.remove(key).is_some() {
                st.coalesce.remove(key);
                st.rate_limits.remove(key);
                st.recent_pins.remove_for_reg(key);
                st.stats.expired_evictions = st.stats.expired_evictions.saturating_add(1);
                removed_count += 1;
            }
        }
        for updated in clamped_regs {
            if let Some(reg) = st.registrations.get_mut(&updated.reg_key())
                && reg.revision == updated.revision
            {
                reg.expires_at_wall_ms = reg.expires_at_wall_ms.min(updated.expires_at_wall_ms);
            }
        }
        for key in &expired_tombs {
            let still_expired = st.tombstones.get(key).is_some_and(|tomb| {
                clamp_lease_expiry_wall_ms(tomb.expires_at_wall_ms, now_wall) <= now_wall
            });
            if still_expired {
                st.tombstones.remove(key);
            }
        }
        for updated in clamped_tombs {
            if let Some(tomb) = st.tombstones.get_mut(&updated.reg_key())
                && tomb.last_revision == updated.last_revision
            {
                tomb.expires_at_wall_ms = tomb.expires_at_wall_ms.min(updated.expires_at_wall_ms);
            }
        }
        removed_count
    }

    async fn flush_pending_kv_deletes_under_mutation_gate(&self) {
        let local = self.fabric.local_node();
        let keys_to_delete: Vec<PushRegKey> = {
            let Ok(st) = self.state.lock() else {
                return;
            };
            if st.locked || st.pending_kv_deletes.is_empty() {
                return;
            }
            st.pending_kv_deletes
                .iter()
                .copied()
                .filter(|k| !st.registrations.contains_key(k))
                .collect()
        };
        if keys_to_delete.is_empty() {
            return;
        }
        let kv_keys: Vec<Vec<u8>> = keys_to_delete.iter().map(agent_reg_kv_key).collect();
        if delete_push_kv_keys(local, kv_keys).await.is_ok()
            && let Ok(mut st) = self.state.lock()
        {
            for k in &keys_to_delete {
                st.pending_kv_deletes.remove(k);
            }
        }
    }

    fn upgrade_self(&self) -> Option<Arc<Self>> {
        self.self_weak.lock().ok().and_then(|w| w.upgrade())
    }

    fn schedule_remote_reconcile(&self) {
        self.reconcile_notify.notify_one();
    }

    async fn activate_unlocked_state(&self) -> Result<(), PushAgentError> {
        let needs_reconcile = {
            let _mutation = self.mutation_gate.lock().await;
            let local = self.fabric.local_node();
            let hydration_plan = {
                let Ok(st) = self.state.lock() else {
                    return Err(PushAgentError::InvalidPolicy("agent state poisoned".into()));
                };
                if st.locked || st.policy.mode == PushAgentMode::Off {
                    return Ok(());
                }
                if st.state_hydrated && st.vapid_key.is_some() {
                    None
                } else {
                    Some((st.session_gen, st.policy.clone()))
                }
            };

            let Some((start_session_gen, policy_snapshot)) = hydration_plan else {
                // Already hydrated by a concurrent unlock task; still serialize behind
                // `reconcile_local_observer_only()` below before returning to callers.
                drop(_mutation);
                self.reconcile_local_observer_only().await?;
                self.schedule_remote_reconcile();
                return Ok(());
            };

            let seed = load_or_create_vapid_seed(local).await?;
            let vapid_key = VapidKeyPair::from_sealed_seed(&seed)?;
            let now_wall_ms = local.env().wall_clock_ms();
            let loaded_regs = load_active_push_registrations(local, now_wall_ms).await?;
            let loaded_tombs = load_active_push_tombstones(local, now_wall_ms).await?;

            let access_policy = policy_snapshot.access_policy();
            let allow_lan = policy_snapshot.effective_allow_private_lan_targets();
            let mut authorized_regs = BTreeMap::new();
            let mut pruned_kv_keys = Vec::new();
            for reg in loaded_regs {
                let caller_ok = self.fabric.is_verified_blind_caller_authorized_with_policy(
                    reg.caller.to_verified(),
                    access_policy,
                    BlindAccessTokenScope::PushAgent,
                );
                let target_ok = validate_push_target_url(
                    &reg.target.endpoint,
                    policy_snapshot.mode,
                    &policy_snapshot.allowed_rules,
                    allow_lan,
                )
                .is_ok();
                if caller_ok && target_ok {
                    authorized_regs.insert(reg.reg_key(), reg);
                } else {
                    pruned_kv_keys.push(agent_reg_kv_key(&reg.reg_key()));
                }
            }
            if !pruned_kv_keys.is_empty() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort prune of unauthorized or disallowed persisted registration on boot/unlock"
                )]
                let _ = delete_push_kv_keys(local, pruned_kv_keys).await;
            }

            let Some(agent_arc) = self.upgrade_self() else {
                return Ok(());
            };

            let Ok(mut st) = self.state.lock() else {
                return Err(PushAgentError::InvalidPolicy("agent state poisoned".into()));
            };
            if st.locked
                || st.policy.mode == PushAgentMode::Off
                || st.session_gen != start_session_gen
            {
                false
            } else {
                st.vapid_key = Some(vapid_key);
                st.registrations = authorized_regs;
                st.tombstones = loaded_tombs.into_iter().map(|t| (t.reg_key(), t)).collect();
                st.state_hydrated = true;

                if st.event_tx.is_none() {
                    let (tx, mut rx) = mpsc::channel(AGENT_OBSERVER_EVENT_QUEUE_CAP);
                    let agent_weak = Arc::downgrade(&agent_arc);
                    let loop_handle = AbortOnDropHandle::new(spawn(async move {
                        while let Some(ev) = rx.recv().await {
                            let Some(agent) = agent_weak.upgrade() else {
                                break;
                            };
                            agent.handle_observer_event(ev);
                        }
                    }));
                    st.event_tx = Some(tx);
                    st.event_loop_handle = Some(loop_handle);
                }

                if st.reconcile_worker_handle.is_none() {
                    let notify = Arc::clone(&self.reconcile_notify);
                    let agent_weak = Arc::downgrade(&agent_arc);
                    let worker = AbortOnDropHandle::new(spawn(async move {
                        loop {
                            notify.notified().await;
                            let Some(agent) = agent_weak.upgrade() else {
                                break;
                            };
                            let active = agent
                                .state
                                .lock()
                                .map(|s| {
                                    !s.locked
                                        && s.policy.mode != PushAgentMode::Off
                                        && s.session_gen == start_session_gen
                                })
                                .unwrap_or(false);
                            if !active {
                                break;
                            }
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort background remote observer reconciliation"
                            )]
                            let _ = agent.reconcile_remote_observers().await;
                        }
                    }));
                    st.reconcile_worker_handle = Some(worker);
                }

                if st.maintenance_handle.is_none() {
                    let agent_weak = Arc::downgrade(&agent_arc);
                    let maint = AbortOnDropHandle::new(spawn(async move {
                        loop {
                            let Some(agent) = agent_weak.upgrade() else {
                                break;
                            };
                            let sleep_ms = agent.next_maintenance_sleep_ms(start_session_gen);
                            let Some(sleep_ms) = sleep_ms else {
                                break;
                            };
                            agent.fabric.local_node().env().sleep_ms(sleep_ms).await;
                            let Some(agent) = agent_weak.upgrade() else {
                                break;
                            };
                            let still_active = agent
                                .state
                                .lock()
                                .map(|s| {
                                    !s.locked
                                        && s.policy.mode != PushAgentMode::Off
                                        && s.session_gen == start_session_gen
                                })
                                .unwrap_or(false);
                            if !still_active {
                                break;
                            }
                            agent.run_maintenance_tick(start_session_gen).await;
                        }
                    }));
                    st.maintenance_handle = Some(maint);
                }
                true
            }
        };

        if needs_reconcile {
            self.reconcile_local_observer_only().await?;
            self.schedule_remote_reconcile();
        }
        Ok(())
    }

    fn next_maintenance_sleep_ms(&self, expected_session_gen: u64) -> Option<u64> {
        let now_mono = self.fabric.local_node().env().monotonic_ms();
        let Ok(st) = self.state.lock() else {
            return None;
        };
        if st.locked
            || st.policy.mode == PushAgentMode::Off
            || st.session_gen != expected_session_gen
        {
            return None;
        }
        let mut sleep_ms = OBSERVER_HEALTH_CHECK_INTERVAL_MS;
        for entry in st.dial_backoff.values() {
            if entry.retry_after_mono_ms > now_mono {
                let remaining = entry.retry_after_mono_ms.saturating_sub(now_mono).max(100);
                sleep_ms = sleep_ms.min(remaining);
            } else {
                sleep_ms = sleep_ms.min(100);
            }
        }
        Some(sleep_ms)
    }

    async fn run_maintenance_tick(&self, expected_session_gen: u64) {
        let now_wall = self.fabric.local_node().env().wall_clock_ms();
        let now_mono = self.fabric.local_node().env().monotonic_ms();

        // 1. Live lease expiry & backward wall-clock rollback clamping check.
        let needs_lease_maintenance = {
            let Ok(st) = self.state.lock() else {
                return;
            };
            if st.locked
                || st.policy.mode == PushAgentMode::Off
                || st.session_gen != expected_session_gen
            {
                return;
            }
            st.registrations.values().any(|reg| {
                let clamped = clamp_lease_expiry_wall_ms(reg.expires_at_wall_ms, now_wall);
                clamped <= now_wall || clamped < reg.expires_at_wall_ms
            }) || st.tombstones.values().any(|tomb| {
                let clamped = clamp_lease_expiry_wall_ms(tomb.expires_at_wall_ms, now_wall);
                clamped <= now_wall || clamped < tomb.expires_at_wall_ms
            })
        };
        if needs_lease_maintenance {
            let _ = self.sweep_expired().await;
        }

        // 2. Local & remote observer health check (including partial-shard death & backoff retries).
        let (local_needs_reconcile, remote_checks, has_due_backoff) = {
            let Ok(st) = self.state.lock() else {
                return;
            };
            if st.locked
                || st.policy.mode == PushAgentMode::Off
                || st.session_gen != expected_session_gen
            {
                return;
            }
            let local_dead = st
                .local_observer
                .as_ref()
                .is_some_and(|obs| !obs.control.is_alive());
            let remote_checks: Vec<(Arc<ExternalBlindObserverControl>, usize)> = st
                .remote_observers
                .values()
                .map(|obs| {
                    let min_shards = obs
                        .expected_shards
                        .max(obs.watched.len().div_ceil(MAX_DROP_BUCKETS_PER_STREAM));
                    (Arc::clone(&obs.control), min_shards)
                })
                .collect();
            let has_due_backoff = st
                .dial_backoff
                .values()
                .any(|entry| now_mono >= entry.retry_after_mono_ms);
            (local_dead, remote_checks, has_due_backoff)
        };

        if local_needs_reconcile {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort local observer recovery in periodic health check"
            )]
            let _ = self.reconcile_local_observer_only().await;
        }

        let mut remote_unhealthy = has_due_backoff;
        if !remote_unhealthy {
            for (ctrl, min_shards) in remote_checks {
                let live = ctrl.shard_count().await;
                if live == 0 || live < min_shards {
                    remote_unhealthy = true;
                    break;
                }
            }
        }
        if remote_unhealthy {
            self.schedule_remote_reconcile();
        }
    }

    fn evict_revoked_in_memory(&self) -> Vec<PushRegKey> {
        let Ok(mut st) = self.state.lock() else {
            return Vec::new();
        };
        if st.locked {
            return Vec::new();
        }
        let access_policy = st.policy.access_policy();
        let revoked: Vec<PushRegKey> = st
            .registrations
            .iter()
            .filter(|(_, reg)| {
                !self.fabric.is_verified_blind_caller_authorized_with_policy(
                    reg.caller.to_verified(),
                    access_policy,
                    BlindAccessTokenScope::PushAgent,
                )
            })
            .map(|(k, _)| *k)
            .collect();
        for key in &revoked {
            st.registrations.remove(key);
            st.coalesce.remove(key);
            st.rate_limits.remove(key);
            st.recent_pins.remove_for_reg(key);
            st.pending_kv_deletes.insert(*key);
            st.stats.revoked_evictions = st.stats.revoked_evictions.saturating_add(1);
        }
        revoked
    }

    /// Reconciles BOTH co-located local custodian observers and remote external blind observers
    /// against the union of active registrations.
    pub async fn reconcile_observers(&self) -> Result<(), PushAgentError> {
        self.reconcile_local_observer_only().await?;
        self.reconcile_remote_observers().await?;
        Ok(())
    }

    /// Reconciles ONLY the co-located local custodian observer (zero network dials, purely
    /// in-memory).
    async fn reconcile_local_observer_only(&self) -> Result<(), PushAgentError> {
        let _gate = self.local_reconcile_gate.lock().await;
        let self_ep = self.fabric.endpoint_id();
        let local_custodian_active =
            self.fabric.blind_drop_custodian_mode() != BlindDropCustodianMode::Off;

        let (
            start_session_gen,
            event_tx,
            desired_local,
            existing_local_alive,
            existing_local_buckets,
        ) = {
            let Ok(mut st) = self.state.lock() else {
                return Ok(());
            };
            if st.locked || st.policy.mode == PushAgentMode::Off {
                st.local_observer = None;
                return Ok(());
            }
            let Some(event_tx) = st.event_tx.clone() else {
                return Ok(());
            };

            let allow_preview = st.policy.allow_preview_forwarding;
            let mut desired_local: BTreeMap<
                DropBucketId,
                (DelegatedMailboxWatch, DropSubDeliveryMode),
            > = BTreeMap::new();

            if local_custodian_active {
                for reg in st.registrations.values() {
                    let hints = effective_reg_custodian_hints(reg);
                    let explicitly_wants_local = hints.contains(&self_ep);
                    if !(explicitly_wants_local || hints.is_empty()) {
                        continue;
                    }
                    let reg_allows_preview = allow_preview && reg.preview_enabled;
                    for w in &reg.watches {
                        let bucket = w.watch.mailbox_id();
                        let mode = if reg_allows_preview {
                            effective_watch_delivery_mode(w.delivery_mode)
                        } else {
                            DropSubDeliveryMode::NotifyOnly
                        };
                        merge_desired_watch(&mut desired_local, bucket, &w.watch, mode);
                    }
                }
            }

            let existing_local_alive = st
                .local_observer
                .as_ref()
                .is_some_and(|obs| obs.control.is_alive());
            if !existing_local_alive {
                st.local_observer = None;
            }
            let existing_local_buckets = st
                .local_observer
                .as_ref()
                .map(|obs| obs.watched.clone())
                .unwrap_or_default();
            (
                st.session_gen,
                event_tx,
                desired_local,
                existing_local_alive,
                existing_local_buckets,
            )
        };

        if desired_local.is_empty() {
            if let Ok(mut st) = self.state.lock() {
                st.local_observer = None;
            }
        } else if existing_local_alive {
            let mut to_add_or_update = Vec::new();
            for (&bucket, (watch, mode)) in &desired_local {
                if existing_local_buckets.get(&bucket) != Some(mode) {
                    to_add_or_update.push((watch.clone(), DropCursorState::Fresh, *mode, true));
                }
            }
            let to_remove: Vec<DropBucketId> = existing_local_buckets
                .keys()
                .copied()
                .filter(|b| !desired_local.contains_key(b))
                .collect();

            if !to_add_or_update.is_empty() || !to_remove.is_empty() {
                let mut local_obs = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|mut st| st.local_observer.take());
                let mut ok = true;
                if let Some(obs) = local_obs.as_mut() {
                    if !to_add_or_update.is_empty()
                        && obs
                            .control
                            .add_or_update_watches(to_add_or_update)
                            .await
                            .is_err()
                    {
                        ok = false;
                    }
                    if ok
                        && !to_remove.is_empty()
                        && obs.control.remove_buckets(to_remove).await.is_err()
                    {
                        ok = false;
                    }
                    if ok {
                        obs.watched = desired_local.iter().map(|(&b, (_, m))| (b, *m)).collect();
                    }
                } else {
                    ok = false;
                }
                if ok
                    && let Some(obs) = local_obs
                    && let Ok(mut st) = self.state.lock()
                    && !st.locked
                    && st.policy.mode != PushAgentMode::Off
                    && st.session_gen == start_session_gen
                {
                    st.local_observer = Some(obs);
                } else if !ok {
                    self.open_fresh_local_observer(
                        start_session_gen,
                        &desired_local,
                        event_tx.clone(),
                    )
                    .await;
                }
            }
        } else {
            self.open_fresh_local_observer(start_session_gen, &desired_local, event_tx)
                .await;
        }
        Ok(())
    }

    /// Reconciles remote external blind observers with bounded total observers, public hint caps,
    /// partial-shard death detection, per-custodian exponential dial backoff, and bounded
    /// concurrent dialing.
    async fn reconcile_remote_observers(&self) -> Result<(), PushAgentError> {
        let _gate = self.remote_reconcile_gate.lock().await;
        let self_ep = self.fabric.endpoint_id();
        let now_mono = self.fabric.local_node().env().monotonic_ms();

        let (start_session_gen, event_tx, desired_remote, existing_remote_keys) = {
            let Ok(mut st) = self.state.lock() else {
                return Ok(());
            };
            if st.locked || st.policy.mode == PushAgentMode::Off {
                st.remote_observers.clear();
                return Ok(());
            }
            let Some(event_tx) = st.event_tx.clone() else {
                return Ok(());
            };

            let allow_preview = st.policy.allow_preview_forwarding;
            let max_remote_observers = st.quotas.max_remote_observers.max(1);
            let mut desired_remote_all: BTreeMap<
                EndpointId,
                BTreeMap<DropBucketId, (DelegatedMailboxWatch, DropSubDeliveryMode)>,
            > = BTreeMap::new();
            let mut privileged_custodians: BTreeSet<EndpointId> = BTreeSet::new();

            for reg in st.registrations.values() {
                let is_privileged = !matches!(reg.caller, PersistedVerifiedCaller::Public { .. });
                let reg_allows_preview = allow_preview && reg.preview_enabled;
                let hints = effective_reg_custodian_hints(reg);
                let explicitly_wants_local = hints.contains(&self_ep);
                let explicit_remote: Vec<EndpointId> =
                    hints.iter().copied().filter(|&ep| ep != self_ep).collect();

                for w in &reg.watches {
                    let bucket = w.watch.mailbox_id();
                    let mode = if reg_allows_preview {
                        effective_watch_delivery_mode(w.delivery_mode)
                    } else {
                        DropSubDeliveryMode::NotifyOnly
                    };

                    let mut remote_targets = explicit_remote.clone();
                    if remote_targets.is_empty() && !explicitly_wants_local {
                        for ep in self.fabric.discover_blind_drop_custodians_cached(
                            bucket,
                            DHT_DEFAULT_REPLICATION_K,
                        ) {
                            if ep != self_ep && !remote_targets.contains(&ep) {
                                remote_targets.push(ep);
                            }
                        }
                    }

                    for custodian in remote_targets {
                        if is_privileged {
                            privileged_custodians.insert(custodian);
                        }
                        let per_custodian = desired_remote_all.entry(custodian).or_default();
                        merge_desired_watch(per_custodian, bucket, &w.watch, mode);
                    }
                }
            }

            // Cap total distinct remote observers deterministically so bogus public hints cannot
            // displace privileged or already-connected shared custodians.
            let desired_remote = if desired_remote_all.len() > max_remote_observers {
                let mut ranked: Vec<(EndpointId, bool, bool, usize)> = desired_remote_all
                    .iter()
                    .map(|(&ep, map)| {
                        (
                            ep,
                            privileged_custodians.contains(&ep),
                            st.remote_observers.contains_key(&ep),
                            map.len(),
                        )
                    })
                    .collect();
                ranked.sort_by_key(|&(ep, is_priv, is_conn, bucket_cnt)| {
                    (!is_priv, !is_conn, Reverse(bucket_cnt), ep)
                });
                let kept: BTreeSet<EndpointId> = ranked
                    .into_iter()
                    .take(max_remote_observers)
                    .map(|(ep, _, _, _)| ep)
                    .collect();
                desired_remote_all
                    .into_iter()
                    .filter(|(ep, _)| kept.contains(ep))
                    .collect()
            } else {
                desired_remote_all
            };

            st.dial_backoff
                .retain(|ep, _| desired_remote.contains_key(ep));
            let existing_remote_keys: Vec<EndpointId> =
                st.remote_observers.keys().copied().collect();
            (
                st.session_gen,
                event_tx,
                desired_remote,
                existing_remote_keys,
            )
        };

        // 1. Drop obsolete remote custodian observers.
        for custodian in existing_remote_keys {
            if !desired_remote.contains_key(&custodian)
                && let Ok(mut st) = self.state.lock()
            {
                st.remote_observers.remove(&custodian);
            }
        }

        // 2. Reconcile existing healthy remote observers in place, collecting those that need a
        //    fresh dial (respecting per-custodian exponential backoff).
        let mut to_dial: Vec<(EndpointId, DesiredWatchMap)> = Vec::new();

        for (custodian, watches_map) in desired_remote {
            let popped = self
                .state
                .lock()
                .ok()
                .and_then(|mut st| st.remote_observers.remove(&custodian));
            if let Some(mut obs) = popped {
                let min_expected = obs
                    .expected_shards
                    .max(obs.watched.len().div_ceil(MAX_DROP_BUCKETS_PER_STREAM));
                let live_shards = obs.control.shard_count().await;
                let healthy = live_shards > 0 && live_shards >= min_expected;
                if healthy {
                    let mut to_add_or_update: Vec<ExternalBlindWatchSpec> = Vec::new();
                    for (&bucket, (watch, mode)) in &watches_map {
                        if obs.watched.get(&bucket) != Some(mode) {
                            to_add_or_update.push((
                                watch.clone(),
                                DropCursorState::Fresh,
                                *mode,
                                true,
                            ));
                        }
                    }
                    let to_remove: Vec<DropBucketId> = obs
                        .watched
                        .keys()
                        .copied()
                        .filter(|b| !watches_map.contains_key(b))
                        .collect();
                    let mut ok = true;
                    if !to_add_or_update.is_empty()
                        && obs
                            .control
                            .add_or_update_buckets(to_add_or_update)
                            .await
                            .is_err()
                    {
                        ok = false;
                    }
                    if ok
                        && !to_remove.is_empty()
                        && obs.control.remove_buckets(to_remove).await.is_err()
                    {
                        ok = false;
                    }
                    if ok {
                        obs.watched = watches_map.iter().map(|(&b, (_, m))| (b, *m)).collect();
                        let updated_shards = obs.control.shard_count().await;
                        let required_after =
                            obs.watched.len().div_ceil(MAX_DROP_BUCKETS_PER_STREAM);
                        if updated_shards > 0 && updated_shards >= required_after {
                            obs.expected_shards = updated_shards;
                            if let Ok(mut st) = self.state.lock()
                                && !st.locked
                                && st.policy.mode != PushAgentMode::Off
                                && st.session_gen == start_session_gen
                            {
                                st.dial_backoff.remove(&custodian);
                                st.remote_observers.insert(custodian, obs);
                            }
                            continue;
                        }
                    }
                }
            }

            let in_backoff = self
                .state
                .lock()
                .ok()
                .and_then(|st| st.dial_backoff.get(&custodian).copied())
                .is_some_and(|entry| now_mono < entry.retry_after_mono_ms);
            if !in_backoff {
                to_dial.push((custodian, watches_map));
            }
        }

        // 3. Open fresh remote observers with bounded concurrency (`MAX_CONCURRENT_OBSERVER_DIALS`).
        if !to_dial.is_empty()
            && let Some(agent_arc) = self.upgrade_self()
        {
            let dial_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_OBSERVER_DIALS));
            let mut join_set = JoinSet::new();
            for (custodian, watches_map) in to_dial {
                let agent = Arc::clone(&agent_arc);
                let sem = Arc::clone(&dial_sem);
                let tx = event_tx.clone();
                join_set.spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return;
                    };
                    agent
                        .open_fresh_remote_observer(start_session_gen, custodian, watches_map, tx)
                        .await;
                });
            }
            while join_set.join_next().await.is_some() {}
        }

        Ok(())
    }

    async fn open_fresh_local_observer(
        &self,
        start_session_gen: u64,
        desired: &BTreeMap<DropBucketId, (DelegatedMailboxWatch, DropSubDeliveryMode)>,
        event_tx: mpsc::Sender<ExternalBlindDropEvent>,
    ) {
        let specs: Vec<_> = desired
            .values()
            .map(|(w, mode)| (w.clone(), DropCursorState::Fresh, *mode, true))
            .collect();
        if let Ok(handle) = self.fabric.subscribe_local_custodian_observer(specs).await {
            let (mut rx, control) = handle.into_parts();
            let agent_weak = self
                .self_weak
                .lock()
                .ok()
                .map(|w| Weak::clone(&w))
                .unwrap_or_default();
            let reader = AbortOnDropHandle::new(spawn(async move {
                while let Some(ev) = rx.recv().await {
                    if event_tx.send(ev).await.is_err() {
                        return;
                    }
                }
                if let Some(agent) = agent_weak.upgrade() {
                    agent.schedule_debounced_observer_reconnect(start_session_gen, false);
                }
            }));
            let watched = desired.iter().map(|(&b, (_, m))| (b, *m)).collect();
            if let Ok(mut st) = self.state.lock()
                && !st.locked
                && st.policy.mode != PushAgentMode::Off
                && st.session_gen == start_session_gen
            {
                st.local_observer = Some(ActiveLocalObserver {
                    control,
                    watched,
                    _reader: reader,
                });
            }
        }
    }

    async fn open_fresh_remote_observer(
        &self,
        start_session_gen: u64,
        custodian: EndpointId,
        desired: BTreeMap<DropBucketId, (DelegatedMailboxWatch, DropSubDeliveryMode)>,
        event_tx: mpsc::Sender<ExternalBlindDropEvent>,
    ) {
        let specs: Vec<ExternalBlindWatchSpec> = desired
            .values()
            .map(|(w, mode)| (w.clone(), DropCursorState::Fresh, *mode, true))
            .collect();
        let env = self.fabric.local_node().env();
        // `allow_public_dht_dial = true` ensures Push Agent observers bypass host `dedicated_only`.
        let dial_res = with_env_timeout(
            env.as_ref(),
            REMOTE_OBSERVER_DIAL_TIMEOUT_MS,
            self.fabric
                .open_external_blind_observer_stream(custodian, specs, None, true),
        )
        .await;

        let now_mono = env.monotonic_ms();
        let Some(Ok(handle)) = dial_res else {
            if let Ok(mut st) = self.state.lock()
                && !st.locked
                && st.policy.mode != PushAgentMode::Off
                && st.session_gen == start_session_gen
            {
                st.record_dial_failure(custodian, now_mono);
            }
            return;
        };

        let (mut rx, control) = handle.into_parts();
        let control = Arc::new(control);
        let watched: BTreeMap<DropBucketId, DropSubDeliveryMode> =
            desired.iter().map(|(&b, (_, m))| (b, *m)).collect();
        let min_shards = watched.len().div_ceil(MAX_DROP_BUCKETS_PER_STREAM);
        let actual_shards = control.shard_count().await;
        if actual_shards == 0 || actual_shards < min_shards {
            if let Ok(mut st) = self.state.lock()
                && !st.locked
                && st.policy.mode != PushAgentMode::Off
                && st.session_gen == start_session_gen
            {
                st.record_dial_failure(custodian, now_mono);
            }
            return;
        }

        let agent_weak = self
            .self_weak
            .lock()
            .ok()
            .map(|w| Weak::clone(&w))
            .unwrap_or_default();
        let reader = AbortOnDropHandle::new(spawn(async move {
            while let Some(ev) = rx.recv().await {
                if event_tx.send(ev).await.is_err() {
                    return;
                }
            }
            if let Some(agent) = agent_weak.upgrade() {
                agent.schedule_debounced_observer_reconnect(start_session_gen, true);
            }
        }));
        if let Ok(mut st) = self.state.lock()
            && !st.locked
            && st.policy.mode != PushAgentMode::Off
            && st.session_gen == start_session_gen
        {
            st.dial_backoff.remove(&custodian);
            st.remote_observers.insert(
                custodian,
                ActiveRemoteObserver {
                    control,
                    watched,
                    expected_shards: actual_shards,
                    _reader: reader,
                },
            );
        }
    }

    fn schedule_debounced_observer_reconnect(&self, expected_session_gen: u64, is_remote: bool) {
        let Some(agent_arc) = self.upgrade_self() else {
            return;
        };
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        if st.locked
            || st.policy.mode == PushAgentMode::Off
            || st.session_gen != expected_session_gen
        {
            return;
        }
        let weak = Arc::downgrade(&agent_arc);
        let handle = spawn(async move {
            let Some(agent) = weak.upgrade() else {
                return;
            };
            agent
                .fabric
                .local_node()
                .env()
                .sleep_ms(OBSERVER_RECONNECT_DEBOUNCE_MS)
                .await;
            let Some(agent) = weak.upgrade() else {
                return;
            };
            let should_reconnect = if let Ok(mut st) = agent.state.lock() {
                if !st.locked
                    && st.policy.mode != PushAgentMode::Off
                    && st.session_gen == expected_session_gen
                {
                    st.stats.observer_reconnects = st.stats.observer_reconnects.saturating_add(1);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if should_reconnect {
                if is_remote {
                    agent.schedule_remote_reconcile();
                } else {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort debounced local observer reconnect"
                    )]
                    let _ = agent.reconcile_local_observer_only().await;
                }
            }
        })
        .abort_handle();
        st.register_bg_task(handle);
    }

    /// Dispatches a prepared delivery onto the bounded async delivery pool so slow HTTP targets
    /// never head-of-line block the observer event loop or other registrations.
    fn dispatch_delivery_job_locked(&self, st: &mut AgentState, job: PreparedDelivery) {
        let Ok(queue_permit) = Arc::clone(&self.delivery_queue_sem).try_acquire_owned() else {
            st.stats.delivery_dropped_overloaded =
                st.stats.delivery_dropped_overloaded.saturating_add(1);
            return;
        };
        let Some(agent_arc) = self.upgrade_self() else {
            return;
        };
        let weak = Arc::downgrade(&agent_arc);
        let exec_sem = Arc::clone(&self.delivery_exec_sem);
        let handle = spawn(async move {
            let _queue_permit = queue_permit;
            let Ok(_exec_permit) = exec_sem.acquire_owned().await else {
                return;
            };
            let Some(agent) = weak.upgrade() else {
                return;
            };
            agent.execute_prepared_delivery(job).await;
        })
        .abort_handle();
        st.register_bg_task(handle);
    }

    fn handle_observer_event(&self, ev: ExternalBlindDropEvent) {
        let now_mono = self.fabric.local_node().env().monotonic_ms();
        let mut revoked_found = false;

        let Ok(mut st) = self.state.lock() else {
            return;
        };
        if st.locked || st.policy.mode == PushAgentMode::Off {
            return;
        }
        let access_policy = st.policy.access_policy();
        let quotas = st.quotas;
        let lifecycle_gen = st.lifecycle_gen;
        let session_gen = st.session_gen;

        let matching_keys: Vec<PushRegKey> = st
            .registrations
            .iter()
            .filter(|(_, reg)| {
                reg.watches
                    .iter()
                    .any(|w| w.watch.mailbox_id() == ev.bucket)
            })
            .map(|(k, _)| *k)
            .collect();

        for reg_key in matching_keys {
            let Some(caller_verified) = st
                .registrations
                .get(&reg_key)
                .map(|r| r.caller.to_verified())
            else {
                continue;
            };
            if !self.fabric.is_verified_blind_caller_authorized_with_policy(
                caller_verified,
                access_policy,
                BlindAccessTokenScope::PushAgent,
            ) {
                revoked_found = true;
                continue;
            }
            if !st.recent_pins.insert_if_new(reg_key, ev.pin_id, now_mono) {
                st.stats.deduped_events = st.stats.deduped_events.saturating_add(1);
                continue;
            }

            let rate_ready_mono = {
                let bucket = st.rate_limits.entry(reg_key).or_insert_with(|| {
                    TargetRateBucket::new(quotas.target_rate_bucket_capacity, now_mono)
                });
                bucket.refill(
                    quotas.target_rate_bucket_capacity,
                    quotas.target_rate_refill_interval_ms,
                    now_mono,
                );
                bucket.next_ready_mono_ms(quotas.target_rate_refill_interval_ms, now_mono)
            };

            let (should_fire_now, wait_ms, inc_coalesced) = {
                let slot = st.coalesce.entry(reg_key).or_default();
                let ready_at = slot
                    .cooldown_until_mono_ms
                    .max(slot.backoff_until_mono_ms)
                    .max(rate_ready_mono);
                if now_mono >= ready_at && !slot.timer_armed && slot.pending.is_none() {
                    slot.cooldown_until_mono_ms =
                        now_mono.saturating_add(quotas.coalesce_window_ms);
                    (true, 0u64, false)
                } else {
                    let prev_count = slot.pending.as_ref().map_or(0, |p| p.coalesced_count);
                    let inc_coalesced = prev_count > 0 || now_mono < ready_at;
                    slot.pending = Some(PendingCoalescedEvent {
                        event: ev.clone(),
                        coalesced_count: prev_count.saturating_add(1),
                    });
                    if !slot.timer_armed {
                        slot.timer_armed = true;
                        (
                            false,
                            ready_at.saturating_sub(now_mono).max(1),
                            inc_coalesced,
                        )
                    } else {
                        (false, 0, inc_coalesced)
                    }
                }
            };
            if inc_coalesced {
                st.stats.coalesced_events = st.stats.coalesced_events.saturating_add(1);
            }

            if should_fire_now {
                if let Some(bucket) = st.rate_limits.get_mut(&reg_key) {
                    bucket.consume_one();
                }
                if let Some(prepared) =
                    self.prepare_delivery_locked(&st, reg_key, &ev, lifecycle_gen)
                {
                    self.dispatch_delivery_job_locked(&mut st, prepared);
                }
            } else if wait_ms > 0
                && let Some(agent_arc) = self.upgrade_self()
            {
                let weak = Arc::downgrade(&agent_arc);
                let handle = spawn(async move {
                    let mut next_wait = wait_ms;
                    while next_wait > 0 {
                        let Some(agent) = weak.upgrade() else {
                            return;
                        };
                        agent.fabric.local_node().env().sleep_ms(next_wait).await;
                        next_wait = agent.flush_coalesced_registration_once(reg_key, session_gen);
                    }
                })
                .abort_handle();
                st.register_bg_task(handle);
            }
        }

        if revoked_found && let Some(agent_arc) = self.upgrade_self() {
            let weak = Arc::downgrade(&agent_arc);
            let handle = spawn(async move {
                if let Some(agent) = weak.upgrade() {
                    agent.sweep_revoked_registrations().await;
                }
            })
            .abort_handle();
            st.register_bg_task(handle);
        }
    }

    /// Attempts to flush one pending coalesced event for `reg_key` into the bounded delivery pool.
    /// Returns the next sleep duration in ms if still rate-limited/backed off, else `0`.
    fn flush_coalesced_registration_once(
        &self,
        reg_key: PushRegKey,
        expected_session_gen: u64,
    ) -> u64 {
        let now_mono = self.fabric.local_node().env().monotonic_ms();
        let mut rearm_wait_ms: u64 = 0;

        let Ok(mut st) = self.state.lock() else {
            return 0;
        };
        if st.locked
            || st.policy.mode == PushAgentMode::Off
            || st.session_gen != expected_session_gen
        {
            return 0;
        }
        let current_lifecycle_gen = st.lifecycle_gen;
        let quotas = st.quotas;
        let rate_ready_mono = {
            let bucket = st.rate_limits.entry(reg_key).or_insert_with(|| {
                TargetRateBucket::new(quotas.target_rate_bucket_capacity, now_mono)
            });
            bucket.refill(
                quotas.target_rate_bucket_capacity,
                quotas.target_rate_refill_interval_ms,
                now_mono,
            );
            bucket.next_ready_mono_ms(quotas.target_rate_refill_interval_ms, now_mono)
        };

        let maybe_ev = {
            let Some(slot) = st.coalesce.get_mut(&reg_key) else {
                return 0;
            };
            slot.timer_armed = false;
            let ready_at = slot
                .cooldown_until_mono_ms
                .max(slot.backoff_until_mono_ms)
                .max(rate_ready_mono);
            if now_mono < ready_at {
                if slot.pending.is_some() {
                    slot.timer_armed = true;
                    rearm_wait_ms = ready_at.saturating_sub(now_mono).max(1);
                }
                None
            } else if let Some(pending) = slot.pending.take() {
                slot.cooldown_until_mono_ms = now_mono.saturating_add(quotas.coalesce_window_ms);
                Some(pending.event)
            } else {
                None
            }
        };

        if let Some(ev) = maybe_ev {
            if let Some(bucket) = st.rate_limits.get_mut(&reg_key) {
                bucket.consume_one();
            }
            if let Some(prepared) =
                self.prepare_delivery_locked(&st, reg_key, &ev, current_lifecycle_gen)
            {
                self.dispatch_delivery_job_locked(&mut st, prepared);
            }
        }
        rearm_wait_ms
    }

    fn prepare_delivery_locked(
        &self,
        st: &AgentState,
        reg_key: PushRegKey,
        ev: &ExternalBlindDropEvent,
        lifecycle_gen: u64,
    ) -> Option<PreparedDelivery> {
        let reg = st.registrations.get(&reg_key)?;
        let env = self.fabric.local_node().env();
        let now_wall = env.wall_clock_ms();
        // Enforce live 30-day lease expiry even while the agent stays online continuously.
        if clamp_lease_expiry_wall_ms(reg.expires_at_wall_ms, now_wall) <= now_wall {
            return None;
        }
        if !self.fabric.is_verified_blind_caller_authorized_with_policy(
            reg.caller.to_verified(),
            st.policy.access_policy(),
            BlindAccessTokenScope::PushAgent,
        ) {
            return None;
        }
        let watch = reg
            .watches
            .iter()
            .find(|w| w.watch.mailbox_id() == ev.bucket)?;
        let validated_url = validate_push_target_url(
            &reg.target.endpoint,
            st.policy.mode,
            &st.policy.allowed_rules,
            st.policy.effective_allow_private_lan_targets(),
        )
        .ok()?;

        let watch_allows_inline = matches!(
            watch.delivery_mode,
            DropSubDeliveryMode::InlineUpTo(n) if n > 0 && n <= MAX_PUSH_INLINE_ENVELOPE_BYTES
        );
        let allow_encrypted_hint =
            st.policy.allow_preview_forwarding && reg.preview_enabled && watch_allows_inline;

        let frame_bytes = PushFrameV1::pack_from_external_event(ev, allow_encrypted_hint);
        let was_encrypted_hint =
            frame_bytes.get(1).copied() == Some(crate::hint::PUSH_FRAME_KIND_ENCRYPTED_HINT);

        let encrypted_body = encrypt_webpush_aes128gcm(
            &reg.target.p256dh,
            &reg.target.auth,
            &frame_bytes,
            env.as_ref(),
        )
        .ok()?;

        let now_wall_secs = now_wall / 1_000;
        let vapid_authorization = if reg.target.use_vapid {
            let vapid = st.vapid_key.as_ref()?;
            let header = vapid
                .build_authorization_header(
                    validated_url.origin(),
                    &st.policy.vapid_subject,
                    now_wall_secs,
                    DEFAULT_VAPID_JWT_TTL_SECS,
                )
                .ok()?;
            Some(header)
        } else {
            None
        };

        // RFC 8030 Topic header: <= 32 URL-safe base64 characters derived from mailbox_id.
        let topic_full = URL_SAFE_NO_PAD.encode(&ev.bucket.as_bytes()[..16]);
        let topic = Some(topic_full);
        let allow_private_lan = st.policy.effective_allow_private_lan_targets();

        let request = PushDeliveryRequest {
            endpoint: reg.target.endpoint.clone(),
            encrypted_body,
            vapid_authorization: vapid_authorization.clone(),
            ttl_secs: DEFAULT_PUSH_TTL_SECS,
            topic: topic.clone(),
            mode: st.policy.mode,
            allowed_rules: st.policy.allowed_rules.clone(),
            allow_private_lan_targets: allow_private_lan,
        };

        let tickle_fallback_request = if was_encrypted_hint {
            let tickle_frame =
                PushFrameV1::pack_tickle(*ev.bucket.as_bytes(), *ev.pin_id.as_bytes());
            encrypt_webpush_aes128gcm(
                &reg.target.p256dh,
                &reg.target.auth,
                &tickle_frame,
                env.as_ref(),
            )
            .ok()
            .map(|tickle_body| PushDeliveryRequest {
                endpoint: reg.target.endpoint.clone(),
                encrypted_body: tickle_body,
                vapid_authorization,
                ttl_secs: DEFAULT_PUSH_TTL_SECS,
                topic,
                mode: st.policy.mode,
                allowed_rules: st.policy.allowed_rules.clone(),
                allow_private_lan_targets: allow_private_lan,
            })
        } else {
            None
        };

        Some(PreparedDelivery {
            meta: PreparedDeliveryMeta {
                lifecycle_gen,
                reg_key,
                target_revision: reg.target_revision,
                mailbox_id: ev.bucket,
                pin_id: ev.pin_id,
                allow_encrypted_hint,
                was_encrypted_hint,
            },
            request,
            tickle_fallback_request,
        })
    }

    /// Re-verifies lock state, policy generation, registration presence + `target_revision`, live
    /// caller authorization, and live lease expiry immediately before dispatching a push request.
    fn is_delivery_still_permitted(&self, meta: &PreparedDeliveryMeta) -> bool {
        let now_wall = self.fabric.local_node().env().wall_clock_ms();
        let Ok(st) = self.state.lock() else {
            return false;
        };
        if st.locked
            || st.policy.mode == PushAgentMode::Off
            || st.lifecycle_gen != meta.lifecycle_gen
        {
            return false;
        }
        let Some(reg) = st.registrations.get(&meta.reg_key) else {
            return false;
        };
        if reg.target_revision != meta.target_revision {
            return false;
        }
        if clamp_lease_expiry_wall_ms(reg.expires_at_wall_ms, now_wall) <= now_wall {
            return false;
        }
        self.fabric.is_verified_blind_caller_authorized_with_policy(
            reg.caller.to_verified(),
            st.policy.access_policy(),
            BlindAccessTokenScope::PushAgent,
        )
    }

    async fn execute_prepared_delivery(&self, job: PreparedDelivery) {
        let meta = job.meta;
        if !self.is_delivery_still_permitted(&meta) {
            return;
        }

        let _ = (meta.mailbox_id, meta.pin_id, meta.allow_encrypted_hint);
        let outcome = self.delivery.deliver(job.request).await;
        if matches!(outcome, PushDeliveryOutcome::PayloadTooLarge) {
            if meta.was_encrypted_hint
                && let Some(tickle_req) = job.tickle_fallback_request
            {
                // Re-verify lock, revocation, registration, and lease before dispatching the
                // downgraded Tickle retry.
                if !self.is_delivery_still_permitted(&meta) {
                    return;
                }
                if let Ok(mut st) = self.state.lock() {
                    st.stats.payload_too_large_downgrades =
                        st.stats.payload_too_large_downgrades.saturating_add(1);
                }
                let retry_outcome = self.delivery.deliver(tickle_req).await;
                self.handle_terminal_delivery_outcome(meta, retry_outcome)
                    .await;
            } else if let Ok(mut st) = self.state.lock() {
                st.stats.transient_error_count = st.stats.transient_error_count.saturating_add(1);
            }
            return;
        }

        self.handle_terminal_delivery_outcome(meta, outcome).await;
    }

    async fn handle_terminal_delivery_outcome(
        &self,
        job: PreparedDeliveryMeta,
        outcome: PushDeliveryOutcome,
    ) {
        match outcome {
            PushDeliveryOutcome::Delivered => {
                if let Ok(mut st) = self.state.lock() {
                    st.stats.delivered_count = st.stats.delivered_count.saturating_add(1);
                }
            }
            PushDeliveryOutcome::Gone => {
                let _mutation = self.mutation_gate.lock().await;
                let plan = {
                    let Ok(mut st) = self.state.lock() else {
                        return;
                    };
                    if st.locked || st.lifecycle_gen != job.lifecycle_gen {
                        return;
                    }
                    let should_remove = st
                        .registrations
                        .get(&job.reg_key)
                        .is_some_and(|reg| reg.target_revision == job.target_revision);
                    if !should_remove {
                        st.stats.gone_stale_ignored_count =
                            st.stats.gone_stale_ignored_count.saturating_add(1);
                        None
                    } else if let Some(existing) = st.registrations.get(&job.reg_key) {
                        let now_wall = self.fabric.local_node().env().wall_clock_ms();
                        let tomb = StoredPushTombstone {
                            owner: existing.owner,
                            client_reg_id: existing.client_reg_id,
                            last_revision: existing.revision,
                            expires_at_wall_ms: now_wall.saturating_add(PUSH_REGISTRATION_TTL_MS),
                            source_subnet: existing.caller.public_subnet(),
                        };
                        let evicted_tombs = st.plan_tombstone_evictions(&tomb);
                        Some((tomb, evicted_tombs))
                    } else {
                        None
                    }
                };
                if let Some((tomb, evicted_tombs)) = plan {
                    if remove_registration_and_save_tombstone_with_evictions(
                        self.fabric.local_node(),
                        &tomb,
                        &evicted_tombs,
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    let removed = if let Ok(mut st) = self.state.lock() {
                        if !st.locked
                            && st.lifecycle_gen == job.lifecycle_gen
                            && st
                                .registrations
                                .get(&job.reg_key)
                                .is_some_and(|reg| reg.target_revision == job.target_revision)
                        {
                            st.registrations.remove(&job.reg_key);
                            st.coalesce.remove(&job.reg_key);
                            st.rate_limits.remove(&job.reg_key);
                            st.recent_pins.remove_for_reg(&job.reg_key);
                            st.stats.gone_removed_count =
                                st.stats.gone_removed_count.saturating_add(1);
                            st.apply_tombstone_with_evictions(tomb, &evicted_tombs);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    drop(_mutation);
                    if removed {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort local observer reconciliation after 410 Gone removal"
                        )]
                        let _ = self.reconcile_local_observer_only().await;
                        self.schedule_remote_reconcile();
                    }
                }
            }
            PushDeliveryOutcome::RateLimited { retry_after_ms } => {
                let now_mono = self.fabric.local_node().env().monotonic_ms();
                let backoff_ms = retry_after_ms
                    .unwrap_or(DEFAULT_RATE_LIMIT_BACKOFF_MS)
                    .clamp(1_000, 3_600_000);
                if let Ok(mut st) = self.state.lock() {
                    st.stats.rate_limited_count = st.stats.rate_limited_count.saturating_add(1);
                    // Only create/update backoff state if the registration is still live under the
                    // same lifecycle generation (prevents zombie CoalesceSlot entries).
                    if !st.locked
                        && st.policy.mode != PushAgentMode::Off
                        && st.lifecycle_gen == job.lifecycle_gen
                        && st.registrations.contains_key(&job.reg_key)
                    {
                        let slot = st.coalesce.entry(job.reg_key).or_default();
                        slot.backoff_until_mono_ms = slot
                            .backoff_until_mono_ms
                            .max(now_mono.saturating_add(backoff_ms));
                    }
                }
            }
            PushDeliveryOutcome::AuthRejected => {
                if let Ok(mut st) = self.state.lock() {
                    st.stats.vapid_auth_rejected_count =
                        st.stats.vapid_auth_rejected_count.saturating_add(1);
                }
            }
            PushDeliveryOutcome::PayloadTooLarge | PushDeliveryOutcome::TransientError(_) => {
                if let Ok(mut st) = self.state.lock() {
                    st.stats.transient_error_count =
                        st.stats.transient_error_count.saturating_add(1);
                }
            }
        }
    }

    async fn handle_rpc_stream(&self, ctx: ServiceStreamContext) {
        let (disabled, required_pow_bits, start_gen) = {
            let Ok(st) = self.state.lock() else {
                return;
            };
            let disabled =
                st.locked || st.policy.mode == PushAgentMode::Off || st.vapid_key.is_none();
            (disabled, st.compute_required_pow_bits(), st.lifecycle_gen)
        };
        if disabled {
            let resp = BlindPushRpcResp::Rejected {
                reason: PushRejectReason::Disabled,
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort disabled rejection frame before stream close"
            )]
            let _ = ctx.send_frame(Bytes::from(resp.to_canonical_bytes())).await;
            ctx.drain_and_close().await;
            return;
        }

        let mut challenge_nonce = [0u8; 32];
        ctx.env().fill_random(&mut challenge_nonce);
        let challenge = BlindPushChallengeV1 {
            nonce: challenge_nonce,
            required_pow_bits,
        };
        if ctx
            .send_frame(Bytes::from(challenge.to_canonical_bytes()))
            .await
            .is_err()
        {
            ctx.close().await;
            return;
        }

        let Ok(Some(raw_req)) = ctx.recv_frame().await else {
            ctx.close().await;
            return;
        };
        let req = match BlindPushRpcReq::from_canonical_bytes(&raw_req) {
            Ok(req) => req,
            Err(_) => {
                let resp = BlindPushRpcResp::Rejected {
                    reason: PushRejectReason::InvalidRequest,
                };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort invalid-request reply before close"
                )]
                let _ = ctx.send_frame(Bytes::from(resp.to_canonical_bytes())).await;
                ctx.drain_and_close().await;
                return;
            }
        };

        let resp = self
            .process_rpc_request(&ctx, challenge_nonce, required_pow_bits, start_gen, req)
            .await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort RPC response frame before peer drain"
        )]
        let _ = ctx.send_frame(Bytes::from(resp.to_canonical_bytes())).await;
        ctx.drain_and_close().await;
    }

    async fn process_rpc_request(
        &self,
        ctx: &ServiceStreamContext,
        challenge_nonce: [u8; 32],
        required_pow_bits: u8,
        start_gen: u64,
        req: BlindPushRpcReq,
    ) -> BlindPushRpcResp {
        match req {
            BlindPushRpcReq::QueryCaps => {
                let Ok(st) = self.state.lock() else {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::Disabled,
                    };
                };
                if st.locked || st.policy.mode == PushAgentMode::Off {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::Disabled,
                    };
                }
                let Some(vapid) = st.vapid_key.as_ref() else {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::Disabled,
                    };
                };
                BlindPushRpcResp::Caps {
                    mode: st.policy.mode,
                    vapid_public_key: *vapid.public_key_bytes(),
                    max_mailboxes_per_client: st.policy.effective_max_mailboxes_per_client(),
                    allows_preview: st.policy.allow_preview_forwarding,
                }
            }
            BlindPushRpcReq::Register {
                client_reg_id,
                revision,
                target,
                preview_enabled,
                watches,
                mut custodian_hints,
                credential,
                pow_nonce,
            } => {
                let (policy, vapid_public_key) = {
                    let Ok(st) = self.state.lock() else {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    };
                    if st.locked
                        || st.policy.mode == PushAgentMode::Off
                        || st.lifecycle_gen != start_gen
                    {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    }
                    let Some(vapid) = st.vapid_key.as_ref() else {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    };
                    (st.policy.clone(), *vapid.public_key_bytes())
                };

                let op_digest = push_register_op_digest(
                    client_reg_id,
                    revision,
                    &target,
                    preview_enabled,
                    &watches,
                    &custodian_hints,
                );
                let Ok(verified_caller) = self.fabric.verify_blind_admission_with_policy(
                    &credential,
                    ctx.peer_endpoint(),
                    ctx.remote_ip(),
                    challenge_nonce,
                    op_digest,
                    policy.access_policy(),
                    BlindAccessTokenScope::PushAgent,
                ) else {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::Unauthorized,
                    };
                };

                if !verify_push_pow(
                    self.fabric.endpoint_id(),
                    ctx.peer_endpoint(),
                    challenge_nonce,
                    revision,
                    op_digest,
                    pow_nonce,
                    required_pow_bits,
                ) {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::InvalidPow,
                    };
                }

                if validate_push_target_url(
                    &target.endpoint,
                    policy.mode,
                    &policy.allowed_rules,
                    policy.effective_allow_private_lan_targets(),
                )
                .is_err()
                {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::TargetDisallowed,
                    };
                }

                // Cap unverified custodian hints from public callers after digest verification.
                if matches!(verified_caller, VerifiedBlindCaller::Public { .. })
                    && custodian_hints.len() > MAX_PUBLIC_CUSTODIAN_HINTS_PER_REG
                {
                    custodian_hints.truncate(MAX_PUBLIC_CUSTODIAN_HINTS_PER_REG);
                }

                let owner =
                    PushOwnerPrincipal::from_verified_caller(verified_caller, ctx.peer_endpoint());
                let reg_key: PushRegKey = (owner, client_reg_id);
                let persisted_caller = PersistedVerifiedCaller::from_verified(verified_caller);

                let max_mb = usize::from(policy.effective_max_mailboxes_per_client());
                let truncated_count =
                    u32::try_from(watches.len().saturating_sub(max_mb)).unwrap_or(u32::MAX);
                let effective_preview = preview_enabled && policy.allow_preview_forwarding;
                let accepted_watches: Vec<PushMailboxWatchV1> = watches
                    .into_iter()
                    .take(max_mb)
                    .map(|mut w| {
                        w.delivery_mode = if effective_preview {
                            effective_watch_delivery_mode(w.delivery_mode)
                        } else {
                            DropSubDeliveryMode::NotifyOnly
                        };
                        w
                    })
                    .collect();
                let accepted_mailbox_ids: Vec<DropBucketId> = accepted_watches
                    .iter()
                    .map(|w| w.watch.mailbox_id())
                    .collect();

                let lease_expires_at_wall_ms = {
                    let _mutation = self.mutation_gate.lock().await;
                    // Lazily reclaim any expired leases before checking quotas.
                    let _ = self.sweep_expired_under_mutation_gate().await;

                    let now_wall = self.fabric.local_node().env().wall_clock_ms();
                    let lease_expires_at_wall_ms =
                        now_wall.saturating_add(PUSH_REGISTRATION_TTL_MS);

                    let reg_to_store = {
                        let Ok(st) = self.state.lock() else {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::Disabled,
                            };
                        };
                        if st.locked
                            || st.policy.mode == PushAgentMode::Off
                            || st.lifecycle_gen != start_gen
                        {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::Disabled,
                            };
                        }
                        if !self.fabric.is_verified_blind_caller_authorized_with_policy(
                            verified_caller,
                            st.policy.access_policy(),
                            BlindAccessTokenScope::PushAgent,
                        ) {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::Unauthorized,
                            };
                        }
                        if st.is_stale_revision(&reg_key, revision) {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::StaleRevision,
                            };
                        }
                        if !st.check_quotas_for_registration(
                            &reg_key,
                            &persisted_caller,
                            &accepted_watches,
                        ) {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::QuotaExceeded,
                            };
                        }
                        let target_revision = match st.registrations.get(&reg_key) {
                            Some(existing) if existing.target == target => existing.target_revision,
                            _ => revision,
                        };
                        StoredPushRegistration {
                            owner,
                            client_reg_id,
                            revision,
                            target_revision,
                            target,
                            preview_enabled,
                            watches: accepted_watches,
                            custodian_hints,
                            caller: persisted_caller,
                            expires_at_wall_ms: lease_expires_at_wall_ms,
                        }
                    };

                    if save_push_registration(self.fabric.local_node(), &reg_to_store)
                        .await
                        .is_err()
                    {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    }

                    let post_write_reject: Option<(PushRejectReason, bool)> = {
                        let Ok(mut st) = self.state.lock() else {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::Disabled,
                            };
                        };
                        if st.locked
                            || st.policy.mode == PushAgentMode::Off
                            || st.lifecycle_gen != start_gen
                        {
                            Some((PushRejectReason::Disabled, false))
                        } else if !self.fabric.is_verified_blind_caller_authorized_with_policy(
                            verified_caller,
                            st.policy.access_policy(),
                            BlindAccessTokenScope::PushAgent,
                        ) {
                            st.registrations.remove(&reg_key);
                            st.coalesce.remove(&reg_key);
                            st.rate_limits.remove(&reg_key);
                            st.recent_pins.remove_for_reg(&reg_key);
                            Some((PushRejectReason::Unauthorized, true))
                        } else if st.is_stale_revision(&reg_key, revision) {
                            Some((PushRejectReason::StaleRevision, false))
                        } else {
                            st.pending_kv_deletes.remove(&reg_key);
                            st.tombstones.remove(&reg_key);
                            st.registrations.insert(reg_key, reg_to_store);
                            None
                        }
                    };
                    if let Some((reason, delete_kv)) = post_write_reject {
                        if delete_kv {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort KV cleanup after concurrent access revocation during Register"
                            )]
                            let _ = delete_push_kv_keys(
                                self.fabric.local_node(),
                                vec![agent_reg_kv_key(&reg_key)],
                            )
                            .await;
                        }
                        return BlindPushRpcResp::Rejected { reason };
                    }
                    lease_expires_at_wall_ms
                };

                // Reconcile co-located local observer immediately (zero network dials) and trigger
                // decoupled background reconciliation for any remote custodians so RPC replies
                // never stall on slow or unreachable remote hints.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "local observer reconciliation failure is retried on subsequent registration or health tick"
                )]
                let _ = self.reconcile_local_observer_only().await;
                self.schedule_remote_reconcile();

                BlindPushRpcResp::Registered {
                    vapid_public_key,
                    lease_expires_at_wall_ms,
                    accepted_mailbox_ids,
                    truncated_count,
                }
            }
            BlindPushRpcReq::Unregister {
                client_reg_id,
                revision,
                credential,
            } => {
                let access_policy = {
                    let Ok(st) = self.state.lock() else {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    };
                    if st.locked
                        || st.policy.mode == PushAgentMode::Off
                        || st.lifecycle_gen != start_gen
                    {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    }
                    st.policy.access_policy()
                };

                let op_digest = push_unregister_op_digest(client_reg_id, revision);
                let Ok(verified_caller) = self.fabric.verify_blind_admission_with_policy(
                    &credential,
                    ctx.peer_endpoint(),
                    ctx.remote_ip(),
                    challenge_nonce,
                    op_digest,
                    access_policy,
                    BlindAccessTokenScope::PushAgent,
                ) else {
                    return BlindPushRpcResp::Rejected {
                        reason: PushRejectReason::Unauthorized,
                    };
                };

                let owner =
                    PushOwnerPrincipal::from_verified_caller(verified_caller, ctx.peer_endpoint());
                let reg_key: PushRegKey = (owner, client_reg_id);
                let caller_subnet = match verified_caller {
                    VerifiedBlindCaller::Public { source_subnet, .. } => source_subnet,
                    VerifiedBlindCaller::AccountDevice(_)
                    | VerifiedBlindCaller::AccessToken { .. } => None,
                };

                let mutated = {
                    let _mutation = self.mutation_gate.lock().await;
                    let now_wall = self.fabric.local_node().env().wall_clock_ms();

                    let plan = {
                        let Ok(st) = self.state.lock() else {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::Disabled,
                            };
                        };
                        if st.locked
                            || st.policy.mode == PushAgentMode::Off
                            || st.lifecycle_gen != start_gen
                        {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::Disabled,
                            };
                        }
                        // Unknown registrations never allocate tombstones or touch ServiceKv so
                        // zero-PoW Unregister floods cannot perform storage DoS or tombstone churn.
                        let existing_reg = st.registrations.get(&reg_key);
                        let existing_tomb = st.tombstones.get(&reg_key);
                        if existing_reg.is_none() && existing_tomb.is_none() {
                            return BlindPushRpcResp::Unregistered;
                        }
                        if st.is_stale_revision(&reg_key, revision) {
                            return BlindPushRpcResp::Rejected {
                                reason: PushRejectReason::StaleRevision,
                            };
                        }
                        let source_subnet = existing_reg
                            .and_then(|r| r.caller.public_subnet())
                            .or_else(|| existing_tomb.and_then(|t| t.source_subnet))
                            .or(caller_subnet);
                        let tomb = StoredPushTombstone {
                            owner,
                            client_reg_id,
                            last_revision: revision,
                            expires_at_wall_ms: now_wall.saturating_add(PUSH_REGISTRATION_TTL_MS),
                            source_subnet,
                        };
                        let evicted_tombs = st.plan_tombstone_evictions(&tomb);
                        (tomb, evicted_tombs, existing_reg.is_some())
                    };

                    let (tomb, evicted_tombs, had_active_reg) = plan;
                    // Persist BEFORE mutating in-memory state so storage failures never cause a
                    // memory/disk split.
                    if remove_registration_and_save_tombstone_with_evictions(
                        self.fabric.local_node(),
                        &tomb,
                        &evicted_tombs,
                    )
                    .await
                    .is_err()
                    {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    }

                    let Ok(mut st) = self.state.lock() else {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    };
                    if st.locked
                        || st.policy.mode == PushAgentMode::Off
                        || st.lifecycle_gen != start_gen
                    {
                        return BlindPushRpcResp::Rejected {
                            reason: PushRejectReason::Disabled,
                        };
                    }
                    st.registrations.remove(&reg_key);
                    st.coalesce.remove(&reg_key);
                    st.rate_limits.remove(&reg_key);
                    st.recent_pins.remove_for_reg(&reg_key);
                    st.pending_kv_deletes.remove(&reg_key);
                    st.apply_tombstone_with_evictions(tomb, &evicted_tombs);
                    had_active_reg
                };

                if mutated {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort local observer reconciliation after unregister"
                    )]
                    let _ = self.reconcile_local_observer_only().await;
                    self.schedule_remote_reconcile();
                }
                BlindPushRpcResp::Unregistered
            }
        }
    }
}

impl NodeServiceHandler for BlindPushAgentComponent {
    fn inbound_pool(&self) -> ServiceInboundPool {
        ServiceInboundPool::ControlRpc
    }

    fn max_frame_bytes(&self) -> usize {
        MAX_BLIND_PUSH_RPC_FRAME_BYTES
    }

    fn handle_stream(&self, ctx: ServiceStreamContext) -> FabricFuture<'_, ()> {
        Box::pin(async move {
            self.handle_rpc_stream(ctx).await;
        })
    }

    fn on_lock(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.locked = true;
            st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
            st.teardown_runtime_state();
            st.registrations.clear();
        }
    }

    fn on_unlock(&self) {
        let Some(agent_arc) = self.upgrade_self() else {
            return;
        };
        if let Ok(mut st) = self.state.lock() {
            st.locked = false;
            st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
            st.session_gen = st.session_gen.wrapping_add(1);
            if st.policy.mode == PushAgentMode::Off {
                return;
            }
            let weak = Arc::downgrade(&agent_arc);
            let handle = spawn(async move {
                if let Some(agent) = weak.upgrade() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort background unlock recovery; explicit callers may await sync_after_unlock"
                    )]
                    let _ = agent.activate_unlocked_state().await;
                }
            })
            .abort_handle();
            st.register_bg_task(handle);
        }
    }

    fn on_access_revoked(&self) {
        if self.is_locked() {
            return;
        }
        let evicted = self.evict_revoked_in_memory();
        if evicted.is_empty() {
            return;
        }
        let Some(agent_arc) = self.upgrade_self() else {
            return;
        };
        if let Ok(mut st) = self.state.lock() {
            let weak = Arc::downgrade(&agent_arc);
            let handle = spawn(async move {
                let Some(agent) = weak.upgrade() else {
                    return;
                };
                agent.sweep_revoked_registrations().await;
            })
            .abort_handle();
            st.register_bg_task(handle);
        }
    }
}

fn effective_reg_custodian_hints(reg: &StoredPushRegistration) -> &[EndpointId] {
    if matches!(reg.caller, PersistedVerifiedCaller::Public { .. })
        && reg.custodian_hints.len() > MAX_PUBLIC_CUSTODIAN_HINTS_PER_REG
    {
        &reg.custodian_hints[..MAX_PUBLIC_CUSTODIAN_HINTS_PER_REG]
    } else {
        &reg.custodian_hints
    }
}

const fn effective_watch_delivery_mode(mode: DropSubDeliveryMode) -> DropSubDeliveryMode {
    match mode {
        DropSubDeliveryMode::NotifyOnly => DropSubDeliveryMode::NotifyOnly,
        DropSubDeliveryMode::InlineUpTo(n) if n > 0 => {
            if n > MAX_PUSH_INLINE_ENVELOPE_BYTES {
                DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES)
            } else {
                DropSubDeliveryMode::InlineUpTo(n)
            }
        }
        DropSubDeliveryMode::InlineUpTo(_) | DropSubDeliveryMode::Full => {
            DropSubDeliveryMode::NotifyOnly
        }
    }
}

const fn widest_push_mode(a: DropSubDeliveryMode, b: DropSubDeliveryMode) -> DropSubDeliveryMode {
    match (a, b) {
        (DropSubDeliveryMode::InlineUpTo(x), DropSubDeliveryMode::InlineUpTo(y)) => {
            if x >= y {
                DropSubDeliveryMode::InlineUpTo(x)
            } else {
                DropSubDeliveryMode::InlineUpTo(y)
            }
        }
        (DropSubDeliveryMode::InlineUpTo(x), DropSubDeliveryMode::NotifyOnly)
        | (DropSubDeliveryMode::NotifyOnly, DropSubDeliveryMode::InlineUpTo(x)) => {
            DropSubDeliveryMode::InlineUpTo(x)
        }
        _ => DropSubDeliveryMode::NotifyOnly,
    }
}

fn merge_desired_watch(
    map: &mut BTreeMap<DropBucketId, (DelegatedMailboxWatch, DropSubDeliveryMode)>,
    bucket: DropBucketId,
    watch: &DelegatedMailboxWatch,
    mode: DropSubDeliveryMode,
) {
    match map.get_mut(&bucket) {
        Some((_, existing_mode)) => {
            *existing_mode = widest_push_mode(*existing_mode, mode);
        }
        None => {
            map.insert(bucket, (watch.clone(), mode));
        }
    }
}
