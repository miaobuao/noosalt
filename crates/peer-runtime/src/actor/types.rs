use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use n0_future::task::{AbortOnDropHandle, spawn};
use peer_transport::{DeviceConnection, TransportError};
use peer_workflows::{HostError, IntentError, KeyHostError, ProductError};
use protocol_types::{AccessDomainId, FactId, IdentityProfileId, ProtocolProfileId, ResourceId};
use replica_kernel::repository::RepositoryError;
use replica_kernel::{RuleError, Subject};
use tokio::sync::{RwLock, RwLockReadGuard, watch};

pub(super) const DEFAULT_EVENT_LOG_CAPACITY: usize = 4096;
pub(super) const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub(super) const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const DEFAULT_INVITATION_ENTRYPOINT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const DEFAULT_INVITATION_RETRY_BASE: Duration = Duration::from_secs(2);
pub(super) const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(1);
pub(super) const DEFAULT_REALTIME_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const MAX_CONCURRENT_HANDSHAKES: usize = 64;
pub(crate) const MAX_ACTIVE_PEER_CONNS: usize = 256;
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const REALTIME_SEND_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MEMBER_CHANNEL_SEND_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MAX_REALTIME_FANOUT_CONCURRENCY: usize = 16;
pub(super) const MAX_ADDRS_PER_PEER: usize = 16;
pub(super) const MAX_UNLISTED_PEER_HINTS: usize = 256;
pub(crate) const MAX_VERIFIED_COMPLETE_BODIES: usize = 16_384;
pub(crate) const MAX_ANTI_ENTROPY_QUEUE_BATCH: usize = 64;
pub(crate) const IDLE_BACKOFF_MAX: Duration = Duration::from_secs(300);

pub(crate) type VerifiedBodyKey = (AccessDomainId, ResourceId, FactId);

pub(crate) struct BoundedBodyCache {
    cap: usize,
    set: BTreeSet<VerifiedBodyKey>,
    order: VecDeque<VerifiedBodyKey>,
}

impl BoundedBodyCache {
    pub(crate) fn new() -> Self {
        Self::with_capacity(MAX_VERIFIED_COMPLETE_BODIES)
    }

    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            cap,
            set: BTreeSet::new(),
            order: VecDeque::new(),
        }
    }

    pub(crate) fn contains(&self, key: &VerifiedBodyKey) -> bool {
        self.set.contains(key)
    }

    pub(crate) fn insert(&mut self, key: VerifiedBodyKey) -> bool {
        if self.cap == 0 || self.set.contains(&key) {
            return false;
        }
        while self.set.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.set.insert(key);
        self.order.push_back(key);
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.set.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

pub(crate) fn current_unix_secs() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let secs = js_sys::Date::now() / 1000.0;
        if !secs.is_finite() || secs <= 0.0 {
            return 0;
        }
        let bits = secs.floor().to_bits();
        let exp = (bits >> 52) & 0x7ff;
        let Some(shift) = exp.checked_sub(1023) else {
            return 0;
        };
        if shift >= 64 {
            return u64::MAX;
        }
        let mantissa = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
        if shift >= 52 {
            mantissa << (shift - 52)
        } else {
            mantissa >> (52 - shift)
        }
    }
}

pub(crate) fn current_unix_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
        )
        .unwrap_or(u64::MAX)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let millis = js_sys::Date::now();
        if !millis.is_finite() || millis <= 0.0 {
            return 0;
        }
        let bits = millis.floor().to_bits();
        let exp = (bits >> 52) & 0x7ff;
        let Some(shift) = exp.checked_sub(1023) else {
            return 0;
        };
        if shift >= 64 {
            return u64::MAX;
        }
        let mantissa = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
        if shift >= 52 {
            mantissa << (shift - 52)
        } else {
            mantissa >> (52 - shift)
        }
    }
}

/// Shared multiplexed L1 `PeerLink` wrapping one mutually authenticated `DeviceConnection`.
///
/// Multiple control/sync/realtime/member-channel/depot streams execute concurrently via
/// shared `RwLock::read()` guards while `close()` / revocation signals `cancel_tx` immediately
/// so in-flight stream readers abort promptly.
pub(crate) struct PooledPeerConnection {
    pub(crate) epoch: u64,
    pub(crate) peer_subject: Subject,
    conn: RwLock<Option<DeviceConnection>>,
    closed: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    _watch_task: AbortOnDropHandle<()>,
}

impl PooledPeerConnection {
    pub(crate) fn new(
        epoch: u64,
        peer_subject: Subject,
        conn: DeviceConnection,
        watch_task: AbortOnDropHandle<()>,
    ) -> Arc<Self> {
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        Arc::new(Self {
            epoch,
            peer_subject,
            conn: RwLock::new(Some(conn)),
            closed: AtomicBool::new(false),
            cancel_tx,
            _watch_task: watch_task,
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return true;
        }
        match self.conn.try_read() {
            Ok(guard) => guard.as_ref().is_none_or(DeviceConnection::is_closed),
            Err(_) => true,
        }
    }

    pub(crate) async fn read_conn(&self) -> RwLockReadGuard<'_, Option<DeviceConnection>> {
        self.conn.read().await
    }

    pub(crate) fn subscribe_cancel(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    pub(crate) fn signal_cancel(&self) {
        self.closed.store(true, Ordering::Release);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "cancel receivers may have already been dropped during shutdown"
        )]
        let _ = self.cancel_tx.send(true);
    }

    pub(crate) async fn close(&self) {
        self.signal_cancel();
        let mut guard = self.conn.write().await;
        if let Some(mut conn) = guard.take() {
            conn.close();
        }
    }

    pub(crate) fn try_close_or_spawn(self: Arc<Self>) {
        self.signal_cancel();
        if let Ok(mut guard) = self.conn.try_write() {
            if let Some(mut conn) = guard.take() {
                conn.close();
            }
        } else {
            drop(spawn(async move {
                self.close().await;
            }));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceDeliveryStatus {
    Pending,
    CustodianStored,
    Delivered,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SyncPolicy {
    #[default]
    FullDomainSeals,
    SparseResourceSeals,
}

/// Controls whether file bodies are mirrored eagerly during background domain
/// sync or fetched lazily on demand when read (Willow-inspired partial sync).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BodySyncPolicy {
    #[default]
    Eager,
    OnDemand,
}

/// Willow-inspired per-domain Area subscription controlling which file bodies
/// are eagerly synchronized and preserved during garbage collection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainAreaSubscription {
    /// Eagerly sync and retain bodies for every file in the domain.
    All,
    /// Sync metadata only; fetch file bodies lazily on demand when read.
    MetadataOnly,
    /// Eagerly sync and retain bodies only for files reachable under the given
    /// directory subtrees and/or explicitly pinned file resources.
    Subtrees {
        directories: std::collections::BTreeSet<protocol_types::ResourceId>,
        files: std::collections::BTreeSet<protocol_types::ResourceId>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DomainSyncIndexVersion {
    pub authority_generation: u64,
    pub identities_epoch: u64,
    pub retained_fact_count: u64,
    pub seal_cache_generation: u64,
}

pub(crate) struct CachedDomainSyncIndex {
    pub version: DomainSyncIndexVersion,
    pub index: std::sync::Arc<protocol_types::replication::DomainSyncIndex>,
}

pub(crate) const MAX_CACHED_SYNC_INDICES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GcPolicy {
    /// Automatically reclaim unprotected remote body objects superseded by
    /// newer complete tips after domain sync completes.
    pub auto_collect_superseded: bool,
    /// Optional soft byte cap for unprotected remote cached bodies.
    pub max_unprotected_bytes: Option<u64>,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            auto_collect_superseded: true,
            max_unprotected_bytes: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeConfig {
    pub identity_profile: IdentityProfileId,
    pub protocol_profile: ProtocolProfileId,
    pub event_log_capacity: usize,
    pub max_frame_bytes: usize,
    pub poll_interval: Duration,
    pub connect_timeout: Duration,
    pub invitation_entrypoint_timeout: Duration,
    pub invitation_retry_base: Duration,
    pub backoff_base: Duration,
    pub realtime_idle_timeout: Duration,
    pub sync_policy: SyncPolicy,
    pub body_sync_policy: BodySyncPolicy,
    pub gc_policy: GcPolicy,
    pub storage_namespace: Option<String>,
    pub blind_mailbox: crate::blind_mailbox::BlindMailboxConfig,
}

impl RuntimeConfig {
    pub fn new(identity_profile: IdentityProfileId, protocol_profile: ProtocolProfileId) -> Self {
        Self {
            identity_profile,
            protocol_profile,
            event_log_capacity: DEFAULT_EVENT_LOG_CAPACITY,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            poll_interval: DEFAULT_POLL_INTERVAL,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            invitation_entrypoint_timeout: DEFAULT_INVITATION_ENTRYPOINT_TIMEOUT,
            invitation_retry_base: DEFAULT_INVITATION_RETRY_BASE,
            backoff_base: DEFAULT_BACKOFF_BASE,
            realtime_idle_timeout: DEFAULT_REALTIME_IDLE_TIMEOUT,
            sync_policy: SyncPolicy::FullDomainSeals,
            body_sync_policy: BodySyncPolicy::Eager,
            gc_policy: GcPolicy::default(),
            storage_namespace: None,
            blind_mailbox: crate::blind_mailbox::BlindMailboxConfig::default(),
        }
    }
}

#[derive(Debug)]
pub enum RuntimeError {
    Host(HostError),
    Product(ProductError),
    Intent(IntentError),
    Rule(RuleError),
    Transport(TransportError),
    KeyHost(KeyHostError),
    Repository(RepositoryError),
    Crdt(crdt_doc::CrdtError),
    Session(device_session::SessionError),
    Io(std::io::ErrorKind),
    Shutdown,
    LockPoisoned,
    NoHost,
}

impl From<HostError> for RuntimeError {
    fn from(value: HostError) -> Self {
        Self::Host(value)
    }
}

impl From<ProductError> for RuntimeError {
    fn from(value: ProductError) -> Self {
        Self::Product(value)
    }
}

impl From<IntentError> for RuntimeError {
    fn from(value: IntentError) -> Self {
        Self::Intent(value)
    }
}

impl From<RuleError> for RuntimeError {
    fn from(value: RuleError) -> Self {
        Self::Rule(value)
    }
}

impl From<TransportError> for RuntimeError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<KeyHostError> for RuntimeError {
    fn from(value: KeyHostError) -> Self {
        Self::KeyHost(value)
    }
}

impl From<RepositoryError> for RuntimeError {
    fn from(value: RepositoryError) -> Self {
        Self::Repository(value)
    }
}

impl From<crdt_doc::CrdtError> for RuntimeError {
    fn from(value: crdt_doc::CrdtError) -> Self {
        Self::Crdt(value)
    }
}

impl From<device_session::SessionError> for RuntimeError {
    fn from(value: device_session::SessionError) -> Self {
        Self::Session(value)
    }
}

impl From<std::io::Error> for RuntimeError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.kind())
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RuntimeError {}

pub(crate) fn host_to_transport(error: HostError) -> TransportError {
    match error {
        HostError::Locked => TransportError::Rule(RuleError::Locked),
        _ => TransportError::WrongProtocol,
    }
}

pub(crate) fn product_to_transport(error: ProductError) -> TransportError {
    match error {
        ProductError::Rule(rule) => TransportError::Rule(rule),
        ProductError::Intent(intent) => TransportError::Service(intent),
        _ => TransportError::WrongProtocol,
    }
}

pub(super) fn runtime_to_transport(error: RuntimeError) -> TransportError {
    match error {
        RuntimeError::Transport(t) => t,
        RuntimeError::Rule(r) => TransportError::Rule(r),
        RuntimeError::Intent(i) => TransportError::Service(i),
        RuntimeError::Host(error) => host_to_transport(error),
        RuntimeError::Repository(error) => TransportError::Service(error.into()),
        RuntimeError::Product(p) => product_to_transport(p),
        _ => TransportError::WrongProtocol,
    }
}

#[allow(
    dead_code,
    reason = "compile-time type visibility assertion for HostError mapping"
)]
fn _assert_host_error_variant(_: HostError) {}
