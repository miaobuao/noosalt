use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::Future;
use futures_util::stream::{FuturesUnordered, StreamExt};
use iroh::TransportAddr;
use iroh::address_lookup::memory::MemoryLookup;
use iroh_gossip::Gossip;
use n0_future::task::{AbortOnDropHandle, JoinHandle, spawn};
use n0_future::time::{Instant, sleep};
use peer_transport::{
    BodyPreparation, DeviceConnection, PairingEnrolleeConnection, PairingPollResponder,
    RecoveryControlFetchProgress, RecoveryIncoming, ReplicaIncoming, TransportConnection,
    TransportEndpoint, TransportError, TransportIncoming, TransportProtocol,
};
use peer_workflows::product::{
    BatchFileMetaEntry, DirectoryListing, DomainSummary, FileHistoryListing, FileReadResult,
    FileSaveReceipt, SpaceSummary,
};
use peer_workflows::{
    ApproverPairingStatus, ClaimerInvitationPhase, ClaimerInvitationRecord,
    ClaimerInvitationStatus, CustodyReceiptSigner, DeviceSummary, DomainGrantSummary,
    EnrolleePairingPhase, EnrolleePairingStatus, FileProtectionStatus, Host, HostError,
    HostLockState, HostStatus, IntentError, KeyHostError, KeyHostInteraction, LocalCustodySpec,
    LocalCustodyStatus, OutboxExecution, OutboxStatus, PendingCustodyTask, ProductError,
    RecoveryMaterialHost, RecoverySetupRequest, RecoveryTargetSpec, RecoveryTargetStatus,
    ResourceSession, StoreKeyHost,
};
use protocol_crypto::{CustodianSigningKey, DeviceSigningKey, EntropySource};
#[cfg(target_arch = "wasm32")]
use protocol_types::ObjectId;
use protocol_types::recovery::CustodyActor;
use protocol_types::replication::RecoveryPublishResponse;
use protocol_types::{
    AccessDomainId, BackupId, DeviceId, DomainControlId, EndpointId, EntryId, EntryName, FactId,
    FileImportId, FileVersionId, IdentityProfileId, IntentNonce, InvitationId, LocalStoreId,
    OperationId, PairingCeremonyId, ProtocolProfileId, RecoveryTargetId, ResourceId, ResourceKind,
    ResourceRef, SpaceId, UserControlId, UserId,
};
use replica_kernel::authority::{DomainProposal, Role};
use replica_kernel::replication::{
    DomainInvitationV1, InvitationClaimResponse, PairingOfferV1, PairingPollResponse,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository, RepositoryError};
use replica_kernel::{Caller, ControlRecord, GrantAudience, RuleError, Subject};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

use crate::cursor::{
    EventLog, ObservationBatch, ObserveScope, ProductEvent, RuntimeCursor, SyncCoordinatorState,
};
use crate::entropy::OsEntropy;
use crate::gossip::{self, OutboundGossipEvent, PeerSyncHints, SyncHintKind};
use crate::sync::{self, DomainSyncProgress};

const DEFAULT_EVENT_LOG_CAPACITY: usize = 4096;
const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_HANDSHAKES: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REALTIME_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REALTIME_FANOUT_CONCURRENCY: usize = 16;
const MAX_ADDRS_PER_PEER: usize = 16;
const MAX_UNLISTED_PEER_HINTS: usize = 256;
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
        (js_sys::Date::now() / 1000.0).max(0.0) as u64
    }
}

pub(crate) struct PooledPeerConnection {
    pub(crate) epoch: u64,
    pub(crate) peer_subject: Subject,
    pub(crate) conn: DeviceConnection,
    pub(crate) watch_task: AbortOnDropHandle<()>,
}

impl PooledPeerConnection {
    pub(crate) fn close(mut self) {
        self.conn.close();
        drop(self.conn);
        drop(self.watch_task);
    }
}

pub(crate) struct PooledRealtimeConnection {
    pub(crate) epoch: u64,
    pub(crate) peer_subject: Subject,
    pub(crate) conn: device_session::DeviceConnection,
    pub(crate) watch_task: AbortOnDropHandle<()>,
}

impl PooledRealtimeConnection {
    pub(crate) fn close(mut self) {
        self.conn.close();
        drop(self.conn);
        drop(self.watch_task);
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SyncPolicy {
    #[default]
    FullDomainSeals,
    SparseResourceSeals,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeConfig {
    pub identity_profile: IdentityProfileId,
    pub protocol_profile: ProtocolProfileId,
    pub event_log_capacity: usize,
    pub max_frame_bytes: usize,
    pub poll_interval: Duration,
    pub sync_policy: SyncPolicy,
    pub storage_namespace: Option<String>,
}

impl RuntimeConfig {
    pub fn new(identity_profile: IdentityProfileId, protocol_profile: ProtocolProfileId) -> Self {
        Self {
            identity_profile,
            protocol_profile,
            event_log_capacity: DEFAULT_EVENT_LOG_CAPACITY,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            poll_interval: DEFAULT_POLL_INTERVAL,
            sync_policy: SyncPolicy::FullDomainSeals,
            storage_namespace: None,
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

pub(crate) struct RuntimeState<R: InstallationRepository, O: ObjectRepository> {
    pub host: Option<Host<R, O>>,
    pub entropy: OsEntropy,
    pub events: EventLog,
    pub sync_state: SyncCoordinatorState,
    pub sync_policy: SyncPolicy,
    pub peer_addrs: BTreeMap<EndpointId, VecDeque<TransportAddr>>,
    pub peer_backoff: BTreeMap<EndpointId, (u32, Instant)>,
    pub peer_idle: BTreeMap<EndpointId, (u32, Instant)>,
    pub peer_hints: BTreeMap<EndpointId, PeerSyncHints>,
    pub pending_space_roots: BTreeMap<AccessDomainId, ResourceId>,
    pub pending_invitation_domains: BTreeSet<AccessDomainId>,
    pub domain_sync_progress: BTreeMap<AccessDomainId, DomainSyncProgress>,
    pub last_progress_emit: BTreeMap<AccessDomainId, Instant>,
    pub sync_wake_seq: u64,
    pub memory_lookup: MemoryLookup,
    pub verified_complete_bodies: BoundedBodyCache,
    pub(crate) cached_authoritative_peers: Option<Arc<BTreeSet<EndpointId>>>,
    pub(crate) anti_entropy_cursor: Option<EndpointId>,
    pub domain_anchors: BTreeMap<AccessDomainId, DomainControlId>,
    pub identity_profile: IdentityProfileId,
    pub protocol_profile: ProtocolProfileId,
    pub max_frame_bytes: usize,
    pub poll_interval: Duration,
    #[cfg_attr(not(target_arch = "wasm32"), expect(dead_code))]
    pub storage_namespace: Option<String>,
    #[cfg(target_arch = "wasm32")]
    pub storage_generation: Option<local_repository::wasm::NamespaceGeneration>,
    pub storage_fault: Option<RepositoryError>,
    pub shutdown: bool,
}

impl<R: InstallationRepository, O: ObjectRepository> RuntimeState<R, O> {
    pub(crate) fn ensure_available(&self) -> Result<(), RuntimeError> {
        if let Some(error) = self.storage_fault {
            return Err(RuntimeError::Repository(error));
        }
        if self.shutdown {
            return Err(RuntimeError::Shutdown);
        }
        #[cfg(target_arch = "wasm32")]
        if let (Some(namespace), Some(generation)) =
            (&self.storage_namespace, self.storage_generation)
        {
            local_repository::wasm::check_namespace_generation(namespace, generation)?;
        }
        Ok(())
    }

    pub(crate) fn ensure_committed_now(&self) -> Result<(), RuntimeError> {
        self.ensure_available()?;
        #[cfg(target_arch = "wasm32")]
        if let (Some(namespace), Some(generation)) =
            (&self.storage_namespace, self.storage_generation)
        {
            local_repository::wasm::check_namespace_committed(namespace, generation)?;
        }
        Ok(())
    }

    pub(crate) fn invalidate_authoritative_peers(&mut self) {
        self.cached_authoritative_peers = None;
    }

    pub fn host_mut(&mut self) -> Result<&mut Host<R, O>, RuntimeError> {
        self.invalidate_authoritative_peers();
        self.host.as_mut().ok_or(RuntimeError::NoHost)
    }

    pub fn host(&self) -> Result<&Host<R, O>, RuntimeError> {
        self.host.as_ref().ok_or(RuntimeError::NoHost)
    }

    pub fn session(&self) -> Result<&ResourceSession<R>, RuntimeError> {
        Ok(self.host()?.host().session()?)
    }

    pub fn emit(&mut self, event: ProductEvent) -> RuntimeCursor {
        self.events.append(event)
    }

    pub fn next_nonce(&mut self) -> Result<IntentNonce, RuntimeError> {
        let mut bytes = [0_u8; 32];
        self.entropy.fill_256_bits(&mut bytes).map_err(|_| {
            RuntimeError::Product(ProductError::Crypto(
                protocol_crypto::CryptoError::EntropyUnavailable,
            ))
        })?;
        Ok(IntentNonce::from_bytes(bytes))
    }

    pub(crate) fn authoritative_peer_endpoints(&mut self) -> Arc<BTreeSet<EndpointId>> {
        if let Some(cached) = &self.cached_authoritative_peers {
            return Arc::clone(cached);
        }
        let mut peers = BTreeSet::new();
        if let Some(host) = self.host.as_mut() {
            if let Ok(list) = host.known_peer_endpoints() {
                for (_, ep) in list {
                    peers.insert(ep);
                }
            }
            if let Ok(list) = host.known_invitation_peers() {
                for (_, ep) in list {
                    peers.insert(ep);
                }
            }
            if let Ok(tasks) = host.pending_custody_tasks()
                && let Ok(session) = host.host().session()
                && let Ok(kernel) = session.kernel()
            {
                for task in tasks {
                    if let CustodyActor::PeerDevice(subj) = task.actor
                        && let Ok(id) = kernel.identity(subj.user)
                        && let Ok(dev) = id.current_device(subj.device)
                    {
                        peers.insert(dev.registration().endpoint);
                    }
                }
            }
        }
        let peers = Arc::new(peers);
        self.cached_authoritative_peers = Some(Arc::clone(&peers));
        peers
    }

    pub(crate) fn insert_peer_addr(&mut self, endpoint: EndpointId, addr: TransportAddr) {
        if !self.peer_addrs.contains_key(&endpoint) {
            let authoritative = self.authoritative_peer_endpoints();
            let enrollee_ep = self
                .host
                .as_ref()
                .and_then(|h| h.enrollee_pairing_approver_endpoint().ok().flatten())
                .map(|(ep, _)| ep);
            if !authoritative.contains(&endpoint) && Some(endpoint) != enrollee_ep {
                let unlisted: Vec<EndpointId> = self
                    .peer_addrs
                    .keys()
                    .copied()
                    .filter(|ep| !authoritative.contains(ep) && Some(*ep) != enrollee_ep)
                    .collect();
                let mut excess = unlisted
                    .len()
                    .saturating_sub(MAX_UNLISTED_PEER_HINTS.saturating_sub(1));
                for victim in unlisted {
                    if excess == 0 {
                        break;
                    }
                    self.peer_addrs.remove(&victim);
                    self.peer_backoff.remove(&victim);
                    self.peer_idle.remove(&victim);
                    self.peer_hints.remove(&victim);
                    if let Ok(pk) = iroh::PublicKey::from_bytes(victim.as_bytes()) {
                        self.memory_lookup.remove_endpoint_info(pk);
                    }
                    excess -= 1;
                }
            }
        }
        let deque = self.peer_addrs.entry(endpoint).or_default();
        if let Some(pos) = deque.iter().position(|existing| existing == &addr) {
            deque.remove(pos);
        } else if deque.len() >= MAX_ADDRS_PER_PEER {
            deque.pop_front();
        }
        deque.push_back(addr);
        if let Ok(pk) = iroh::PublicKey::from_bytes(endpoint.as_bytes()) {
            let addrs: Vec<TransportAddr> = deque.iter().cloned().collect();
            self.memory_lookup
                .set_endpoint_info(iroh::EndpointAddr::from_parts(pk, addrs));
        }
    }

    pub fn record_peer_hint(&mut self, endpoint: EndpointId, addr: TransportAddr) {
        self.insert_peer_addr(endpoint, addr);
        self.peer_backoff.remove(&endpoint);
        self.peer_idle.remove(&endpoint);
    }

    pub fn collect_sync_peers(&mut self, local_endpoint: EndpointId) -> bool {
        self.collect_sync_peers_with_backoff(local_endpoint, false)
    }

    pub fn collect_sync_peers_with_backoff(
        &mut self,
        local_endpoint: EndpointId,
        respect_backoff: bool,
    ) -> bool {
        let peers = self.authoritative_peer_endpoints();
        self.peer_backoff
            .retain(|ep, _| *ep != local_endpoint && peers.contains(ep));
        self.peer_idle
            .retain(|ep, _| *ep != local_endpoint && peers.contains(ep));
        let now = respect_backoff.then(Instant::now);
        let is_delayed = |state: &Self, ep: &EndpointId| -> bool {
            now.is_some_and(|now| {
                state
                    .peer_backoff
                    .get(ep)
                    .is_some_and(|(_, retry_at)| *retry_at > now)
                    || state
                        .peer_idle
                        .get(ep)
                        .is_some_and(|(_, retry_at)| *retry_at > now)
            })
        };

        let mut requested = false;

        // 1. Always prioritize ready hinted peers (e.g. gossip hints).
        let hinted_peers: Vec<EndpointId> = self
            .peer_hints
            .keys()
            .copied()
            .filter(|ep| *ep != local_endpoint && peers.contains(ep))
            .collect();
        for ep in hinted_peers {
            if is_delayed(self, &ep) {
                continue;
            }
            if !respect_backoff {
                self.peer_backoff.remove(&ep);
                self.peer_idle.remove(&ep);
            }
            if self.sync_state.request_sync(ep) {
                if !respect_backoff {
                    self.peer_hints.entry(ep).or_default().full_sync = true;
                }
                requested = true;
            } else if !respect_backoff {
                self.peer_hints.entry(ep).or_default().full_sync = true;
            }
        }

        // 2. Fair round-robin anti-entropy over unhinted peers, bounded per round.
        let mut unhinted_enqueued = 0_usize;
        let start_cursor = self.anti_entropy_cursor;
        let mut last_cursor = start_cursor;
        let mut try_enqueue_unhinted = |ep: EndpointId| -> bool {
            if ep == local_endpoint || self.peer_hints.contains_key(&ep) {
                return false;
            }
            if is_delayed(self, &ep) {
                return false;
            }
            if respect_backoff
                && (self.sync_state.pending().contains(&ep)
                    || self.sync_state.in_flight().contains_key(&ep))
            {
                return false;
            }
            if !respect_backoff {
                self.peer_backoff.remove(&ep);
                self.peer_idle.remove(&ep);
            }
            let enqueued = if self.sync_state.request_sync(ep) {
                self.peer_hints.entry(ep).or_default().full_sync = true;
                requested = true;
                true
            } else if !respect_backoff {
                self.peer_hints.entry(ep).or_default().full_sync = true;
                true
            } else {
                false
            };
            if enqueued {
                last_cursor = Some(ep);
                unhinted_enqueued += 1;
            }
            unhinted_enqueued >= MAX_ANTI_ENTROPY_QUEUE_BATCH
        };

        if let Some(cursor) = start_cursor {
            let mut full = false;
            for &ep in peers.range((
                std::ops::Bound::Excluded(cursor),
                std::ops::Bound::Unbounded,
            )) {
                if try_enqueue_unhinted(ep) {
                    full = true;
                    break;
                }
            }
            if !full {
                for &ep in peers.range(..=cursor) {
                    if try_enqueue_unhinted(ep) {
                        break;
                    }
                }
            }
        } else {
            for &ep in peers.iter() {
                if try_enqueue_unhinted(ep) {
                    break;
                }
            }
        }
        self.anti_entropy_cursor = last_cursor;
        requested
    }
}

pub(crate) struct RuntimeInner<R: InstallationRepository, O: ObjectRepository> {
    pub state: Mutex<RuntimeState<R, O>>,
    pub endpoint: TransportEndpoint,
    pub gossip: Gossip,
    pub gossip_tx: mpsc::UnboundedSender<OutboundGossipEvent>,
    pub event_notify: Notify,
    pub work_notify: Notify,
    pub shutdown_tx: watch::Sender<bool>,
    pub handshake_permits: Arc<Semaphore>,
    pub peer_conns: tokio::sync::Mutex<BTreeMap<EndpointId, PooledPeerConnection>>,
    pub realtime_conns: tokio::sync::Mutex<BTreeMap<EndpointId, PooledRealtimeConnection>>,
    pub enrollee_conn:
        tokio::sync::Mutex<Option<(EndpointId, PairingEnrolleeConnection, JoinHandle<()>)>>,
}

impl<R: InstallationRepository, O: ObjectRepository> RuntimeInner<R, O> {
    pub(crate) fn with_state<T>(
        &self,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let prev_seq;
        let out;
        let next_seq;
        {
            let mut guard = self.state.lock().map_err(|_| RuntimeError::LockPoisoned)?;
            guard.ensure_available()?;
            prev_seq = guard.events.latest_cursor();
            out = f(&mut guard);
            next_seq = guard.events.latest_cursor();
        }
        if next_seq != prev_seq {
            self.event_notify.notify_waiters();
        }
        out
    }

    fn with_committed_state_now<T>(
        &self,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        self.with_state(|state| {
            state.ensure_committed_now()?;
            f(state)
        })
    }

    /// Polls a synchronous use of the current host view only when every
    /// preceding Web mutation has committed. The state mutex is held through
    /// the use, and no browser task can interleave until this poll returns.
    fn poll_committed_state<T>(
        &self,
        cx: &mut Context<'_>,
        #[cfg(target_arch = "wasm32")] waiter: Option<
            &mut local_repository::wasm::NamespaceCommitWaiter,
        >,
        f: impl FnOnce(&mut RuntimeState<R, O>, &mut Context<'_>) -> Poll<Result<T, RuntimeError>>,
    ) -> Poll<Result<T, RuntimeError>> {
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(_) => return Poll::Ready(Err(RuntimeError::LockPoisoned)),
        };
        if let Err(error) = guard.ensure_available() {
            return Poll::Ready(Err(error));
        }
        #[cfg(target_arch = "wasm32")]
        if let Some(waiter) = waiter {
            match waiter.poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Ready(Ok(())) => {}
            }
        }
        let prev_seq = guard.events.latest_cursor();
        let result = f(&mut guard, cx);
        let changed = prev_seq != guard.events.latest_cursor();
        drop(guard);
        if changed {
            self.event_notify.notify_waiters();
        }
        result
    }

    async fn committed_poll<T>(
        &self,
        mut f: impl FnMut(&mut RuntimeState<R, O>, &mut Context<'_>) -> Poll<Result<T, RuntimeError>>,
    ) -> Result<T, RuntimeError> {
        #[cfg(target_arch = "wasm32")]
        let mut waiter = {
            let guard = self.state.lock().map_err(|_| RuntimeError::LockPoisoned)?;
            guard.ensure_available()?;
            match (&guard.storage_namespace, guard.storage_generation) {
                (Some(namespace), Some(generation)) => Some(
                    local_repository::wasm::NamespaceCommitWaiter::new(namespace, generation)?,
                ),
                _ => None,
            }
        };
        let mut shutdown_rx = self.subscribe_shutdown();
        tokio::select! {
            biased;
            result = poll_fn(|cx| self.poll_committed_state(
                cx,
                #[cfg(target_arch = "wasm32")]
                waiter.as_mut(),
                |state, cx| f(state, cx),
            )) => result,
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let guard = self.state.lock().map_err(|_| RuntimeError::LockPoisoned)?;
                guard.ensure_available()?;
                Err(RuntimeError::Shutdown)
            }
        }
    }

    pub(crate) async fn with_committed_state<T>(
        &self,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let mut f = Some(f);
        self.committed_poll(|state, _| {
            Poll::Ready(f.take().expect("committed operation called once")(state))
        })
        .await
    }

    /// A transition may write even when it returns an error. Keep its outcome
    /// private until those writes, including any concurrent writes, settle.
    pub(crate) async fn with_durable_transition<T>(
        &self,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
    ) -> Result<Result<T, RuntimeError>, RuntimeError> {
        let outcome = self.with_committed_state(|state| Ok(f(state))).await?;
        self.with_committed_state(|_| Ok(())).await?;
        Ok(outcome)
    }

    async fn with_committed_session<T>(
        &self,
        f: impl FnOnce(&ResourceSession<R>) -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        self.with_committed_state(|state| Ok(f(state.session()?)?))
            .await
            .map_err(runtime_to_transport)
    }

    async fn with_committed_session_and_objects<T>(
        &self,
        f: impl FnOnce(&mut ResourceSession<R>, &mut O, &Caller) -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        self.with_committed_state(|state| {
            let host = state.host_mut()?;
            let mut captured = None;
            let result = host.with_session_and_objects(|session, objects, caller| {
                match f(session, objects, caller) {
                    Ok(value) => Ok(value),
                    Err(error) => {
                        captured = Some(error);
                        Err(ProductError::InvalidInput)
                    }
                }
            });
            result.map_err(|error| {
                RuntimeError::Transport(captured.unwrap_or_else(|| product_to_transport(error)))
            })
        })
        .await
        .map_err(runtime_to_transport)
    }

    async fn send_committed_session<T>(
        &self,
        mut f: impl FnMut(&ResourceSession<R>, &mut Context<'_>) -> Poll<Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.committed_poll(|state, cx| match state.session() {
            Ok(session) => f(session, cx).map_err(RuntimeError::Transport),
            Err(error) => Poll::Ready(Err(error)),
        })
        .await
        .map_err(runtime_to_transport)
    }

    async fn send_committed_session_and_objects<T>(
        &self,
        mut f: impl FnMut(&ResourceSession<R>, &O, &mut Context<'_>) -> Poll<Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.committed_poll(|state, cx| {
            let host = match state.host() {
                Ok(host) => host,
                Err(error) => return Poll::Ready(Err(error)),
            };
            let session = match host.host().session() {
                Ok(session) => session,
                Err(error) => return Poll::Ready(Err(error.into())),
            };
            f(session, host.objects(), cx).map_err(RuntimeError::Transport)
        })
        .await
        .map_err(runtime_to_transport)
    }

    pub(crate) async fn committed_transport<T>(
        &self,
        epoch: Option<u64>,
        future: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        futures_util::pin_mut!(future);
        #[cfg(target_arch = "wasm32")]
        let mut waiter = {
            let guard = self
                .state
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)
                .map_err(runtime_to_transport)?;
            guard.ensure_available().map_err(runtime_to_transport)?;
            match (&guard.storage_namespace, guard.storage_generation) {
                (Some(namespace), Some(generation)) => Some(
                    local_repository::wasm::NamespaceCommitWaiter::new(namespace, generation)
                        .map_err(RuntimeError::from)
                        .map_err(runtime_to_transport)?,
                ),
                _ => None,
            }
        };
        let mut shutdown_rx = self.subscribe_shutdown();
        tokio::select! {
            biased;
            result = poll_fn(|cx| {
                let guard = match self.state.lock() {
                    Ok(guard) => guard,
                    Err(_) => return Poll::Ready(Err(RuntimeError::LockPoisoned)),
                };
                if let Err(error) = guard.ensure_available() {
                    return Poll::Ready(Err(error));
                }
                #[cfg(target_arch = "wasm32")]
                if let Some(waiter) = waiter.as_mut() {
                    match waiter.poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                        Poll::Ready(Ok(())) => {}
                    }
                }
                if epoch.is_some_and(|epoch| !guard.sync_state.is_current_epoch(epoch)) {
                    return Poll::Ready(Err(RuntimeError::Rule(RuleError::StaleGeneration)));
                }
                drop(guard);
                future.as_mut().poll(cx).map_err(RuntimeError::Transport)
            }) => result.map_err(runtime_to_transport),
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| RuntimeError::LockPoisoned)
                    .map_err(runtime_to_transport)?;
                guard.ensure_available().map_err(runtime_to_transport)?;
                Err(runtime_to_transport(RuntimeError::Shutdown))
            }
        }
    }

    /// Epoch- and shutdown-checked transport wrapper for idempotent pull loops
    /// that batch IndexedDB flushes rather than fsyncing per network chunk.
    pub(crate) async fn epoch_transport<T>(
        &self,
        epoch: u64,
        future: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        futures_util::pin_mut!(future);
        let mut shutdown_rx = self.subscribe_shutdown();
        tokio::select! {
            biased;
            result = poll_fn(|cx| {
                let guard = match self.state.lock() {
                    Ok(guard) => guard,
                    Err(_) => return Poll::Ready(Err(RuntimeError::LockPoisoned)),
                };
                if let Err(error) = guard.ensure_available() {
                    return Poll::Ready(Err(error));
                }
                if !guard.sync_state.is_current_epoch(epoch) {
                    return Poll::Ready(Err(RuntimeError::Rule(RuleError::StaleGeneration)));
                }
                drop(guard);
                future.as_mut().poll(cx).map_err(RuntimeError::Transport)
            }) => result.map_err(runtime_to_transport),
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| RuntimeError::LockPoisoned)
                    .map_err(runtime_to_transport)?;
                guard.ensure_available().map_err(runtime_to_transport)?;
                Err(runtime_to_transport(RuntimeError::Shutdown))
            }
        }
    }

    pub(crate) fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.state
            .lock()
            .map(|guard| guard.ensure_available().is_err())
            .unwrap_or(true)
    }

    pub(crate) fn is_current_epoch(&self, epoch: u64) -> bool {
        self.state
            .lock()
            .map(|guard| {
                guard.ensure_available().is_ok() && guard.sync_state.is_current_epoch(epoch)
            })
            .unwrap_or(false)
    }

    #[cfg_attr(not(target_arch = "wasm32"), expect(dead_code))]
    pub(crate) fn storage_namespace(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.storage_namespace.clone())
    }

    pub(crate) fn notify_sync_work(&self) {
        let local_ep = self.endpoint.id();
        let _ = self.with_state(|state| {
            state.peer_idle.clear();
            if state.host.as_ref().is_some_and(|h| h.caller().is_ok()) {
                state.collect_sync_peers_with_backoff(local_ep, true);
            }
            Ok(())
        });
        self.work_notify.notify_one();
    }

    pub(crate) fn update_domain_sync_progress(
        &self,
        progress: DomainSyncProgress,
        force_emit: bool,
    ) {
        let _ = self.with_state(|state| {
            let domain = progress.domain;
            let now = Instant::now();
            let phase_changed =
                state.domain_sync_progress.get(&domain).map(|p| p.phase) != Some(progress.phase);
            let elapsed = state
                .last_progress_emit
                .get(&domain)
                .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_millis(150));
            state.domain_sync_progress.insert(domain, progress);
            if force_emit || phase_changed || elapsed {
                state.last_progress_emit.insert(domain, now);
                state.emit(ProductEvent::DomainSyncProgress { domain });
            }
            Ok(())
        });
    }

    pub(crate) fn clear_domain_sync_progress(&self, domain: AccessDomainId) {
        let _ = self.with_state(|state| {
            let had = state.domain_sync_progress.remove(&domain).is_some();
            state.last_progress_emit.remove(&domain);
            if had {
                state.emit(ProductEvent::DomainSyncProgress { domain });
            }
            Ok(())
        });
    }

    pub(crate) fn notify_domain_gossip(&self, domain: AccessDomainId, hint: SyncHintKind) {
        let _ = self
            .gossip_tx
            .send(OutboundGossipEvent::DomainHint { domain, hint });
    }

    pub(crate) fn notify_user_gossip(&self) {
        let _ = self.gossip_tx.send(OutboundGossipEvent::UserHint);
    }

    pub(crate) fn reconcile_gossip_topics(&self) {
        let _ = self.gossip_tx.send(OutboundGossipEvent::ReconcileTopics);
    }

    pub(crate) fn reset_gossip_topics(&self) {
        let _ = self.gossip_tx.send(OutboundGossipEvent::ResetAllTopics);
    }

    pub(crate) fn take_peer_hints(&self, peer_ep: EndpointId) -> PeerSyncHints {
        self.state
            .lock()
            .ok()
            .and_then(|mut state| state.peer_hints.remove(&peer_ep))
            .unwrap_or_else(PeerSyncHints::full)
    }

    pub(crate) fn restore_peer_hints(&self, peer_ep: EndpointId, hints: PeerSyncHints) {
        if hints.is_empty() {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            state
                .peer_hints
                .entry(peer_ep)
                .or_default()
                .merge_from(hints);
        }
    }

    pub(crate) fn peer_addrs_for(&self, endpoint: EndpointId) -> Vec<TransportAddr> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .peer_addrs
                    .get(&endpoint)
                    .map(|s| s.iter().cloned().collect())
            })
            .unwrap_or_default()
    }

    pub(crate) async fn close_all_peer_connections(&self) {
        let drained = {
            let mut guard = self.peer_conns.lock().await;
            std::mem::take(&mut *guard)
        };
        for (_, conn) in drained {
            conn.close();
        }
        let drained_rt = {
            let mut guard = self.realtime_conns.lock().await;
            std::mem::take(&mut *guard)
        };
        for (_, conn) in drained_rt {
            conn.close();
        }
    }

    pub(crate) async fn close_peer_connections_before_epoch(&self, min_epoch: u64) {
        let stale: Vec<_> = {
            let mut guard = self.peer_conns.lock().await;
            let keys: Vec<_> = guard
                .iter()
                .filter(|(_, pooled)| pooled.epoch < min_epoch)
                .map(|(ep, _)| *ep)
                .collect();
            keys.into_iter()
                .filter_map(|ep| guard.remove(&ep))
                .collect()
        };
        for conn in stale {
            conn.close();
        }
        let stale_rt: Vec<_> = {
            let mut guard = self.realtime_conns.lock().await;
            let keys: Vec<_> = guard
                .iter()
                .filter(|(_, pooled)| pooled.epoch < min_epoch)
                .map(|(ep, _)| *ep)
                .collect();
            keys.into_iter()
                .filter_map(|ep| guard.remove(&ep))
                .collect()
        };
        for conn in stale_rt {
            conn.close();
        }
    }

    pub(crate) fn try_clear_peer_conns(&self) -> bool {
        let mut cleared_all = true;
        if let Ok(mut guard) = self.peer_conns.try_lock() {
            let drained = std::mem::take(&mut *guard);
            drop(guard);
            for (_, conn) in drained {
                conn.close();
            }
        } else {
            cleared_all = false;
        }
        if let Ok(mut guard) = self.realtime_conns.try_lock() {
            let drained = std::mem::take(&mut *guard);
            drop(guard);
            for (_, conn) in drained {
                conn.close();
            }
        } else {
            cleared_all = false;
        }
        cleared_all
    }

    pub(crate) async fn record_storage_fault(&self, error: RepositoryError) {
        {
            let Ok(mut guard) = self.state.lock() else {
                return;
            };
            if guard.shutdown {
                return;
            }
            guard.storage_fault.get_or_insert(error);
            guard.sync_state.retire();
        }
        let _ = self.shutdown_tx.send(true);
        self.work_notify.notify_waiters();
        self.event_notify.notify_waiters();
        // Stop already-open streams as well as new work. Bytes queued before
        // the fault cannot be recalled; the host remains owned until close.
        self.close_all_peer_connections().await;
        let _ = self.gossip.shutdown().await;
        self.endpoint.close().await;
    }
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeInner<R, O>
{
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn with_committed_state_blocking<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError> + Send + 'static,
    ) -> Result<T, RuntimeError> {
        let inner = Arc::clone(self);
        tokio::task::spawn_blocking(move || inner.with_committed_state_now(f))
            .await
            .map_err(|err| {
                if err.is_panic() {
                    RuntimeError::LockPoisoned
                } else {
                    RuntimeError::Shutdown
                }
            })?
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn with_committed_state_blocking<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError> + Send + 'static,
    ) -> Result<T, RuntimeError> {
        self.with_committed_state(f).await
    }
}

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

pub struct RuntimeHandle<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
> {
    inner: Arc<RuntimeInner<R, O>>,
    tasks: Arc<tokio::sync::Mutex<Vec<JoinHandle<()>>>>,
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static> Clone
    for RuntimeHandle<R, O>
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            tasks: Arc::clone(&self.tasks),
        }
    }
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub fn spawn(
        host: Host<R, O>,
        endpoint: TransportEndpoint,
        config: RuntimeConfig,
    ) -> Result<Self, RuntimeError> {
        let entropy = OsEntropy::open()?;
        debug_assert_eq!(peer_transport::GOSSIP_ALPN, iroh_gossip::ALPN);
        let memory_lookup = MemoryLookup::new();
        if let Ok(lookup) = endpoint.net().inner().address_lookup().as_ref() {
            lookup.add(memory_lookup.clone());
        }
        let gossip = Gossip::builder()
            .max_message_size(gossip::GOSSIP_MAX_MESSAGE_SIZE)
            .max_peer_streams(gossip::GOSSIP_MAX_PEER_STREAMS)
            .spawn(endpoint.net().inner().clone());
        let (gossip_tx, gossip_rx) = mpsc::unbounded_channel();
        #[cfg(target_arch = "wasm32")]
        let storage_generation = config
            .storage_namespace
            .as_deref()
            .map(local_repository::wasm::namespace_generation)
            .transpose()?;
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let inner = Arc::new(RuntimeInner {
            state: Mutex::new(RuntimeState {
                host: Some(host),
                entropy,
                events: EventLog::with_capacity(config.event_log_capacity),
                sync_state: SyncCoordinatorState::new(),
                sync_policy: config.sync_policy,
                peer_addrs: BTreeMap::new(),
                peer_backoff: BTreeMap::new(),
                peer_idle: BTreeMap::new(),
                peer_hints: BTreeMap::new(),
                pending_space_roots: BTreeMap::new(),
                pending_invitation_domains: BTreeSet::new(),
                domain_sync_progress: BTreeMap::new(),
                last_progress_emit: BTreeMap::new(),
                sync_wake_seq: 0,
                memory_lookup: memory_lookup.clone(),
                verified_complete_bodies: BoundedBodyCache::new(),
                cached_authoritative_peers: None,
                anti_entropy_cursor: None,
                domain_anchors: BTreeMap::new(),
                identity_profile: config.identity_profile,
                protocol_profile: config.protocol_profile,
                max_frame_bytes: config.max_frame_bytes,
                poll_interval: config.poll_interval,
                storage_namespace: config.storage_namespace,
                #[cfg(target_arch = "wasm32")]
                storage_generation,
                storage_fault: None,
                shutdown: false,
            }),
            endpoint,
            gossip,
            gossip_tx,
            event_notify: Notify::new(),
            work_notify: Notify::new(),
            shutdown_tx,
            handshake_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            peer_conns: tokio::sync::Mutex::new(BTreeMap::new()),
            realtime_conns: tokio::sync::Mutex::new(BTreeMap::new()),
            enrollee_conn: tokio::sync::Mutex::new(None),
        });

        let local_ep = inner.endpoint.id();
        let _ = inner.with_state(|state| {
            state.hydrate_pending_invitations();
            if state.host.as_ref().is_some_and(|h| h.caller().is_ok()) {
                state.collect_sync_peers(local_ep);
            }
            Ok(())
        });
        let accept_task = spawn(run_accept_loop(Arc::clone(&inner)));
        let sync_task = spawn(sync::run_sync_loop(Arc::clone(&inner)));
        let gossip_task = spawn(gossip::run_gossip_loop(Arc::clone(&inner), gossip_rx));
        #[cfg_attr(not(target_arch = "wasm32"), allow(unused_mut))]
        let mut tasks = vec![accept_task, sync_task, gossip_task];
        #[cfg(target_arch = "wasm32")]
        if let Some((namespace, generation)) = inner.storage_namespace().zip(storage_generation) {
            tasks.push(spawn(watch_storage_failure(
                Arc::clone(&inner),
                namespace,
                generation,
            )));
        }
        inner.reconcile_gossip_topics();
        inner.work_notify.notify_one();

        Ok(Self {
            inner,
            tasks: Arc::new(tokio::sync::Mutex::new(tasks)),
        })
    }

    /// Wait for a quiescent Web view. This does not retain a snapshot: use it
    /// without yielding, or use one of the committed read operations instead.
    pub async fn wait_for_committed(&self) -> Result<(), RuntimeError> {
        self.inner.with_committed_state(|_| Ok(())).await
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.inner.endpoint.id()
    }

    pub fn endpoint(&self) -> &TransportEndpoint {
        &self.inner.endpoint
    }

    pub fn endpoint_addr(&self) -> iroh::EndpointAddr {
        self.inner.endpoint.addr()
    }

    pub fn status(&self) -> Result<HostStatus, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host()?.status()))
    }

    pub async fn status_committed(&self) -> Result<HostStatus, RuntimeError> {
        self.inner
            .with_committed_state(|state| Ok(state.host()?.status()))
            .await
    }

    pub fn set_sync_policy(&self, policy: SyncPolicy) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.sync_policy = policy;
            Ok(())
        })
    }

    pub fn register_peer_addr(
        &self,
        endpoint: EndpointId,
        addrs: Vec<SocketAddr>,
    ) -> Result<(), RuntimeError> {
        self.register_peer_transport_addrs(
            endpoint,
            addrs.into_iter().map(TransportAddr::Ip).collect(),
        )
    }

    pub fn register_peer_transport_addrs(
        &self,
        endpoint: EndpointId,
        addrs: Vec<TransportAddr>,
    ) -> Result<(), RuntimeError> {
        let local = self.endpoint_id();
        self.inner.with_state(|state| {
            for addr in addrs {
                state.insert_peer_addr(endpoint, addr);
            }
            state.peer_backoff.remove(&endpoint);
            state.peer_idle.remove(&endpoint);
            state.sync_wake_seq = state.sync_wake_seq.saturating_add(1);
            if state.host.as_ref().is_some_and(|h| h.caller().is_ok()) {
                state.collect_sync_peers(local);
            }
            Ok(())
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub fn sync_now(&self) -> Result<(), RuntimeError> {
        let local = self.endpoint_id();
        self.inner.with_state(|state| {
            state.peer_backoff.clear();
            state.peer_idle.clear();
            state.sync_wake_seq = state.sync_wake_seq.saturating_add(1);
            state.collect_sync_peers(local);
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub fn latest_cursor(&self) -> RuntimeCursor {
        self.inner
            .state
            .lock()
            .map(|guard| guard.events.latest_cursor())
            .unwrap_or(RuntimeCursor::START)
    }

    pub async fn latest_committed_cursor(&self) -> Result<RuntimeCursor, RuntimeError> {
        self.inner
            .with_committed_state(|state| Ok(state.events.latest_cursor()))
            .await
    }

    pub fn observe(
        &self,
        scope: ObserveScope,
        cursor: RuntimeCursor,
    ) -> Result<ObservationBatch, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.events.read_since(scope, cursor)))
    }

    pub async fn wait_for_events(
        &self,
        scope: ObserveScope,
        cursor: RuntimeCursor,
    ) -> Result<ObservationBatch, RuntimeError> {
        let mut shutdown_rx = self.inner.subscribe_shutdown();
        loop {
            let notified = self.inner.event_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let batch = self
                .inner
                .with_committed_state(|state| Ok(state.events.read_since(scope, cursor)))
                .await?;
            match &batch {
                ObservationBatch::Lagged { .. } => return Ok(batch),
                ObservationBatch::Events { events, .. } if !events.is_empty() => return Ok(batch),
                ObservationBatch::Events { .. } => {}
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    let guard = self.inner.state.lock().map_err(|_| RuntimeError::LockPoisoned)?;
                    guard.ensure_available()?;
                    return Err(RuntimeError::Shutdown);
                }
            }
        }
    }

    pub fn with_host<T>(
        &self,
        f: impl FnOnce(&mut Host<R, O>, &mut OsEntropy) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let mut domain_hints = Vec::new();
        let mut user_changed = false;
        let out = self.inner.with_committed_state_now(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let before_domains = snapshot_domain_generations(host);
            let before_user = snapshot_user_generation(host);
            let res = f(host, entropy)?;
            let after_domains = snapshot_domain_generations(host);
            let after_user = snapshot_user_generation(host);
            for (dom, gen_after) in after_domains {
                if before_domains.get(&dom) != Some(&gen_after) {
                    domain_hints.push(dom);
                }
            }
            user_changed = before_user != after_user;
            Ok(res)
        })?;
        if !domain_hints.is_empty() || user_changed {
            self.inner.reconcile_gossip_topics();
            for domain in domain_hints {
                self.inner
                    .notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
            }
            if user_changed {
                self.inner.notify_user_gossip();
            }
        }
        Ok(out)
    }

    pub async fn unlock<K: StoreKeyHost + Send + 'static>(
        &self,
        subject: Subject,
        mut key_host: K,
        interaction: KeyHostInteraction,
    ) -> Result<(K, Subject), (K, RuntimeError)> {
        let attempt = match self
            .inner
            .with_state(|state| Ok(state.host_mut()?.host_mut().begin_unlock(subject)?))
        {
            Ok(attempt) => attempt,
            Err(err) => return Err((key_host, err)),
        };

        let store_id = attempt.store_id();
        let (key_host, unseal_res) = run_keyhost_blocking(move || {
            let res = key_host.unseal(store_id, interaction);
            (key_host, res)
        })
        .await;

        let key = match unseal_res {
            Ok(key) => key,
            Err(err) => {
                let _ = self.inner.with_state(|state| {
                    let _ = state.host_mut()?.host_mut().cancel_unlock(&attempt);
                    Ok(())
                });
                return Err((key_host, err.into()));
            }
        };

        let local_ep = self.endpoint_id();
        let finish = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                sync_state,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            host.host_mut()
                .complete_protected_local_unlock(attempt, key, entropy)?;
            let authed = host.reauthenticate_caller()?;
            sync_state.bump_epoch();
            events.append(ProductEvent::HostChanged {
                lock_state: host.lock_state(),
                subject: Some(authed),
            });
            state.hydrate_pending_invitations();
            state.collect_sync_peers(local_ep);
            Ok(authed)
        });
        self.inner.reconcile_gossip_topics();
        self.inner.work_notify.notify_one();
        match finish {
            Ok(subj) => Ok((key_host, subj)),
            Err(err) => Err((key_host, err)),
        }
    }

    pub fn initialize_user_identity(
        &self,
        material_host: &mut impl RecoveryMaterialHost,
        setup: RecoverySetupRequest,
        interaction: KeyHostInteraction,
    ) -> Result<(LocalStoreId, Subject), RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                sync_state,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let subject = host.initialize_user_identity(
                material_host,
                setup,
                local_ep,
                interaction,
                entropy,
            )?;
            let store = host.store_id();
            sync_state.bump_epoch();
            events.append(ProductEvent::HostChanged {
                lock_state: host.lock_state(),
                subject: Some(subject),
            });
            state.hydrate_pending_invitations();
            state.collect_sync_peers(local_ep);
            Ok((store, subject))
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn lock(&self) -> Result<HostLockState, RuntimeError> {
        let (out, new_epoch) = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                sync_state,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut lock_state = host.lock()?;
            if lock_state != HostLockState::Locked {
                lock_state = host.finish_lock(entropy)?;
            }
            let new_epoch = sync_state.bump_epoch();
            events.append(ProductEvent::HostChanged {
                lock_state,
                subject: None,
            });
            Ok((lock_state, new_epoch))
        })?;
        self.inner.reset_gossip_topics();
        if !self.inner.try_clear_peer_conns() {
            let inner = Arc::clone(&self.inner);
            spawn(async move {
                inner.close_peer_connections_before_epoch(new_epoch).await;
            });
        }
        self.inner.work_notify.notify_waiters();
        Ok(out)
    }

    pub fn create_space(
        &self,
        operation: OperationId,
        space: SpaceId,
        name: EntryName,
    ) -> Result<SpaceSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.create_space(operation, space, profile, name, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(summary.default_domain),
                space: Some(summary.space),
                resource: Some(summary.space.root_ref()),
            });
            events.append(ProductEvent::SpaceChanged {
                space: summary.space,
                domain: summary.default_domain,
            });
            Ok(summary)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner.notify_domain_gossip(
            out.default_domain,
            SyncHintKind::SpaceInitialized(out.space),
        );
        Ok(out)
    }

    pub fn list_spaces(&self) -> Result<Vec<SpaceSummary>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_spaces()?))
    }

    pub async fn list_spaces_committed(&self) -> Result<Vec<SpaceSummary>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(|state| Ok(state.host_mut()?.list_spaces()?))
            .await
    }

    pub fn create_domain(
        &self,
        operation: OperationId,
        domain: AccessDomainId,
    ) -> Result<DomainSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.create_domain(operation, domain, profile, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(summary.domain),
                space: None,
                resource: None,
            });
            events.append(ProductEvent::DomainConverged {
                domain: summary.domain,
                deferred_seals: Vec::new(),
            });
            Ok(summary)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner
            .notify_domain_gossip(out.domain, SyncHintKind::DomainControlUpdated);
        Ok(out)
    }

    pub fn domain_summary(&self, domain: AccessDomainId) -> Result<DomainSummary, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.domain_summary(domain)?))
    }

    pub async fn domain_summary_committed(
        &self,
        domain: AccessDomainId,
    ) -> Result<DomainSummary, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.domain_summary(domain)?)
            })
            .await
    }

    pub async fn domain_members_committed(
        &self,
        domain: AccessDomainId,
    ) -> Result<(UserId, BTreeMap<UserId, Role>), RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.domain_members(domain)?)
            })
            .await
    }

    pub fn create_directory(
        &self,
        operation: OperationId,
        directory: ResourceRef,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let fact = host.create_directory(operation, directory, profile, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(directory.domain),
                space: None,
                resource: Some(directory),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn create_mounted_directory(
        &self,
        create_operation: OperationId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        child: ResourceRef,
    ) -> Result<(EntryId, FactId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (entry, child_fact, mount_fact) = host.create_mounted_directory(
                create_operation,
                mount_operation,
                parent,
                name,
                child,
                profile,
                entropy,
            )?;
            events.append(ProductEvent::OperationUpdated {
                operation: create_operation,
                domain: Some(child.domain),
                space: None,
                resource: Some(child),
            });
            events.append(ProductEvent::OperationUpdated {
                operation: mount_operation,
                domain: Some(parent.domain),
                space: None,
                resource: Some(parent),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: child,
                version: Some(child_fact),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: parent,
                version: Some(mount_fact),
            });
            Ok((entry, child_fact, mount_fact))
        })?;
        if child.domain == parent.domain {
            self.inner.notify_domain_gossip(
                parent.domain,
                SyncHintKind::ResourcesUpdated(vec![
                    (child.resource, ResourceKind::Directory),
                    (parent.resource, ResourceKind::Directory),
                ]),
            );
        } else {
            self.inner.notify_domain_gossip(
                child.domain,
                SyncHintKind::ResourcesUpdated(vec![(child.resource, ResourceKind::Directory)]),
            );
            self.inner.notify_domain_gossip(
                parent.domain,
                SyncHintKind::ResourcesUpdated(vec![(parent.resource, ResourceKind::Directory)]),
            );
        }
        Ok(out)
    }

    pub fn list_directory(&self, directory: ResourceRef) -> Result<DirectoryListing, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_directory(directory)?))
    }

    pub async fn list_directory_committed(
        &self,
        directory: ResourceRef,
    ) -> Result<DirectoryListing, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_directory(directory)?)
            })
            .await
    }

    pub fn add_directory_entry(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        name: EntryName,
        target: ResourceRef,
    ) -> Result<(EntryId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (entry, fact) =
                host.add_directory_entry(operation, directory, name, target, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(directory.domain),
                space: None,
                resource: Some(directory),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok((entry, fact))
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn rename_directory_entry(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
        name: EntryName,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let fact = host.rename_directory_entry(operation, directory, entry, name, entropy)?;
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn remove_directory_entry(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let fact = host.remove_directory_entry(operation, directory, entry, entropy)?;
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn move_directory_entry(
        &self,
        operation: OperationId,
        source_directory: ResourceRef,
        entry: EntryId,
        destination_directory: ResourceRef,
        new_name: Option<EntryName>,
    ) -> Result<(EntryId, FactId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let res = host.move_directory_entry(
                operation,
                source_directory,
                entry,
                destination_directory,
                new_name,
                entropy,
            )?;
            events.append(ProductEvent::ResourceUpdated {
                target: source_directory,
                version: Some(res.2),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: destination_directory,
                version: Some(res.1),
            });
            Ok(res)
        })?;
        if source_directory.domain == destination_directory.domain {
            self.inner.notify_domain_gossip(
                source_directory.domain,
                SyncHintKind::ResourcesUpdated(vec![
                    (source_directory.resource, ResourceKind::Directory),
                    (destination_directory.resource, ResourceKind::Directory),
                ]),
            );
        } else {
            self.inner.notify_domain_gossip(
                source_directory.domain,
                SyncHintKind::ResourcesUpdated(vec![(
                    source_directory.resource,
                    ResourceKind::Directory,
                )]),
            );
            self.inner.notify_domain_gossip(
                destination_directory.domain,
                SyncHintKind::ResourcesUpdated(vec![(
                    destination_directory.resource,
                    ResourceKind::Directory,
                )]),
            );
        }
        Ok(out)
    }

    pub fn create_file(
        &self,
        import: FileImportId,
        target: ResourceRef,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt = host.create_file(import, target, profile, bytes, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            Ok(receipt)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub fn create_mounted_file(
        &self,
        import: FileImportId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        target: ResourceRef,
        bytes: &[u8],
    ) -> Result<(FileSaveReceipt, EntryId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (receipt, entry, mount_fact) = host.create_mounted_file(
                import,
                mount_operation,
                parent,
                name,
                target,
                profile,
                bytes,
                entropy,
            )?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::OperationUpdated {
                operation: mount_operation,
                domain: Some(parent.domain),
                space: None,
                resource: Some(parent),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: parent,
                version: Some(mount_fact),
            });
            Ok((receipt, entry, mount_fact))
        })?;
        self.inner.notify_domain_gossip(
            parent.domain,
            SyncHintKind::ResourcesUpdated(vec![
                (target.resource, ResourceKind::File),
                (parent.resource, ResourceKind::Directory),
            ]),
        );
        Ok(out)
    }

    pub fn save_file(
        &self,
        import: FileImportId,
        target: ResourceRef,
        base: FileVersionId,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt = host.save_file(import, target, base, bytes, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            Ok(receipt)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub fn merge_file(
        &self,
        import: FileImportId,
        target: ResourceRef,
        parents: Vec<FileVersionId>,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt = host.merge_file(import, target, parents, bytes, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            Ok(receipt)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub async fn save_file_committed(
        &self,
        import: FileImportId,
        target: ResourceRef,
        base: FileVersionId,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let out = {
            let owned_bytes = bytes.to_vec();
            self.inner
                .with_committed_state_blocking(move |state| {
                    apply_save_file_state(state, import, target, base, &owned_bytes)
                })
                .await?
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_save_file_state(state, import, target, base, bytes)
        })
        .await?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    /// Atomically check the current file tips against `expected_tip` (when set)
    /// and save/merge/create inside a single runtime state critical section.
    pub async fn write_file_cas_committed(
        &self,
        import: FileImportId,
        target: ResourceRef,
        expected_tip: Option<FileVersionId>,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let out = {
            let owned_bytes = bytes.to_vec();
            self.inner
                .with_committed_state_blocking(move |state| {
                    apply_write_file_cas_state(state, import, target, expected_tip, &owned_bytes)
                })
                .await?
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_write_file_cas_state(state, import, target, expected_tip, bytes)
        })
        .await?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    /// Atomically verify that `expected_parents` equals the exact current file tip
    /// set and save/merge inside a single runtime state critical section.
    pub async fn merge_file_cas_committed(
        &self,
        import: FileImportId,
        target: ResourceRef,
        expected_parents: &[FileVersionId],
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        if expected_parents.is_empty() {
            return Err(RuntimeError::Product(ProductError::InvalidInput));
        }
        let expected_set: BTreeSet<FileVersionId> = expected_parents.iter().copied().collect();
        if expected_set.len() != expected_parents.len() {
            return Err(RuntimeError::Product(ProductError::InvalidInput));
        }
        #[cfg(not(target_arch = "wasm32"))]
        let out = {
            let owned_parents = expected_parents.to_vec();
            let owned_bytes = bytes.to_vec();
            self.inner
                .with_committed_state_blocking(move |state| {
                    apply_merge_file_cas_state(
                        state,
                        import,
                        target,
                        &owned_parents,
                        &expected_set,
                        &owned_bytes,
                    )
                })
                .await?
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_merge_file_cas_state(
                state,
                import,
                target,
                expected_parents,
                &expected_set,
                bytes,
            )
        })
        .await?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub fn list_file_tips(&self, target: ResourceRef) -> Result<Vec<FileVersionId>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_file_tips(target)?))
    }

    pub async fn list_file_tips_committed(
        &self,
        target: ResourceRef,
    ) -> Result<Vec<FileVersionId>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_file_tips(target)?)
            })
            .await
    }

    pub async fn broadcast_crdt_delta(
        &self,
        target: ResourceRef,
        update: Vec<u8>,
    ) -> Result<usize, RuntimeError> {
        let (envelope, peers) = self
            .inner
            .with_committed_state(|state| {
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let (commitment, secret) = host.load_domain_phase_secret(target.domain)?;
                let mut rand = [0_u8; 32];
                entropy.fill_256_bits(&mut rand).map_err(|_| {
                    RuntimeError::Product(ProductError::Crypto(
                        protocol_crypto::CryptoError::EntropyUnavailable,
                    ))
                })?;
                let mut nonce = [0_u8; 12];
                nonce.copy_from_slice(&rand[..12]);
                let envelope = crdt_doc::seal_realtime_payload(
                    target,
                    commitment,
                    &secret,
                    nonce,
                    &crdt_doc::RealtimePlaintext::Delta { update },
                )?;
                let peers = host.domain_peer_endpoints(target.domain)?;
                Ok((envelope, peers))
            })
            .await?;

        if peers.is_empty() {
            return Ok(0);
        }

        let mut pending = peers.into_iter();
        let mut in_flight = FuturesUnordered::new();
        for _ in 0..MAX_REALTIME_FANOUT_CONCURRENCY {
            let Some((peer_subject, peer_ep)) = pending.next() else {
                break;
            };
            in_flight.push(send_realtime_to_peer(
                &self.inner,
                peer_subject,
                peer_ep,
                &envelope,
            ));
        }

        let mut shutdown_rx = self.inner.subscribe_shutdown();
        let fanout_deadline = sleep(REALTIME_SEND_TIMEOUT);
        futures_util::pin_mut!(fanout_deadline);
        let mut sent = 0_usize;
        while !in_flight.is_empty() {
            let next_res = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                () = &mut fanout_deadline => break,
                res = in_flight.next() => res,
            };
            match next_res {
                Some(Ok(())) => {
                    sent += 1;
                }
                Some(Err(_)) => {}
                None => break,
            }
            if let Some((peer_subject, peer_ep)) = pending.next() {
                in_flight.push(send_realtime_to_peer(
                    &self.inner,
                    peer_subject,
                    peer_ep,
                    &envelope,
                ));
            }
        }
        Ok(sent)
    }

    pub fn read_file(&self, target: ResourceRef) -> Result<FileReadResult, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.read_file(target)?))
    }

    pub async fn read_file_committed(
        &self,
        target: ResourceRef,
    ) -> Result<FileReadResult, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(move |state| {
                    Ok(state.host_mut()?.read_file(target)?)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            let version = self
                .inner
                .with_committed_state(|state| {
                    let host = state.host_mut()?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        let proofs = session.cached_resource_seal_proofs(target)?;
                        let kernel = session.kernel()?;
                        let handle =
                            kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                        let current = kernel
                            .file_history(&handle)?
                            .current()
                            .ok_or(ProductError::MissingEntry)?;
                        out = Some(FileVersionId::from_fact_id(current));
                        Ok(())
                    })?;
                    out.ok_or(RuntimeError::Product(ProductError::MissingEntry))
                })
                .await?;
            self.read_file_version_committed(target, version).await
        }
    }

    pub fn read_file_version(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileReadResult, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.read_file_version(target, version)?)
        })
    }

    pub async fn read_file_version_committed(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileReadResult, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(move |state| {
                    Ok(state.host_mut()?.read_file_version(target, version)?)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            let total_length = self
                .inner
                .with_committed_state(|state| {
                    let host = state.host_mut()?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        let proofs = session.cached_resource_seal_proofs(target)?;
                        let kernel = session.kernel()?;
                        let handle = kernel.open_file_read(
                            caller,
                            replica_kernel::FileReadRequest {
                                target,
                                version: version.fact_id(),
                                proofs: &proofs,
                            },
                        )?;
                        out = Some(kernel.read_file_version(&handle)?.content.length());
                        Ok(())
                    })?;
                    out.ok_or(RuntimeError::Product(ProductError::MissingEntry))
                })
                .await?;
            let bytes =
                read_file_range_streaming(&self.inner, target, version, 0..total_length).await?;
            Ok(FileReadResult {
                target,
                version,
                total_length,
                bytes,
            })
        }
    }

    pub async fn read_file_range_committed(
        &self,
        target: ResourceRef,
        version: FileVersionId,
        range: std::ops::Range<u64>,
    ) -> Result<Vec<u8>, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(move |state| {
                    Ok(state
                        .host_mut()?
                        .read_file_range(target, version, range.clone())?)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            read_file_range_streaming(&self.inner, target, version, range).await
        }
    }

    pub async fn batch_file_current_meta_committed(
        &self,
        targets: Vec<ResourceRef>,
    ) -> Result<Vec<BatchFileMetaEntry>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.batch_file_current_meta(&targets)?)
            })
            .await
    }

    pub fn get_local_app_record(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.get_local_app_record(purpose, key)?)
        })
    }

    pub async fn get_local_app_record_committed(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        self.inner
            .with_committed_state(|state| {
                Ok(state.host_mut()?.get_local_app_record(purpose, key)?)
            })
            .await
    }

    pub fn put_local_app_record(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.put_local_app_record(purpose, key, value, entropy)?)
        })
    }

    pub fn delete_local_app_record(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
    ) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.delete_local_app_record(purpose, key, entropy)?)
        })
    }

    pub fn list_file_history(
        &self,
        target: ResourceRef,
    ) -> Result<FileHistoryListing, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_file_history(target)?))
    }

    pub async fn list_file_history_committed(
        &self,
        target: ResourceRef,
    ) -> Result<FileHistoryListing, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_file_history(target)?)
            })
            .await
    }

    pub fn outbox_status(&self, operation: OperationId) -> Result<OutboxStatus, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.outbox_status(operation)?))
    }

    pub async fn unlock_enrollee_pairing<K: StoreKeyHost + Send + 'static>(
        &self,
        mut key_host: K,
        interaction: KeyHostInteraction,
    ) -> Result<(K, EnrolleePairingStatus), (K, RuntimeError)> {
        let attempt = match self.inner.with_state(|state| {
            Ok(state
                .host_mut()?
                .host_mut()
                .begin_enrollee_pairing_unlock()?)
        }) {
            Ok(attempt) => attempt,
            Err(err) => return Err((key_host, err)),
        };

        let store_id = attempt.store_id();
        let (key_host, unseal_res) = run_keyhost_blocking(move || {
            let res = key_host.unseal(store_id, interaction);
            (key_host, res)
        })
        .await;

        let key = match unseal_res {
            Ok(key) => key,
            Err(err) => {
                let _ = self.inner.with_state(|state| {
                    let _ = state
                        .host_mut()?
                        .host_mut()
                        .cancel_enrollee_pairing_unlock(&attempt);
                    Ok(())
                });
                return Err((key_host, err.into()));
            }
        };

        let local_ep = self.endpoint_id();
        let res = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                sync_state,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let status = host
                .host_mut()
                .complete_protected_enrollee_pairing_unlock(attempt, key, entropy)?;
            if status.phase == EnrolleePairingPhase::Enrolled {
                let authed = host.reauthenticate_caller()?;
                sync_state.bump_epoch();
                events.append(ProductEvent::HostChanged {
                    lock_state: host.lock_state(),
                    subject: Some(authed),
                });
                state.hydrate_pending_invitations();
                state.collect_sync_peers(local_ep);
            }
            Ok(status)
        });
        self.inner.reconcile_gossip_topics();
        if res
            .as_ref()
            .is_ok_and(|st| st.phase == EnrolleePairingPhase::Enrolled)
        {
            self.inner.notify_user_gossip();
        }
        self.inner.work_notify.notify_one();
        match res {
            Ok(status) => Ok((key_host, status)),
            Err(err) => Err((key_host, err)),
        }
    }

    pub fn create_pairing_offer(&self) -> Result<PairingOfferV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let offer = host.create_pairing_offer(profile, local_ep, entropy)?;
            events.append(ProductEvent::PairingUpdated {
                ceremony: offer.ceremony,
            });
            Ok(offer)
        })
    }

    pub fn list_approver_pairings(&self) -> Result<Vec<ApproverPairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.approver_pairings()?))
    }

    pub async fn list_approver_pairings_committed(
        &self,
    ) -> Result<Vec<ApproverPairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(|state| Ok(state.host_mut()?.approver_pairings()?))
            .await
    }

    pub fn approve_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, RuntimeError> {
        let local_ep = self.endpoint_id();
        let status = self.inner.with_state(|state| {
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let st = host.approve_pairing_ceremony(ceremony, nonce, entropy)?;
            events.append(ProductEvent::PairingUpdated { ceremony });
            state.collect_sync_peers(local_ep);
            Ok(st)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner.work_notify.notify_one();
        Ok(status)
    }

    pub fn reject_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let st = host.reject_pairing_ceremony(ceremony, entropy)?;
            events.append(ProductEvent::PairingUpdated { ceremony });
            Ok(st)
        })?;
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn dismiss_pairing(&self, ceremony: PairingCeremonyId) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            host.dismiss_pairing_ceremony(ceremony, entropy)?;
            events.append(ProductEvent::PairingUpdated { ceremony });
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub async fn reset_enrollee_pairing(&self) -> Result<(), RuntimeError> {
        if let Some((_, mut conn, watch)) = self.inner.enrollee_conn.lock().await.take() {
            conn.close();
            drop(conn);
            let _ = watch.await;
        }
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            if let Some(ceremony) = host.reset_enrollee_pairing(entropy)? {
                events.append(ProductEvent::PairingUpdated { ceremony });
            }
            events.append(ProductEvent::HostChanged {
                lock_state: host.lock_state(),
                subject: host.status().subject,
            });
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub fn enrollee_pairing_status(&self) -> Result<Option<EnrolleePairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host()?.enrollee_pairing_status()?))
    }

    pub async fn enrollee_pairing_status_committed(
        &self,
    ) -> Result<Option<EnrolleePairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state(|state| Ok(state.host()?.enrollee_pairing_status()?))
            .await
    }

    pub async fn join_pairing(
        &self,
        offer: PairingOfferV1,
        approver_addrs: Vec<SocketAddr>,
    ) -> Result<EnrolleePairingStatus, RuntimeError> {
        self.join_pairing_transport(
            offer,
            approver_addrs.into_iter().map(TransportAddr::Ip).collect(),
        )
        .await
    }

    pub async fn join_pairing_transport(
        &self,
        offer: PairingOfferV1,
        approver_addrs: Vec<TransportAddr>,
    ) -> Result<EnrolleePairingStatus, RuntimeError> {
        let local_ep = self.endpoint_id();
        let approver_ep = offer.approver_endpoint;
        self.inner.with_state(|state| {
            for addr in approver_addrs {
                state.record_peer_hint(approver_ep, addr);
            }
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let st = host.begin_enrollee_pairing(&offer, local_ep, entropy)?;
            events.append(ProductEvent::PairingUpdated {
                ceremony: st.ceremony,
            });
            Ok::<_, RuntimeError>(())
        })?;

        let _ = sync::poll_enrollee_once(&self.inner, approver_ep).await;
        self.inner.work_notify.notify_one();
        self.inner.with_state(|state| {
            state
                .host()?
                .enrollee_pairing_status()?
                .ok_or(RuntimeError::Product(ProductError::Intent(
                    IntentError::UnknownPairingCeremony,
                )))
        })
    }

    pub fn create_space_invitation(
        &self,
        space: SpaceId,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<DomainInvitationV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let inv = host.create_space_invitation(
                profile,
                space,
                role,
                include_history,
                audience,
                expires_at_unix_secs,
                local_ep,
                entropy,
            )?;
            let admit =
                inv.grant
                    .admit_member()
                    .ok_or(RuntimeError::Product(ProductError::Rule(
                        RuleError::InvalidChange,
                    )))?;
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv.grant.grant_id,
                domain: admit.domain,
                space: admit.space,
            });
            Ok(inv)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn create_domain_invitation(
        &self,
        domain: AccessDomainId,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<DomainInvitationV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let inv = host.create_domain_invitation(
                profile,
                domain,
                role,
                include_history,
                audience,
                expires_at_unix_secs,
                local_ep,
                entropy,
            )?;
            let admit =
                inv.grant
                    .admit_member()
                    .ok_or(RuntimeError::Product(ProductError::Rule(
                        RuleError::InvalidChange,
                    )))?;
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv.grant.grant_id,
                domain: admit.domain,
                space: admit.space,
            });
            Ok(inv)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn domain_host_and_manager_entrypoints(
        &self,
        domain: AccessDomainId,
        limit: usize,
    ) -> Result<Vec<(EndpointId, Vec<TransportAddr>)>, RuntimeError> {
        let local_ep = self.endpoint_id();
        self.inner.with_state(|state| {
            let kernel = state.session()?.kernel()?;
            let authority = kernel.authority(domain)?;
            let roles = authority.member_roles()?;
            let mut candidates = Vec::new();
            let mut seen = BTreeSet::new();

            if let Some((&owner_user, _)) = roles.iter().find(|(_, r)| matches!(r, Role::Owner))
                && let Ok(owner_id) = kernel.identity(owner_user)
            {
                if let Ok(manager) = owner_id.manager()
                    && let Ok(dev) = owner_id.current_device(manager.host.device)
                {
                    let ep = dev.registration().endpoint;
                    if ep != local_ep && seen.insert(ep) {
                        candidates.push(ep);
                    }
                }
                if let Ok(devs) = owner_id.all_devices() {
                    for (reg, is_retired) in devs {
                        if !is_retired && reg.endpoint != local_ep && seen.insert(reg.endpoint) {
                            candidates.push(reg.endpoint);
                        }
                    }
                }
            }

            for (user, role) in roles {
                if !matches!(role, Role::Manager { .. }) {
                    continue;
                }
                if let Ok(id) = kernel.identity(user) {
                    if let Ok(manager) = id.manager()
                        && let Ok(dev) = id.current_device(manager.host.device)
                    {
                        let ep = dev.registration().endpoint;
                        if ep != local_ep && seen.insert(ep) {
                            candidates.push(ep);
                        }
                    }
                    if let Ok(devs) = id.all_devices() {
                        for (reg, is_retired) in devs {
                            if !is_retired && reg.endpoint != local_ep && seen.insert(reg.endpoint)
                            {
                                candidates.push(reg.endpoint);
                            }
                        }
                    }
                }
            }

            let mut out = Vec::new();
            for ep in candidates {
                if out.len() >= limit {
                    break;
                }
                if let Some(addrs) = state.peer_addrs.get(&ep)
                    && !addrs.is_empty()
                {
                    out.push((ep, addrs.iter().cloned().collect()));
                }
            }
            Ok(out)
        })
    }

    pub fn list_domain_grants(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<DomainGrantSummary>, RuntimeError> {
        let now = current_unix_secs();
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.list_domain_grants(domain, now)?)
        })
    }

    pub async fn list_domain_grants_committed(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<DomainGrantSummary>, RuntimeError> {
        let now = current_unix_secs();
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_domain_grants(domain, now)?)
            })
            .await
    }

    pub fn revoke_domain_grant(
        &self,
        domain: AccessDomainId,
        grant_id: InvitationId,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let outcome = host.revoke_domain_grant(domain, grant_id, nonce, entropy)?;
            match &outcome {
                OutboxExecution::Executed(_) => {
                    events.append(ProductEvent::DomainConverged {
                        domain,
                        deferred_seals: Vec::new(),
                    });
                    events.append(ProductEvent::OperationUpdated {
                        operation: OperationId::for_grant_revocation(domain, grant_id),
                        domain: Some(domain),
                        space: None,
                        resource: None,
                    });
                }
                OutboxExecution::Queued(status) => {
                    events.append(ProductEvent::OutboxUpdated {
                        operation: status.id,
                        phase: status.phase,
                    });
                }
            }
            events.append(ProductEvent::InvitationUpdated {
                invitation: grant_id,
                domain,
                space: None,
            });
            state.collect_sync_peers(local_ep);
            Ok(outcome)
        })?;
        self.inner.reconcile_gossip_topics();
        if matches!(out, OutboxExecution::Executed(_)) {
            self.inner
                .notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
        }
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn list_pending_invitations(&self) -> Result<Vec<ClaimerInvitationRecord>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_claimer_invitations()?))
    }

    pub async fn list_pending_invitations_committed(
        &self,
    ) -> Result<Vec<ClaimerInvitationRecord>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(|state| {
                Ok(state.host_mut()?.list_claimer_invitations()?)
            })
            .await
    }

    pub fn cancel_pending_invitation(&self, invitation: InvitationId) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            let (domain, space) = {
                let host = state.host_mut()?;
                let status = host.claimer_invitation_status(invitation)?;
                (status.domain, status.space)
            };
            {
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.dismiss_claimer_invitation(invitation, entropy)?;
            }
            let host = state.host_mut()?;
            let already_readable = host
                .list_spaces()
                .is_ok_and(|spaces| spaces.iter().any(|s| s.default_domain == domain));
            let still_pending = !already_readable
                && host.list_claimer_invitations()?.into_iter().any(|rec| {
                    rec.status.domain == domain
                        && matches!(
                            rec.status.phase,
                            ClaimerInvitationPhase::Imported
                                | ClaimerInvitationPhase::PendingManagementHost
                        )
                });
            if !still_pending {
                state.pending_space_roots.remove(&domain);
                state.pending_invitation_domains.remove(&domain);
                state.domain_sync_progress.remove(&domain);
                state.last_progress_emit.remove(&domain);
            }
            state.emit(ProductEvent::InvitationUpdated {
                invitation,
                domain,
                space,
            });
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub fn domain_sync_progress(&self) -> Result<Vec<DomainSyncProgress>, RuntimeError> {
        self.inner
            .with_state(|state| Ok(state.domain_sync_progress.values().cloned().collect()))
    }

    pub fn approve_recovery_target(
        &self,
        id: RecoveryTargetId,
        spec: RecoveryTargetSpec,
    ) -> Result<RecoveryTargetStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.approve_recovery_target(id, spec, entropy)?)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn approve_local_custody(
        &self,
        destination: RecoveryTargetId,
        spec: LocalCustodySpec,
    ) -> Result<LocalCustodyStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.approve_local_custody(destination, spec, entropy)?)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn protect_file_version(
        &self,
        target: ResourceRef,
        version: FileVersionId,
        backup: BackupId,
    ) -> Result<FileProtectionStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.protect_file_version(target, version, backup, entropy)?)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn file_protection_status(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileProtectionStatus, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            let host = state.host_mut()?;
            Ok(host.file_protection_status(target, version)?)
        })
    }

    pub fn pending_custody_tasks(&self) -> Result<Vec<PendingCustodyTask>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            let host = state.host_mut()?;
            Ok(host.pending_custody_tasks()?)
        })
    }

    pub async fn claim_invitation(
        &self,
        invitation: DomainInvitationV1,
        entrypoints: Vec<(EndpointId, Vec<SocketAddr>)>,
        hint_space_name: Option<String>,
    ) -> Result<ClaimerInvitationStatus, RuntimeError> {
        let converted = entrypoints
            .into_iter()
            .map(|(ep, addrs)| (ep, addrs.into_iter().map(TransportAddr::Ip).collect()))
            .collect();
        self.claim_invitation_transport(invitation, converted, hint_space_name)
            .await
    }

    pub async fn claim_invitation_transport(
        &self,
        invitation: DomainInvitationV1,
        entrypoints: Vec<(EndpointId, Vec<TransportAddr>)>,
        hint_space_name: Option<String>,
    ) -> Result<ClaimerInvitationStatus, RuntimeError> {
        let inviter_ep = invitation.issuer_endpoint;
        let admit = invitation
            .grant
            .admit_member()
            .ok_or(RuntimeError::Product(ProductError::Rule(
                RuleError::InvalidChange,
            )))?;
        let inv_id = invitation.grant.grant_id;
        let domain = admit.domain;
        let domain_genesis = admit.domain_genesis;
        let space = admit.space;
        let normalized_entrypoints = if entrypoints.is_empty() {
            vec![(inviter_ep, Vec::new())]
        } else {
            entrypoints
        };
        let raw_entrypoints: Vec<(EndpointId, Vec<String>)> = normalized_entrypoints
            .iter()
            .map(|(ep, addrs)| {
                let raw = addrs
                    .iter()
                    .filter_map(|addr| match addr {
                        TransportAddr::Ip(sock) => Some(sock.to_string()),
                        TransportAddr::Relay(relay) => Some(relay.to_string()),
                        #[allow(unreachable_patterns)]
                        _ => None,
                    })
                    .collect();
                (*ep, raw)
            })
            .collect();

        let status = self.inner.with_state(|state| {
            for (ep, addrs) in &normalized_entrypoints {
                for addr in addrs {
                    state.record_peer_addr_if_new(*ep, addr.clone());
                }
            }
            let identity_profile = state.identity_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                domain_anchors,
                pending_space_roots,
                pending_invitation_domains,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let status = host.import_invitation(
                &invitation,
                raw_entrypoints,
                hint_space_name,
                identity_profile,
                entropy,
            )?;
            if status.phase != ClaimerInvitationPhase::Rejected {
                domain_anchors.insert(domain, domain_genesis);
                if let Some(space_id) = space {
                    pending_space_roots.insert(domain, space_id.root_directory());
                }
                pending_invitation_domains.insert(domain);
            }
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv_id,
                domain,
                space,
            });
            Ok::<_, RuntimeError>(status)
        })?;

        if status.phase != ClaimerInvitationPhase::Imported {
            if status.phase != ClaimerInvitationPhase::Rejected {
                self.inner.reconcile_gossip_topics();
                self.inner.work_notify.notify_one();
            }
            return Ok(status);
        }

        sync::try_claim_invitation_entrypoints(
            &self.inner,
            inv_id,
            domain,
            space,
            &normalized_entrypoints,
        )
        .await
    }

    pub async fn recover_identity_from_peer(
        &self,
        card: &identity_root::RecoveryCard,
        helper_endpoint: EndpointId,
        helper_addrs: Vec<TransportAddr>,
    ) -> Result<(LocalStoreId, Subject), RuntimeError> {
        let local_ep = self.endpoint_id();
        let user = card.binding().user;
        let max_frame = self.inner.with_state(|state| {
            if card.binding().profile != state.identity_profile {
                return Err(RuntimeError::Product(ProductError::InvalidInput));
            }
            let max_frame = state.max_frame_bytes;
            let host = state.host()?;
            if host.status().subject.is_some() || host.enrollee_pairing_status()?.is_some() {
                return Err(RuntimeError::Product(ProductError::AlreadyInitialized));
            }
            if host.host().session()?.user_setup_status()?.is_some() {
                return Err(RuntimeError::Product(ProductError::AlreadyInitialized));
            }
            Ok(max_frame)
        })?;

        let material = self.inner.with_state(|state| {
            let check =
                protocol_crypto::RecoveryMaterialCheck::new(card.binding(), &mut state.entropy)
                    .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
            card.phrase()
                .verify_recovery_material(&check)
                .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))
        })?;

        let helper_key = iroh::PublicKey::from_bytes(helper_endpoint.as_bytes())
            .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
        let endpoint_addr = iroh::EndpointAddr {
            id: helper_key,
            addrs: helper_addrs.iter().cloned().collect(),
        };
        let mut shutdown_rx = self.inner.subscribe_shutdown();
        let (transport, watcher) = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
            () = sleep(HANDSHAKE_TIMEOUT) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
            res = self.inner.endpoint.connect_recovery(endpoint_addr) => res?,
        };
        let watch_task = AbortOnDropHandle::new(spawn(watcher));

        let recovery_res = async {
            let protocol_profile = self
                .inner
                .state
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)?
                .protocol_profile;
            let prover_hs = self
                .inner
                .committed_transport(None, transport.send_recovery_hello(user))
                .await?;
            let challenge = self
                .inner
                .committed_transport(None, prover_hs.receive_challenge())
                .await?;
            let prover_proof = challenge.prove(protocol_profile, card.phrase())?;
            let mut prover_conn = self
                .inner
                .committed_transport(None, prover_proof.send_proof())
                .await?;

            let opening = prover_conn.begin_user_control(max_frame)?;
            let client = self.inner.committed_transport(None, opening.open()).await?;
            let mut fetch = self
                .inner
                .with_committed_session(|s| client.begin_reconcile(s, &material))
                .await?;

            loop {
                let progress = self
                    .inner
                    .with_durable_transition(|state| {
                        state.invalidate_authoritative_peers();
                        let RuntimeState { host, entropy, .. } = state;
                        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                        let session = host.host_mut().session_mut()?;
                        Ok(fetch.advance(session, entropy)?)
                    })
                    .await??;
                match progress {
                    RecoveryControlFetchProgress::NeedsNetwork(_) => {
                        fetch = self
                            .inner
                            .committed_transport(None, fetch.exchange())
                            .await?;
                    }
                    RecoveryControlFetchProgress::Unavailable(_) => {
                        return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                    }
                    RecoveryControlFetchProgress::Complete => break,
                    RecoveryControlFetchProgress::DiscoveredHeads(_)
                    | RecoveryControlFetchProgress::Staged(_)
                    | RecoveryControlFetchProgress::Retained(_) => {}
                }
            }
            self.inner
                .with_committed_session(|s| fetch.finish(s))
                .await?;

            let (store, subject, user_recovery) = self
                .inner
                .with_durable_transition(|state| {
                    state.invalidate_authoritative_peers();
                    let RuntimeState {
                        host,
                        entropy,
                        events,
                        sync_state,
                        ..
                    } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let (subject, user_recovery) = host.complete_cold_recovery_with_record(
                        card.phrase(),
                        user,
                        None,
                        local_ep,
                        entropy,
                    )?;
                    let store = host.store_id();
                    let lock_state = host.lock_state();
                    sync_state.bump_epoch();
                    events.append(ProductEvent::HostChanged {
                        lock_state,
                        subject: Some(subject),
                    });
                    for addr in &helper_addrs {
                        state.record_peer_hint(helper_endpoint, addr.clone());
                    }
                    state.hydrate_pending_invitations();
                    state.collect_sync_peers(local_ep);
                    Ok((store, subject, user_recovery))
                })
                .await??;

            let _ = self
                .inner
                .committed_transport(None, prover_conn.publish_user_recovery(&user_recovery))
                .await;
            prover_conn.close();
            drop(prover_conn);
            Ok::<_, RuntimeError>((store, subject))
        }
        .await;

        let _ = watch_task.await;
        if recovery_res.is_ok() {
            self.inner.reconcile_gossip_topics();
            self.inner.notify_user_gossip();
            self.inner.work_notify.notify_one();
        }
        recovery_res
    }

    pub async fn list_user_devices_committed(&self) -> Result<Vec<DeviceSummary>, RuntimeError> {
        self.inner
            .with_committed_state(|state| Ok(state.host_mut()?.list_user_devices()?))
            .await
    }

    pub fn request_management_handover(
        &self,
        operation: OperationId,
    ) -> Result<OutboxExecution<UserControlId>, RuntimeError> {
        let local_ep = self.endpoint_id();
        let outcome = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let outcome = host.request_management_handover(operation, profile, nonce, entropy)?;
            match &outcome {
                OutboxExecution::Executed(_) => {
                    let host = state.host()?;
                    let lock_state = host.lock_state();
                    let subject = host.status().subject;
                    state.sync_state.bump_epoch();
                    state.events.append(ProductEvent::HostChanged {
                        lock_state,
                        subject,
                    });
                }
                OutboxExecution::Queued(status) => {
                    state.events.append(ProductEvent::OutboxUpdated {
                        operation: status.id,
                        phase: status.phase,
                    });
                }
            }
            state.collect_sync_peers(local_ep);
            Ok(outcome)
        })?;
        self.inner.reconcile_gossip_topics();
        if matches!(outcome, OutboxExecution::Executed(_)) {
            self.inner.notify_user_gossip();
        }
        self.inner.work_notify.notify_one();
        Ok(outcome)
    }

    pub fn retire_device(
        &self,
        operation: OperationId,
        device: DeviceId,
    ) -> Result<OutboxExecution<UserControlId>, RuntimeError> {
        let local_ep = self.endpoint_id();
        let outcome = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let outcome = host.retire_device(operation, profile, device, nonce, entropy)?;
            let _ = host.reauthenticate_caller();
            match &outcome {
                OutboxExecution::Executed(_) => {
                    let host = state.host()?;
                    let lock_state = host.lock_state();
                    let subject = host.status().subject;
                    state.sync_state.bump_epoch();
                    state.events.append(ProductEvent::HostChanged {
                        lock_state,
                        subject,
                    });
                }
                OutboxExecution::Queued(status) => {
                    state.events.append(ProductEvent::OutboxUpdated {
                        operation: status.id,
                        phase: status.phase,
                    });
                }
            }
            state.collect_sync_peers(local_ep);
            Ok(outcome)
        })?;
        self.inner.reconcile_gossip_topics();
        if matches!(outcome, OutboxExecution::Executed(_)) {
            self.inner.notify_user_gossip();
        }
        self.inner.work_notify.notify_one();
        Ok(outcome)
    }

    pub fn known_domain_anchors(
        &self,
    ) -> Result<Vec<(AccessDomainId, DomainControlId)>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            let host = state.host_mut()?;
            Ok(host.known_domain_anchors()?)
        })
    }

    /// Record an unrecoverable storage/keyhost fault, stop new work and streams,
    /// and wake waiting event subscribers with the typed fault.
    pub async fn fault_storage(&self, error: RepositoryError) {
        self.inner.record_storage_fault(error).await;
    }

    /// Stop accepting new operations immediately; `shutdown` completes the
    /// asynchronous task and host cleanup. Safe to call from any handle clone.
    pub fn begin_shutdown(&self) {
        if let Ok(mut guard) = self.inner.state.lock() {
            guard.shutdown = true;
            guard.sync_state.retire();
        }
        let _ = self.inner.shutdown_tx.send(true);
        self.inner.work_notify.notify_waiters();
        self.inner.event_notify.notify_waiters();
    }

    pub async fn shutdown(&self) {
        self.begin_shutdown();
        // Clones share both shutdown serialization and task ownership. Keep
        // each join handle in the list until it finishes, even if this waiter
        // is cancelled and another clone has to complete shutdown.
        let mut tasks = self.tasks.lock().await;
        self.inner.close_all_peer_connections().await;
        let _ = self.inner.gossip.shutdown().await;
        self.inner.endpoint.close().await;
        if let Some((_, mut conn, watch)) = self.inner.enrollee_conn.lock().await.take() {
            conn.close();
            drop(conn);
            tasks.push(watch);
        }
        while let Some(task) = tasks.last_mut() {
            let _ = task.await;
            tasks.pop();
        }
        if let Ok(mut guard) = self.inner.state.lock() {
            guard.host = None;
            guard.invalidate_authoritative_peers();
        }
    }
}

fn apply_save_file_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    target: ResourceRef,
    base: FileVersionId,
    bytes: &[u8],
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let RuntimeState {
        host,
        entropy,
        events,
        ..
    } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    let receipt = host.save_file(import, target, base, bytes, entropy)?;
    events.append(ProductEvent::OperationUpdated {
        operation: receipt.operation,
        domain: Some(target.domain),
        space: None,
        resource: Some(target),
    });
    events.append(ProductEvent::ResourceUpdated {
        target,
        version: Some(receipt.version.fact_id()),
    });
    Ok(receipt)
}

fn apply_write_file_cas_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    target: ResourceRef,
    expected_tip: Option<FileVersionId>,
    bytes: &[u8],
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let profile = state.protocol_profile;
    state.invalidate_authoritative_peers();
    let RuntimeState {
        host,
        entropy,
        events,
        ..
    } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    let tips = host.list_file_tips(target)?;
    if let Some(expected) = expected_tip
        && (tips.len() != 1 || tips[0] != expected)
    {
        return Err(RuntimeError::Intent(IntentError::FileImportConflict));
    }
    let receipt = if tips.len() > 1 {
        host.merge_file(import, target, tips, bytes, entropy)?
    } else if let Some(base) = tips.first().copied() {
        host.save_file(import, target, base, bytes, entropy)?
    } else {
        host.create_file(import, target, profile, bytes, entropy)?
    };
    events.append(ProductEvent::OperationUpdated {
        operation: receipt.operation,
        domain: Some(target.domain),
        space: None,
        resource: Some(target),
    });
    events.append(ProductEvent::ResourceUpdated {
        target,
        version: Some(receipt.version.fact_id()),
    });
    Ok(receipt)
}

fn apply_merge_file_cas_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    target: ResourceRef,
    expected_parents: &[FileVersionId],
    expected_set: &BTreeSet<FileVersionId>,
    bytes: &[u8],
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let RuntimeState {
        host,
        entropy,
        events,
        ..
    } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    let tips = host.list_file_tips(target)?;
    let tip_set: BTreeSet<FileVersionId> = tips.iter().copied().collect();
    if &tip_set != expected_set {
        return Err(RuntimeError::Intent(IntentError::FileImportConflict));
    }
    let receipt = if expected_parents.len() > 1 {
        host.merge_file(import, target, expected_parents.to_vec(), bytes, entropy)?
    } else {
        host.save_file(import, target, expected_parents[0], bytes, entropy)?
    };
    events.append(ProductEvent::OperationUpdated {
        operation: receipt.operation,
        domain: Some(target.domain),
        space: None,
        resource: Some(target),
    });
    events.append(ProductEvent::ResourceUpdated {
        target,
        version: Some(receipt.version.fact_id()),
    });
    Ok(receipt)
}

impl<R: InstallationRepository, O: ObjectRepository> RuntimeState<R, O> {
    pub(crate) fn record_peer_addr_if_new(&mut self, endpoint: EndpointId, addr: TransportAddr) {
        self.insert_peer_addr(endpoint, addr);
    }

    pub(crate) fn hydrate_pending_invitations(&mut self) {
        let Some(host) = self.host.as_mut() else {
            return;
        };
        if host.caller().is_err() {
            return;
        }
        if let Ok(anchors) = host.known_domain_anchors() {
            for (domain, genesis) in anchors {
                self.domain_anchors.entry(domain).or_insert(genesis);
            }
        }
        let readable_domains: BTreeSet<AccessDomainId> = host
            .list_spaces()
            .map(|spaces| spaces.into_iter().map(|s| s.default_domain).collect())
            .unwrap_or_default();
        if let Ok(records) = host.list_claimer_invitations() {
            let mut addrs_to_register = Vec::new();
            for rec in records {
                if rec.status.phase == ClaimerInvitationPhase::Rejected {
                    continue;
                }
                let domain = rec.status.domain;
                let is_settled = if rec.status.space.is_some() {
                    readable_domains.contains(&domain)
                } else {
                    rec.status.phase == ClaimerInvitationPhase::Admitted
                        && host.domain_summary(domain).is_ok_and(|s| s.crypto_ready)
                };
                if is_settled {
                    continue;
                }
                self.pending_invitation_domains.insert(domain);
                if let Some(space_id) = rec.status.space {
                    self.pending_space_roots
                        .insert(domain, space_id.root_directory());
                }
                for (ep, raw_addrs) in rec.entrypoints {
                    for raw in raw_addrs {
                        if let Some(addr) = sync::parse_transport_addr(&raw) {
                            addrs_to_register.push((ep, addr));
                        }
                    }
                }
            }
            for (ep, addr) in addrs_to_register {
                self.record_peer_addr_if_new(ep, addr);
            }
        }
    }
}

async fn run_keyhost_blocking<F, R>(f: F) -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::task::spawn_blocking(f)
            .await
            .expect("keyhost blocking task panicked")
    }
    #[cfg(target_arch = "wasm32")]
    {
        f()
    }
}

pub(crate) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(target_arch = "wasm32")]
async fn watch_storage_failure<R, O>(
    inner: Arc<RuntimeInner<R, O>>,
    namespace: String,
    generation: local_repository::wasm::NamespaceGeneration,
) where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let mut shutdown_rx = inner.subscribe_shutdown();
    let result = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return,
        result = local_repository::wasm::wait_for_namespace_failure(&namespace, generation) => result,
    };
    if let Err(error) = result {
        inner.record_storage_fault(error).await;
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn with_web_object_prefetch<R, O, T, F>(
    inner: &RuntimeInner<R, O>,
    op: F,
) -> Result<T, RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    F: FnMut(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
{
    with_web_object_prefetch_mode(inner, true, op).await
}

pub(crate) async fn with_web_object_prefetch_unflushed<R, O, T, F>(
    inner: &RuntimeInner<R, O>,
    op: F,
) -> Result<T, RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    F: FnMut(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
{
    with_web_object_prefetch_mode(inner, false, op).await
}

#[cfg(target_arch = "wasm32")]
struct PinnedObjectsGuard {
    namespace: String,
    pinned: Vec<ObjectId>,
}

#[cfg(target_arch = "wasm32")]
impl PinnedObjectsGuard {
    fn new(namespace: String) -> Self {
        Self {
            namespace,
            pinned: Vec::new(),
        }
    }

    fn extend(&mut self, ids: &[ObjectId]) {
        self.pinned.extend(ids.iter().copied());
    }
}

#[cfg(target_arch = "wasm32")]
impl Drop for PinnedObjectsGuard {
    fn drop(&mut self) {
        if !self.pinned.is_empty() {
            let _ = local_repository::wasm::unpin_objects(&self.namespace, &self.pinned);
        }
    }
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Default)]
struct PrefetchProgressGuard {
    last_misses: Vec<[u8; 32]>,
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
impl PrefetchProgressGuard {
    fn check_and_record(&mut self, mut misses: Vec<[u8; 32]>, made_progress: bool) -> bool {
        misses.sort_unstable();
        misses.dedup();
        if made_progress {
            self.last_misses = misses;
            return true;
        }
        if !self.last_misses.is_empty() && misses == self.last_misses {
            return false;
        }
        self.last_misses = misses;
        true
    }
}

#[cfg(target_arch = "wasm32")]
enum StreamReadStep {
    Done,
    NeedPrefetch {
        checkpoint: peer_workflows::FileReadCheckpoint,
        misses: Vec<ObjectId>,
        made_progress: bool,
        original_err: IntentError,
    },
}

/// Stream a file range chunk-by-chunk on `wasm32` using `FileReadCheckpoint`,
/// prefetching only the current needed manifest/chunk object without restarting
/// from chunk 0 (`O(C)`) and without pinning the whole file in RAM.
#[cfg(target_arch = "wasm32")]
async fn read_file_range_streaming<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    target: ResourceRef,
    version: FileVersionId,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>, RuntimeError> {
    let expected_len = usize::try_from(range.end.saturating_sub(range.start))
        .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
    let index = inner
        .with_committed_state(|state| Ok(state.host_mut()?.load_domain_index_key(target.domain)?))
        .await?;
    let ns = inner.storage_namespace();
    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut checkpoint: Option<peer_workflows::FileReadCheckpoint> = None;
    let mut progress_guard = PrefetchProgressGuard::default();

    loop {
        inner.with_committed_state(|_| Ok(())).await?;
        if let Some(ns) = ns.as_deref() {
            local_repository::wasm::clear_cache_misses(ns);
        }
        let step = inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut step_out: Option<Result<StreamReadStep, RuntimeError>> = None;
            host.with_session_and_objects(|session, objects, caller| {
                let proofs = session.cached_resource_seal_proofs(target)?;
                let mut stream = match checkpoint.take() {
                    Some(cp) => session.resume_file_range(objects, caller, cp, &proofs, &index)?,
                    None => session.open_file_range(
                        objects,
                        caller,
                        replica_kernel::FileReadRequest {
                            target,
                            version: version.fact_id(),
                            proofs: &proofs,
                        },
                        &index,
                        range.clone(),
                    )?,
                };
                let mut made_progress = false;
                loop {
                    match session.read_file_range(objects, caller, &mut stream) {
                        Ok(peer_workflows::FileReadStep::Progress(_)) => {
                            made_progress = true;
                        }
                        Ok(peer_workflows::FileReadStep::Fragment(fragment)) => {
                            out.extend_from_slice(fragment.as_bytes());
                            made_progress = true;
                        }
                        Ok(peer_workflows::FileReadStep::Complete) => {
                            session.finish_file_range(objects, caller, stream)?;
                            step_out = Some(Ok(StreamReadStep::Done));
                            return Ok(());
                        }
                        Err(err) => {
                            let misses = ns
                                .as_deref()
                                .map(local_repository::wasm::take_cache_misses)
                                .unwrap_or_default();
                            if !misses.is_empty() {
                                let cp =
                                    session.suspend_file_range(objects, caller, stream, entropy)?;
                                step_out = Some(Ok(StreamReadStep::NeedPrefetch {
                                    checkpoint: cp,
                                    misses,
                                    made_progress,
                                    original_err: err,
                                }));
                                return Ok(());
                            }
                            let _ = session.cancel_file_range(stream);
                            step_out = Some(Err(RuntimeError::Intent(err)));
                            return Ok(());
                        }
                    }
                }
            })?;
            step_out.unwrap_or(Ok(StreamReadStep::Done))
        })?;

        match step {
            StreamReadStep::Done => return Ok(out),
            StreamReadStep::NeedPrefetch {
                checkpoint: next_cp,
                mut misses,
                made_progress,
                original_err,
            } => {
                let Some(ns) = ns.as_deref() else {
                    return Err(RuntimeError::Intent(original_err));
                };
                misses.sort_unstable();
                misses.dedup();
                let miss_keys: Vec<[u8; 32]> = misses.iter().map(|id| *id.as_bytes()).collect();
                if !progress_guard.check_and_record(miss_keys, made_progress) {
                    return Err(RuntimeError::Repository(RepositoryError::Unavailable));
                }
                let fetched = local_repository::wasm::prefetch_objects(ns, &misses).await?;
                if fetched == 0 {
                    return Err(RuntimeError::Intent(original_err));
                }
                checkpoint = Some(next_cp);
            }
        }
    }
}

async fn with_web_object_prefetch_mode<R, O, T, F>(
    inner: &RuntimeInner<R, O>,
    require_committed: bool,
    mut op: F,
) -> Result<T, RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    F: FnMut(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = require_committed;
        inner.with_state(|state| op(state))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let ns = inner.storage_namespace();
        let mut pin_guard = ns.clone().map(PinnedObjectsGuard::new);
        let mut progress_guard = PrefetchProgressGuard::default();
        loop {
            if require_committed {
                inner.with_committed_state(|_| Ok(())).await?;
            }
            if let Some(ns) = ns.as_deref() {
                local_repository::wasm::clear_cache_misses(ns);
            }
            match inner.with_state(|state| op(state)) {
                Ok(v) => return Ok(v),
                Err(err) => {
                    if let Some(ns) = ns.as_deref() {
                        let mut misses = local_repository::wasm::take_cache_misses(ns);
                        misses.sort_unstable();
                        misses.dedup();
                        if !misses.is_empty() {
                            let miss_keys: Vec<[u8; 32]> =
                                misses.iter().map(|id| *id.as_bytes()).collect();
                            if !progress_guard.check_and_record(miss_keys, false) {
                                return Err(RuntimeError::Repository(RepositoryError::Unavailable));
                            }
                            let fetched =
                                local_repository::wasm::prefetch_objects(ns, &misses).await?;
                            if fetched == 0 {
                                return Err(err);
                            }
                            local_repository::wasm::pin_objects(ns, &misses)?;
                            if let Some(guard) = pin_guard.as_mut() {
                                guard.extend(&misses);
                            }
                            continue;
                        }
                    }
                    return Err(err);
                }
            }
        }
    }
}

pub(crate) async fn flush_web_namespace<R, O>(
    inner: &RuntimeInner<R, O>,
) -> Result<(), RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    #[cfg(target_arch = "wasm32")]
    if let Some(ns) = inner.storage_namespace() {
        local_repository::wasm::flush_namespace(&ns).await?;
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = inner;
    Ok(())
}

async fn run_accept_loop<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: Arc<RuntimeInner<R, O>>,
) {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let mut conns: FuturesUnordered<JoinHandle<()>> = FuturesUnordered::new();
    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            incoming = inner.endpoint.accept_incoming() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let Ok(permit) = Arc::clone(&inner.handshake_permits).try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let task = spawn(handle_incoming_transport(Arc::clone(&inner), incoming, permit));
                conns.push(task);
            }
            Some(_) = conns.next(), if !conns.is_empty() => {}
        }
    }
    while conns.next().await.is_some() {}
}

async fn handle_incoming_transport<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: Arc<RuntimeInner<R, O>>,
    incoming: TransportIncoming,
    permit: OwnedSemaphorePermit,
) {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let finish_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return,
        () = sleep(HANDSHAKE_TIMEOUT) => return,
        res = incoming.finish_net() => res,
    };
    let Ok(net) = finish_res else {
        return;
    };
    if net.alpn() == iroh_gossip::ALPN {
        let peer_ep = net.peer_endpoint();
        let remotes = net.remote_transport_addrs();
        drop(permit);
        let _ = inner.with_state(|state| {
            for addr in &remotes {
                state.record_peer_addr_if_new(peer_ep, addr.clone());
            }
            Ok(())
        });
        let _ = inner.gossip.handle_connection(net.into_raw()).await;
        return;
    }
    let Ok((transport, watcher)) = TransportConnection::from_net(net) else {
        return;
    };
    let mut watch_task = AbortOnDropHandle::new(spawn(watcher));
    let peer_ep = transport.peer_endpoint();
    let remotes = transport.remote_transport_addrs();

    let _keep_inv = match transport.protocol() {
        TransportProtocol::Pairing => {
            let _ = handle_incoming_pairing(&inner, peer_ep, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::Invitation => {
            handle_incoming_invitation(&inner, peer_ep, &remotes, transport, permit)
                .await
                .ok()
                .flatten()
        }
        TransportProtocol::Replication => {
            let _ = handle_incoming_replication(&inner, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::RealtimeCrdt => {
            let _ = handle_incoming_realtime_crdt(&inner, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::Recovery => {
            let _ = handle_incoming_recovery(&inner, peer_ep, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::Custom(_) => {
            let mut transport = transport;
            transport.close();
            None
        }
    };

    if let Some(_keep_conn) = _keep_inv {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {}
            _ = &mut watch_task => {}
            () = sleep(Duration::from_secs(5)) => {}
        }
    } else {
        let _ = watch_task.await;
    }
}

async fn handle_incoming_pairing<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let ceremony = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let responder = transport.accept_pairing_approver()?;
            let hello = responder.receive_hello().await?;
            let challenging = with_session_caller_entropy(inner, |session, caller, entropy| {
                hello.challenge(session, caller, None, entropy)
            })
            .await?;
            let verifying = inner
                .committed_transport(None, challenging.exchange_challenge())
                .await?;
            let confirming = with_session_caller_entropy(inner, |session, caller, entropy| {
                verifying.verify(session, caller, entropy)
            })
            .await?;
            inner.committed_transport(None, confirming.finish()).await
        } => res,
    };
    drop(permit);
    let (_ceremony_id, conn_a) = ceremony?;
    let _ = inner.with_state(|state| {
        for addr in remotes {
            state.record_peer_hint(peer_ep, addr.clone());
        }
        state.emit(ProductEvent::PairingUpdated {
            ceremony: conn_a.ceremony(),
        });
        Ok(())
    });

    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        let poll_resp: PairingPollResponder<'_> = match tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = conn_a.accept_poll() => res,
        } {
            Ok(responder) => responder,
            Err(_) => break,
        };
        let response = inner
            .with_committed_session(|session| {
                Ok(session.pairing_ceremony_poll_response(poll_resp.ceremony())?)
            })
            .await?;
        let enrolled = matches!(response, PairingPollResponse::Enrolled { .. });
        inner
            .committed_transport(None, poll_resp.respond(&response))
            .await?;
        if enrolled {
            inner.notify_sync_work();
        }
    }
    Ok(())
}

async fn handle_incoming_recovery<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| TransportError::WrongProtocol)?
        .max_frame_bytes;
    let verifier_conn = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let (transport, user) = transport.receive_recovery_hello().await?;
            let handshake = inner
                .with_committed_state(|state| {
                    let profile = state.protocol_profile;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let _ = host.caller()?;
                    let session = host.host().session()?;
                    let kernel = session.kernel()?;
                    if kernel.identity(user).is_err() {
                        return Err(RuntimeError::Rule(RuleError::WrongSubject));
                    }
                    Ok(transport.begin_recovery_session(kernel, profile, user, entropy)?)
                })
                .await
                .map_err(runtime_to_transport)?;
            let peer_proof = inner
                .committed_transport(None, handshake.exchange())
                .await?;
            inner
                .with_committed_session(|s| peer_proof.finish(s.kernel()?))
                .await
        } => res?,
    };
    drop(permit);

    loop {
        let incoming = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = verifier_conn.accept_recovery() => match res {
                Ok(inc) => inc,
                Err(_) => break,
            },
        };
        match incoming {
            RecoveryIncoming::UserControl(inc) => {
                let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
                while let Some(req) = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => None,
                    res = server.receive() => res?,
                } {
                    let mut reply = inner
                        .with_committed_session(|s| req.prepare_reply(s))
                        .await?;
                    server = inner
                        .send_committed_session(|s, cx| reply.poll_send(s, cx))
                        .await?;
                }
            }
            RecoveryIncoming::PublishUserRecovery(inc) => {
                let req = inc.receive(max_frame).await?;
                let recovery = req.recovery().clone();
                let verified_user = verifier_conn.user();
                let resp = if recovery.user != verified_user {
                    RecoveryPublishResponse::Rejected
                } else {
                    let apply_res = inner
                        .with_durable_transition(|state| {
                            let protocol_profile = state.protocol_profile;
                            state.invalidate_authoritative_peers();
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            let session = host.host().session()?;
                            session.kernel()?.check_recovery_session(
                                verifier_conn.session(),
                                verifier_conn.observation(),
                            )?;
                            host.observe_verified_user_recovery(
                                &recovery,
                                protocol_profile,
                                entropy,
                            )?;
                            Ok(())
                        })
                        .await
                        .map_err(runtime_to_transport)?;
                    match apply_res {
                        Ok(()) => {
                            let local_ep = inner.endpoint.id();
                            let _ = inner.with_state(|state| {
                                for addr in remotes {
                                    state.record_peer_hint(peer_ep, addr.clone());
                                }
                                let host = state.host()?;
                                let lock_state = host.lock_state();
                                let subject = host.status().subject;
                                state.sync_state.bump_epoch();
                                state.events.append(ProductEvent::HostChanged {
                                    lock_state,
                                    subject,
                                });
                                state.collect_sync_peers(local_ep);
                                Ok(())
                            });
                            inner.work_notify.notify_one();
                            RecoveryPublishResponse::Accepted
                        }
                        Err(_) => RecoveryPublishResponse::Rejected,
                    }
                };
                inner.committed_transport(None, req.respond(resp)).await?;
            }
            RecoveryIncoming::Custody(_) => {}
        }
    }
    Ok(())
}

async fn handle_incoming_invitation<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<Option<TransportConnection>, TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let (max_frame, identity_profile) = inner
        .state
        .lock()
        .map(|s| (s.max_frame_bytes, s.identity_profile))
        .map_err(|_| TransportError::WrongProtocol)?;
    let now_unix_secs = current_unix_secs();
    let res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(None),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let responder = transport.accept_invitation_claim()?;
            let hello = responder.receive_hello(max_frame).await?;
            let challenging = with_session_caller_entropy(inner, |session, caller, entropy| {
                hello.challenge(session, caller, identity_profile, None, entropy)
            })
            .await?;
            let verifying = inner
                .committed_transport(None, challenging.exchange_challenge(max_frame))
                .await?;
            let responding = inner
                .with_durable_transition(|state| {
                    let profile = state.identity_profile;
                    let nonce = state.next_nonce().map_err(|_| RuntimeError::NoHost)?;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        out = Some(verifying.verify_and_admit(
                            session,
                            caller,
                            profile,
                            nonce,
                            now_unix_secs,
                            entropy,
                        ));
                        Ok(())
                    })?;
                    Ok(out.unwrap()?)
                })
                .await
                .map_err(runtime_to_transport)?;
            let responding = responding.map_err(runtime_to_transport)?;
            inner.committed_transport(None, responding.finish()).await
        } => res,
    };
    drop(permit);
    let (inv_id, response, keep_conn) = res?;
    let local_ep = inner.endpoint.id();
    let mut accepted_domain = None;
    let _ = inner.with_state(|state| {
        match response {
            InvitationClaimResponse::Admitted { domain, .. }
            | InvitationClaimResponse::PendingManagementHost { domain, .. } => {
                for addr in remotes {
                    state.record_peer_hint(peer_ep, addr.clone());
                }
                state.emit(ProductEvent::InvitationUpdated {
                    invitation: inv_id,
                    domain,
                    space: None,
                });
                state.collect_sync_peers(local_ep);
                accepted_domain = Some(domain);
            }
            InvitationClaimResponse::Rejected => {
                state.emit(ProductEvent::HostChanged {
                    lock_state: state.host()?.lock_state(),
                    subject: state.host()?.status().subject,
                });
            }
        }
        Ok(())
    });
    if let Some(domain) = accepted_domain {
        inner.reconcile_gossip_topics();
        inner.notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
    }
    inner.work_notify.notify_one();
    // Keep the QUIC transport alive until the claimer drains the response frame.
    Ok(Some(keep_conn))
}

async fn handle_incoming_replication<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let peer_ep = transport.peer_endpoint();
    let mut shutdown_rx = inner.subscribe_shutdown();
    let auth_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let handshake = inner
                .with_committed_state(|state| {
                    let profile = state.protocol_profile;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let peer_subject = host
                        .host()
                        .session()?
                        .kernel()?
                        .subject_for_endpoint(peer_ep)?;
                    let res = host
                        .host_mut()
                        .with_local_device(|session, caller, _signer| {
                            Ok(transport.begin_device_session(
                                session.kernel()?,
                                caller,
                                profile,
                                peer_subject,
                                entropy,
                            ))
                        });
                    let _ = host.reauthenticate_caller();
                    let handshake = res??;
                    Ok(handshake)
                })
                .await
                .map_err(runtime_to_transport)?;

            let hello = inner
                .committed_transport(None, handshake.exchange_hello())
                .await?;
            let proving = inner
                .with_committed_state(|state| {
                    let host = state.host_mut()?;
                    let res = host.host_mut().with_local_device(|session, _, signer| {
                        Ok(hello.prove(session.kernel()?, signer))
                    });
                    let _ = host.reauthenticate_caller();
                    Ok(res??)
                })
                .await
                .map_err(runtime_to_transport)?;
            let proof = inner
                .committed_transport(None, proving.exchange_proof())
                .await?;
            inner
                .with_committed_session(|session| proof.finish(session.kernel()?))
                .await
        } => res,
    };
    drop(permit);
    let connection = auth_res?;
    let _ = inner.with_state(|state| {
        for addr in remotes {
            state.record_peer_hint(peer_ep, addr.clone());
        }
        Ok(())
    });

    #[cfg(not(target_arch = "wasm32"))]
    type StreamFuture<'a> = Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>>;
    #[cfg(target_arch = "wasm32")]
    type StreamFuture<'a> = Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>>;
    let mut handlers: FuturesUnordered<StreamFuture<'_>> = FuturesUnordered::new();
    let mut shutdown_rx = inner.subscribe_shutdown();

    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            inc = connection.accept_replica() => {
                match inc {
                    Ok(incoming) => {
                        handlers.push(Box::pin(serve_replica_stream(inner, incoming)));
                    }
                    Err(_) => break,
                }
            }
            Some(_) = handlers.next(), if !handlers.is_empty() => {}
        }
    }
    while handlers.next().await.is_some() {}
    Ok(())
}

async fn dial_realtime_connection<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_subject: Subject,
    peer_ep: EndpointId,
) -> Result<PooledRealtimeConnection, RuntimeError> {
    let addr = sync::peer_addr_for(inner, peer_ep)?;
    let (transport, watcher) = inner.endpoint.connect_realtime_crdt(addr).await?;
    let watch_task = AbortOnDropHandle::new(spawn(watcher));
    let handshake = inner
        .with_committed_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let r = host
                .host_mut()
                .with_local_device(|session, caller, _signer| {
                    Ok(transport.into_observed().begin_device_session_for_alpn(
                        session.kernel()?,
                        caller,
                        profile,
                        peer_subject,
                        crdt_doc::REALTIME_CRDT_ALPN,
                        entropy,
                    ))
                });
            let _ = host.reauthenticate_caller();
            Ok(r??)
        })
        .await?;
    let hello = inner
        .committed_transport(None, async {
            handshake
                .exchange_hello()
                .await
                .map_err(TransportError::from)
        })
        .await?;
    let proving = inner
        .with_committed_state(|state| {
            let host = state.host_mut()?;
            let r = host
                .host_mut()
                .with_local_device(|session, _, signer| Ok(hello.prove(session.kernel()?, signer)));
            let _ = host.reauthenticate_caller();
            Ok(r??)
        })
        .await?;
    let proof = inner
        .committed_transport(None, async {
            proving.exchange_proof().await.map_err(TransportError::from)
        })
        .await?;
    let conn = inner
        .with_committed_session(|session| {
            proof
                .finish(session.kernel()?)
                .map_err(TransportError::from)
        })
        .await?;
    Ok(PooledRealtimeConnection {
        epoch,
        peer_subject,
        conn,
        watch_task,
    })
}

async fn send_realtime_to_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    peer_ep: EndpointId,
    envelope: &crdt_doc::RealtimeEnvelope,
) -> Result<(), RuntimeError> {
    let current_epoch = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .sync_state
        .epoch();

    let mut shutdown_rx = inner.subscribe_shutdown();
    let deadline = sleep(REALTIME_SEND_TIMEOUT);
    futures_util::pin_mut!(deadline);

    // Try reusing a pooled realtime connection first when still open and current-epoch.
    let cached = {
        let mut guard = inner.realtime_conns.lock().await;
        match guard.remove(&peer_ep) {
            Some(pooled)
                if pooled.epoch == current_epoch
                    && pooled.peer_subject == peer_subject
                    && !pooled.conn.is_closed() =>
            {
                Some(pooled)
            }
            Some(stale) => {
                stale.close();
                None
            }
            None => None,
        }
    };

    if let Some(pooled) = cached {
        let send_res = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                pooled.close();
                return Err(RuntimeError::Shutdown);
            }
            () = &mut deadline => {
                pooled.close();
                return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
            }
            res = crdt_doc::send_realtime_envelope(&pooled.conn, envelope) => res,
        };
        if send_res.is_ok() {
            if !pooled.conn.is_closed() {
                let mut guard = inner.realtime_conns.lock().await;
                if let Some(prev) = guard.insert(peer_ep, pooled) {
                    prev.close();
                }
            } else {
                pooled.close();
            }
            return Ok(());
        }
        pooled.close();
    }

    let pooled = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = &mut deadline => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
        res = dial_realtime_connection(inner, current_epoch, peer_subject, peer_ep) => res?,
    };

    let send_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            pooled.close();
            return Err(RuntimeError::Shutdown);
        }
        () = &mut deadline => {
            pooled.close();
            return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
        }
        res = crdt_doc::send_realtime_envelope(&pooled.conn, envelope) => res,
    };

    match send_res {
        Ok(()) => {
            if !pooled.conn.is_closed() {
                let mut guard = inner.realtime_conns.lock().await;
                if let Some(prev) = guard.insert(peer_ep, pooled) {
                    prev.close();
                }
            } else {
                pooled.close();
            }
            Ok(())
        }
        Err(err) => {
            pooled.close();
            Err(err.into())
        }
    }
}

async fn handle_incoming_realtime_crdt<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let peer_ep = transport.peer_endpoint();
    let observed = transport.into_observed();
    let mut shutdown_rx = inner.subscribe_shutdown();
    let auth_res: Result<(device_session::DeviceConnection, Subject), TransportError> = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let (handshake, peer_subject) = inner
                .with_committed_state(|state| {
                    let profile = state.protocol_profile;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let peer_subject = host
                        .host()
                        .session()?
                        .kernel()?
                        .subject_for_endpoint(peer_ep)?;
                    let res = host
                        .host_mut()
                        .with_local_device(|session, caller, _signer| {
                            Ok(observed.begin_device_session_for_alpn(
                                session.kernel()?,
                                caller,
                                profile,
                                peer_subject,
                                crdt_doc::REALTIME_CRDT_ALPN,
                                entropy,
                            ))
                        });
                    let _ = host.reauthenticate_caller();
                    let handshake = res??;
                    Ok((handshake, peer_subject))
                })
                .await
                .map_err(runtime_to_transport)?;

            let hello = inner
                .committed_transport(None, async {
                    handshake.exchange_hello().await.map_err(TransportError::from)
                })
                .await?;
            let proving = inner
                .with_committed_state(|state| {
                    let host = state.host_mut()?;
                    let res = host.host_mut().with_local_device(|session, _, signer| {
                        Ok(hello.prove(session.kernel()?, signer))
                    });
                    let _ = host.reauthenticate_caller();
                    Ok(res??)
                })
                .await
                .map_err(runtime_to_transport)?;
            let proof = inner
                .committed_transport(None, async {
                    proving.exchange_proof().await.map_err(TransportError::from)
                })
                .await?;
            let conn = inner
                .with_committed_session(|session| {
                    proof.finish(session.kernel()?).map_err(TransportError::from)
                })
                .await?;
            Ok((conn, peer_subject))
        } => res,
    };
    drop(permit);
    let (mut connection, peer_subject) = auth_res?;
    let _ = inner.with_state(|state| {
        for addr in remotes {
            state.record_peer_hint(peer_ep, addr.clone());
        }
        Ok(())
    });

    while !*shutdown_rx.borrow() && !inner.is_shutdown() {
        let recv = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = crdt_doc::recv_realtime_envelope(&connection) => res,
        };
        let Ok((target, envelope)) = recv else {
            break;
        };
        let require_write = envelope.kind == 0;
        let opened = inner
            .with_committed_state(|state| {
                let host = state.host_mut()?;
                let (commitment, secret) =
                    host.authorize_realtime_peer(peer_subject, target.domain, require_write)?;
                if commitment != envelope.phase_commitment {
                    return Err(RuntimeError::Rule(RuleError::NotAuthorized));
                }
                let payload = crdt_doc::open_realtime_payload(&envelope, &secret)?;
                Ok(payload)
            })
            .await;
        if let Ok(payload) = opened {
            let _ = inner.with_state(|state| {
                match payload {
                    crdt_doc::RealtimePlaintext::Delta { update } => {
                        state.emit(ProductEvent::RealtimeDeltaReceived {
                            target,
                            author: peer_subject,
                            update,
                        });
                    }
                    crdt_doc::RealtimePlaintext::Presence {
                        author,
                        cursor,
                        selection_end,
                        status,
                    } => {
                        if author == peer_subject {
                            state.emit(ProductEvent::RealtimePresenceReceived {
                                target,
                                author,
                                cursor,
                                selection_end,
                                status,
                            });
                        }
                    }
                }
                Ok(())
            });
        }
    }
    connection.close();
    Ok(())
}

async fn serve_replica_stream<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    incoming: ReplicaIncoming<'_>,
) -> Result<(), TransportError> {
    match incoming {
        ReplicaIncoming::UserControl(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::UserCatalog(inc) => {
            let mut server = inner
                .with_committed_session(|s| inc.qualify(s.kernel()?))
                .await?;
            while let Some(req) = server.receive().await? {
                let fut = inner
                    .with_committed_session(|s| {
                        let kernel = s.kernel()?;
                        let req = req.qualify(kernel)?;
                        let (responder, page_req) = req.split();
                        let replica_kernel::replication::ReplicaUserCatalogRequest::Page { after } =
                            page_req;
                        let resp = kernel.replica_user_catalog_page(
                            responder.session(),
                            responder.observation(),
                            responder.user(),
                            after,
                            replica_kernel::replication::ReplicaUserCatalogResponse::PAGE_LIMIT,
                        )?;
                        Ok(responder.respond(kernel, &resp))
                    })
                    .await?;
                server = inner.committed_transport(None, fut).await?;
            }
        }
        ReplicaIncoming::DomainControl(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::DomainUserControl(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::DomainCatalog(inc) => {
            let mut server = inner
                .with_committed_session(|s| inc.qualify(s.kernel()?))
                .await?;
            while let Some(req) = server.receive().await? {
                let fut = inner
                    .with_committed_session(|s| {
                        let kernel = s.kernel()?;
                        let req = req.qualify(kernel)?;
                        let (responder, page_req) = req.split();
                        let replica_kernel::replication::ReplicaDomainCatalogRequest::Page {
                            after,
                        } = page_req;
                        let resp = s.replica_domain_catalog_page_response(
                            responder.session(),
                            responder.observation(),
                            responder.domain(),
                            after,
                            replica_kernel::replication::ReplicaDomainCatalogResponse::PAGE_LIMIT,
                        )?;
                        Ok(responder.respond(kernel, &resp))
                    })
                    .await?;
                server = inner.committed_transport(None, fut).await?;
            }
        }
        ReplicaIncoming::DomainSeal(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::KeyShard(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::ResourceSeal(inc) => {
            let target = inc.scope().target;
            let req = inc.receive().await?;
            let mut reply = inner
                .with_committed_session(|s| {
                    let proofs = s.cached_resource_seal_proofs(target)?;
                    req.prepare_reply(s, &proofs)
                })
                .await?;
            inner
                .send_committed_session(|s, cx| reply.poll_send(s, cx))
                .await?;
        }
        ReplicaIncoming::Metadata(inc) => {
            let target = inc.scope().target();
            let mut server = inner
                .with_committed_session(|s| {
                    let proofs = s.cached_resource_seal_proofs(target)?;
                    inc.qualify(s, &proofs)
                })
                .await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::Body(inc) => {
            let scope = inc.scope().clone();
            let index = inner
                .with_committed_state(|state| {
                    Ok(state
                        .host_mut()?
                        .load_domain_index_key(scope.target.domain)?)
                })
                .await
                .map_err(runtime_to_transport)?;
            #[cfg(target_arch = "wasm32")]
            let _pin_guard = prefetch_and_pin_version_objects(inner, scope.target, scope.version)
                .await
                .map_err(runtime_to_transport)?;
            let mut server = inner
                .with_committed_session_and_objects(|s, obj, _| {
                    let proofs = s.cached_resource_seal_proofs(scope.target)?;
                    inc.qualify(s, obj, &index, &proofs)
                })
                .await?;
            while let Some(mut req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session_and_objects(|s, obj, _| {
                        loop {
                            match req.prepare_reply(s, obj)? {
                                BodyPreparation::Pending(next) => req = next,
                                BodyPreparation::Ready(reply) => return Ok(reply),
                            }
                        }
                    })
                    .await?;
                server = inner
                    .send_committed_session_and_objects(|s, obj, cx| reply.poll_send(s, obj, cx))
                    .await?;
            }
        }
        ReplicaIncoming::ManagementRequest(inc) => {
            let max_frame = inner
                .state
                .lock()
                .map_err(|_| TransportError::WrongProtocol)?
                .max_frame_bytes;
            let server = inner
                .with_committed_session(|s| inc.qualify(s.kernel()?))
                .await?;
            let unchecked = server.receive_unverified(max_frame).await?;
            let (fut, response) = inner
                .with_durable_transition(|state| {
                    let identity_profile = state.identity_profile;
                    let protocol_profile = state.protocol_profile;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        let req = match unchecked.qualify(session.kernel()?) {
                            Ok(r) => r,
                            Err(err) => {
                                out = Some(Err(err));
                                return Ok(());
                            }
                        };
                        let (responder, submit_req) = req.split();
                        match session.receive_management_request(
                            caller,
                            responder.session(),
                            responder.observation(),
                            identity_profile,
                            protocol_profile,
                            submit_req,
                            current_unix_secs(),
                            entropy,
                        ) {
                            Ok(resp) => {
                                let fut = responder.respond(session.kernel()?, &resp);
                                out = Some(Ok((fut, resp)));
                            }
                            Err(err) => out = Some(Err(err.into())),
                        }
                        Ok(())
                    })?;
                    Ok(out.ok_or(RuntimeError::NoHost)??)
                })
                .await
                .map_err(runtime_to_transport)?
                .map_err(runtime_to_transport)?;
            let mut accepted_domain = None;
            let mut accepted_user = false;
            inner
                .with_state(|state| {
                    match response {
                        replica_kernel::replication::ManagementSubmitResponse::AcceptedDomain(
                            rec,
                        ) => {
                            if let protocol_types::control::ControlScope::Domain(domain) =
                                rec.request.body.scope
                            {
                                state.emit(ProductEvent::DomainConverged {
                                    domain,
                                    deferred_seals: Vec::new(),
                                });
                                accepted_domain = Some(domain);
                            }
                        }
                        replica_kernel::replication::ManagementSubmitResponse::AcceptedUser(_) => {
                            let host = state.host()?;
                            state.emit(ProductEvent::HostChanged {
                                lock_state: host.lock_state(),
                                subject: host.status().subject,
                            });
                            accepted_user = true;
                        }
                        _ => {}
                    }
                    state.collect_sync_peers(inner.endpoint.id());
                    Ok(())
                })
                .map_err(runtime_to_transport)?;
            inner.committed_transport(None, fut).await?;
            if let Some(domain) = accepted_domain {
                inner.reconcile_gossip_topics();
                inner.notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
            }
            if accepted_user {
                inner.reconcile_gossip_topics();
                inner.notify_user_gossip();
            }
            inner.work_notify.notify_one();
        }
        ReplicaIncoming::Custody(inc) => {
            let max_frame = inner
                .state
                .lock()
                .map_err(|_| TransportError::WrongProtocol)?
                .max_frame_bytes;
            let scope = inc.scope();
            let mut server = inner
                .with_committed_session(|s| inc.qualify(s, max_frame))
                .await?;
            while let Some(req) = server.receive().await? {
                #[cfg(target_arch = "wasm32")]
                prefetch_custody_request_objects(inner, scope, &req)
                    .await
                    .map_err(runtime_to_transport)?;
                #[cfg(not(target_arch = "wasm32"))]
                let _ = scope;

                let mut reply = inner
                    .with_durable_transition(|state| {
                        state.invalidate_authoritative_peers();
                        let RuntimeState { host, entropy, .. } = state;
                        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                        let mut out = None;
                        host.with_session_and_objects(|session, objects, _| {
                            let signer = CustodyReceiptSigner::<
                                DeviceSigningKey,
                                CustodianSigningKey,
                            >::StoredLocalDevice;
                            out = Some(req.prepare_reply(session, objects, signer, entropy));
                            Ok(())
                        })?;
                        Ok(out.unwrap()?)
                    })
                    .await
                    .map_err(runtime_to_transport)?
                    .map_err(runtime_to_transport)?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
async fn prefetch_and_pin_version_objects<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    target: ResourceRef,
    version: FactId,
) -> Result<Option<PinnedObjectsGuard>, RuntimeError> {
    let Some(ns) = inner.storage_namespace() else {
        return Ok(None);
    };
    let root_id = inner
        .with_committed_state(|state| {
            let host = state.host_mut()?;
            let mut root = None;
            host.with_session_and_objects(|session, _, caller| {
                let proofs = session.cached_resource_seal_proofs(target)?;
                let kernel = session.kernel()?;
                if let Ok(read_handle) = kernel.open_file_read(
                    caller,
                    replica_kernel::FileReadRequest {
                        target,
                        version,
                        proofs: &proofs,
                    },
                ) && let Ok(fv) = kernel.read_file_version(&read_handle)
                {
                    root = Some(fv.content.root().binding().object_id);
                }
                Ok(())
            })?;
            Ok(root)
        })
        .await?;
    let Some(root_id) = root_id else {
        return Ok(None);
    };
    let mut guard = PinnedObjectsGuard::new(ns.clone());
    let mut frontier = vec![root_id];
    let mut visited = BTreeSet::new();
    while !frontier.is_empty() {
        let batch: Vec<ObjectId> = frontier
            .drain(..)
            .filter(|id| visited.insert(*id))
            .collect();
        if batch.is_empty() {
            break;
        }
        local_repository::wasm::prefetch_objects(&ns, &batch).await?;
        local_repository::wasm::pin_objects(&ns, &batch)?;
        guard.extend(&batch);
        let next_children = inner
            .with_committed_state(|state| {
                let host = state.host_mut()?;
                let mut out = Vec::new();
                host.with_session_and_objects(|_, objects, _| {
                    for id in &batch {
                        if let Ok(Some(obj)) = objects.read(*id) {
                            out.extend(obj.header.storage_children.as_slice().iter().copied());
                        }
                    }
                    Ok(())
                })?;
                Ok(out)
            })
            .await?;
        frontier = next_children;
    }
    Ok(Some(guard))
}

#[cfg(target_arch = "wasm32")]
async fn prefetch_custody_request_objects<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    scope: protocol_types::replication::ReplicaCustodyScope,
    req: &peer_transport::CustodyRequest<'_>,
) -> Result<(), RuntimeError> {
    use protocol_types::codec::WireValue;
    let Some(ns) = inner.storage_namespace() else {
        return Ok(());
    };
    let ids = match req.command() {
        protocol_types::replication::ReplicaCustodyRequest::CheckBodyObject(id) => vec![*id],
        protocol_types::replication::ReplicaCustodyRequest::Offer(offer) => {
            offer.body_objects.as_slice().to_vec()
        }
        protocol_types::replication::ReplicaCustodyRequest::SupplyBodyObject(obj) => {
            let mut ids = inner
                .with_committed_session(|session| {
                    let peer_user = req.peer_user(session.kernel()?)?;
                    Ok(session.custody_bundle_body_objects(
                        peer_user,
                        scope.destination,
                        scope.backup,
                    ))
                })
                .await?;
            ids.push(ObjectId::for_stored_object(&obj.to_canonical_bytes()));
            ids
        }
        protocol_types::replication::ReplicaCustodyRequest::CheckBundle => Vec::new(),
    };
    if !ids.is_empty() {
        local_repository::wasm::prefetch_objects(&ns, &ids).await?;
    }
    Ok(())
}

async fn with_session_caller_entropy<R: InstallationRepository, O: ObjectRepository, T>(
    inner: &RuntimeInner<R, O>,
    f: impl FnOnce(&mut ResourceSession<R>, &Caller, &mut OsEntropy) -> Result<T, TransportError>,
) -> Result<T, TransportError> {
    let mut f = Some(f);
    inner
        .with_durable_transition(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut out = None;
            host.with_session_and_objects(|session, _, caller| {
                let func = f.take().expect("called once");
                out = Some(func(session, caller, entropy));
                Ok(())
            })?;
            Ok(out.unwrap()?)
        })
        .await
        .map_err(runtime_to_transport)?
        .map_err(runtime_to_transport)
}

fn runtime_to_transport(error: RuntimeError) -> TransportError {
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

fn snapshot_domain_generations<R: InstallationRepository, O: ObjectRepository>(
    host: &Host<R, O>,
) -> BTreeMap<AccessDomainId, (u64, Vec<DomainControlId>)> {
    let mut out = BTreeMap::new();
    let Ok(session) = host.host().session() else {
        return out;
    };
    let Ok(kernel) = session.kernel() else {
        return out;
    };
    for domain in kernel.domain_ids() {
        if let Ok(auth) = kernel.authority(domain) {
            out.insert(
                domain,
                (auth.generation(), auth.heads().as_slice().to_vec()),
            );
        }
    }
    out
}

fn snapshot_user_generation<R: InstallationRepository, O: ObjectRepository>(
    host: &Host<R, O>,
) -> Option<(u64, Vec<UserControlId>)> {
    let user = host.status().subject?.user;
    let kernel = host.host().session().ok()?.kernel().ok()?;
    let id = kernel.identity(user).ok()?;
    Some((id.generation(), id.heads().as_slice().to_vec()))
}

#[allow(dead_code)]
fn _assert_host_error_variant(_: HostError) {}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn prefetch_progress_guard_stops_identical_zero_progress_livelock() {
        let mut guard = PrefetchProgressGuard::default();
        let a = [1_u8; 32];
        let b = [2_u8; 32];

        // First miss set always allowed.
        assert!(guard.check_and_record(vec![b, a], false));
        // Identical miss set (even in different order / with duplicates) with zero progress aborts.
        assert!(!guard.check_and_record(vec![a, b, a], false));
        // Making forward progress resets the stall detector cleanly.
        assert!(guard.check_and_record(vec![a, b], true));
        // New distinct miss set is allowed.
        assert!(guard.check_and_record(vec![b], false));
        // Repeating the new miss set without progress aborts.
        assert!(!guard.check_and_record(vec![b], false));
    }

    fn body_key(tag: u8) -> VerifiedBodyKey {
        (
            AccessDomainId::from_bytes([tag; 32]),
            ResourceId::from_bytes([tag; 32]),
            FactId::from_object_id(protocol_types::ObjectId::from_bytes([tag; 32])),
        )
    }

    #[test]
    fn bounded_body_cache_evicts_oldest_fifo_and_ignores_duplicates() {
        let mut zero = BoundedBodyCache::with_capacity(0);
        assert!(!zero.insert(body_key(1)));
        assert!(zero.is_empty());

        let mut cache = BoundedBodyCache::with_capacity(3);
        assert!(cache.is_empty());
        let (k1, k2, k3, k4, k5) = (
            body_key(1),
            body_key(2),
            body_key(3),
            body_key(4),
            body_key(5),
        );
        assert!(cache.insert(k1));
        assert!(cache.insert(k2));
        assert!(cache.insert(k3));
        assert_eq!(cache.len(), 3);
        assert!(cache.contains(&k1));
        assert!(cache.contains(&k2));
        assert!(cache.contains(&k3));

        // Duplicate insert must be a no-op and preserve k1 as oldest FIFO entry.
        assert!(!cache.insert(k1));
        assert_eq!(cache.len(), 3);

        // Inserting k4 evicts k1.
        assert!(cache.insert(k4));
        assert_eq!(cache.len(), 3);
        assert!(!cache.contains(&k1));
        assert!(cache.contains(&k2));
        assert!(cache.contains(&k3));
        assert!(cache.contains(&k4));

        // Inserting k5 evicts k2.
        assert!(cache.insert(k5));
        assert_eq!(cache.len(), 3);
        assert!(!cache.contains(&k2));
        assert!(cache.contains(&k3));
        assert!(cache.contains(&k4));
        assert!(cache.contains(&k5));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native_tests {
        use super::*;
        use std::net::Ipv4Addr;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        use iroh::RelayMode;
        use iroh::endpoint::presets;
        use local_repository::{
            FileObjectRepository, SqliteInstallationRepository, SqliteRepository,
        };
        use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};

        static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

        struct TempDirGuard(PathBuf);

        impl TempDirGuard {
            fn new(tag: &str) -> Self {
                let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "noosalt-peer-runtime-unit-{}-{tag}-{seq}",
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&path);
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }
        }

        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn endpoint_from_u32(idx: u32) -> EndpointId {
            let mut raw = [0_u8; 32];
            raw[..4].copy_from_slice(&idx.to_be_bytes());
            EndpointId::from_bytes(raw)
        }

        fn blank_state(
            host: Option<Host<SqliteInstallationRepository, FileObjectRepository>>,
        ) -> RuntimeState<SqliteInstallationRepository, FileObjectRepository> {
            RuntimeState {
                host,
                entropy: OsEntropy::open().unwrap(),
                events: EventLog::with_capacity(16),
                sync_state: SyncCoordinatorState::new(),
                sync_policy: SyncPolicy::default(),
                peer_addrs: BTreeMap::new(),
                peer_backoff: BTreeMap::new(),
                peer_idle: BTreeMap::new(),
                peer_hints: BTreeMap::new(),
                pending_space_roots: BTreeMap::new(),
                pending_invitation_domains: BTreeSet::new(),
                domain_sync_progress: BTreeMap::new(),
                last_progress_emit: BTreeMap::new(),
                sync_wake_seq: 0,
                memory_lookup: MemoryLookup::new(),
                verified_complete_bodies: BoundedBodyCache::new(),
                cached_authoritative_peers: None,
                anti_entropy_cursor: None,
                domain_anchors: BTreeMap::new(),
                identity_profile: IdentityProfileId::from_bytes([0xaa; 32]),
                protocol_profile: ProtocolProfileId::from_bytes([0xbb; 32]),
                max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
                poll_interval: DEFAULT_POLL_INTERVAL,
                storage_namespace: None,
                storage_fault: None,
                shutdown: false,
            }
        }

        fn create_test_host(
            dir: &TempDirGuard,
            local_ep: EndpointId,
        ) -> (
            Host<SqliteInstallationRepository, FileObjectRepository>,
            Subject,
        ) {
            let mut entropy = OsEntropy::open().unwrap();
            let mut key_host = FileStoreKeyHost::approve_target(dir.0.join("store.key")).unwrap();
            let mut rec_host =
                FileRecoveryMaterialHost::approve_target(dir.0.join("recovery.card")).unwrap();
            let repo = SqliteRepository::discover(dir.0.join("store.sqlite"))
                .unwrap()
                .into_repository();
            let mut op_bytes = [0_u8; 32];
            entropy.fill_256_bits(&mut op_bytes).unwrap();
            let setup = RecoverySetupRequest {
                target: rec_host.target(),
                operation: OperationId::from_bytes(op_bytes),
                profile: IdentityProfileId::from_bytes([0xaa; 32]),
            };
            let obj_path = dir.0.join("objects");
            let host = Host::create_installation(
                repo,
                |store| FileObjectRepository::create(&obj_path, store),
                &mut key_host,
                &mut rec_host,
                setup,
                local_ep,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .unwrap();
            let subject = host.status().subject.unwrap();
            (host, subject)
        }

        #[test]
        fn authoritative_peer_endpoints_caches_and_invalidates_on_host_mut() {
            let dir = TempDirGuard::new("auth-peer-cache");
            let local_ep = endpoint_from_u32(1);
            let (host, _) = create_test_host(&dir, local_ep);
            let mut state = blank_state(Some(host));

            assert!(state.cached_authoritative_peers.is_none());
            let first = state.authoritative_peer_endpoints();
            assert!(state.cached_authoritative_peers.is_some());
            let second = state.authoritative_peer_endpoints();
            assert!(
                Arc::ptr_eq(&first, &second),
                "subsequent call without host mutation must hit cache"
            );

            // Mutating host via host_mut() must invalidate the cached Arc.
            let _ = state.host_mut().unwrap();
            assert!(state.cached_authoritative_peers.is_none());

            let third = state.authoritative_peer_endpoints();
            assert!(
                !Arc::ptr_eq(&first, &third),
                "recomputation after host_mut must allocate a fresh peer set"
            );
            assert_eq!(*first, *third);
        }

        #[test]
        fn collect_sync_peers_with_backoff_fair_round_robin_and_hint_priority() {
            let mut state = blank_state(None);
            let local_ep = endpoint_from_u32(0);
            let total_remote = 150_u32;
            let mut peers = BTreeSet::new();
            peers.insert(local_ep);
            for i in 1..=total_remote {
                peers.insert(endpoint_from_u32(i));
            }
            state.cached_authoritative_peers = Some(Arc::new(peers));

            // Inject a gossip hint for peer 140 (well past the first batch of 64).
            let hinted_ep = endpoint_from_u32(140);
            state.peer_hints.entry(hinted_ep).or_default().user_sync = true;

            let mut seen_queued = BTreeSet::new();
            let future_idle = Instant::now() + Duration::from_secs(60);

            // Round 1: hinted peer 140 must be enqueued immediately alongside peers 1..=64.
            assert!(state.collect_sync_peers_with_backoff(local_ep, true));
            assert!(state.sync_state.pending().contains(&hinted_ep));
            assert!(!state.sync_state.pending().contains(&local_ep));
            assert_eq!(
                state.sync_state.pending().len(),
                1 + MAX_ANTI_ENTROPY_QUEUE_BATCH
            );
            assert_eq!(
                state.anti_entropy_cursor,
                Some(endpoint_from_u32(MAX_ANTI_ENTROPY_QUEUE_BATCH as u32))
            );
            while let Some((epoch, ep)) = state.sync_state.begin_next_sync() {
                assert_ne!(ep, local_ep);
                seen_queued.insert(ep);
                state.peer_hints.remove(&ep);
                assert_eq!(
                    state.sync_state.complete_sync(epoch, ep),
                    crate::cursor::SyncCompletion::Completed
                );
                state.peer_idle.insert(ep, (1, future_idle));
            }

            // Round 2: next 64 unhinted peers (65..=128).
            assert!(state.collect_sync_peers_with_backoff(local_ep, true));
            assert_eq!(
                state.sync_state.pending().len(),
                MAX_ANTI_ENTROPY_QUEUE_BATCH
            );
            assert_eq!(
                state.anti_entropy_cursor,
                Some(endpoint_from_u32((MAX_ANTI_ENTROPY_QUEUE_BATCH * 2) as u32))
            );
            while let Some((epoch, ep)) = state.sync_state.begin_next_sync() {
                seen_queued.insert(ep);
                state.peer_hints.remove(&ep);
                assert_eq!(
                    state.sync_state.complete_sync(epoch, ep),
                    crate::cursor::SyncCompletion::Completed
                );
                state.peer_idle.insert(ep, (1, future_idle));
            }

            // Round 3: remaining peers (129..=150 minus already-idle 140 => 21 peers).
            assert!(state.collect_sync_peers_with_backoff(local_ep, true));
            assert_eq!(state.sync_state.pending().len(), 21);
            assert_eq!(
                state.anti_entropy_cursor,
                Some(endpoint_from_u32(total_remote))
            );
            while let Some((epoch, ep)) = state.sync_state.begin_next_sync() {
                seen_queued.insert(ep);
                state.peer_hints.remove(&ep);
                assert_eq!(
                    state.sync_state.complete_sync(epoch, ep),
                    crate::cursor::SyncCompletion::Completed
                );
                state.peer_idle.insert(ep, (1, future_idle));
            }

            // Every single remote peer was scheduled without starvation; local_ep never scheduled.
            assert_eq!(seen_queued.len(), total_remote as usize);
            assert!(!seen_queued.contains(&local_ep));
            for i in 1..=total_remote {
                assert!(seen_queued.contains(&endpoint_from_u32(i)));
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn close_peer_connections_before_epoch_closes_only_older_epochs() {
            let bind = || async {
                let builder = iroh::Endpoint::builder(presets::Minimal)
                    .relay_mode(RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr((Ipv4Addr::LOCALHOST, 0))
                    .unwrap();
                let ep = TransportEndpoint::bind(builder).await.unwrap();
                let addrs: Vec<SocketAddr> = ep.addr().ip_addrs().copied().collect();
                (ep, addrs)
            };

            let dir_a = TempDirGuard::new("epoch-close-a");
            let dir_b = TempDirGuard::new("epoch-close-b");
            let (ep_a, addrs_a) = bind().await;
            let (ep_b, addrs_b) = bind().await;
            let (host_a, _subj_a) = create_test_host(&dir_a, ep_a.id());
            let (host_b, subj_b) = create_test_host(&dir_b, ep_b.id());

            let mut cfg = RuntimeConfig::new(
                IdentityProfileId::from_bytes([0xaa; 32]),
                ProtocolProfileId::from_bytes([0xbb; 32]),
            );
            cfg.poll_interval = Duration::from_secs(60);
            let handle_a = RuntimeHandle::spawn(host_a, ep_a, cfg.clone()).unwrap();
            let handle_b = RuntimeHandle::spawn(host_b, ep_b, cfg).unwrap();

            // Introduce B to A via a space invitation so A recognizes B's device subject.
            let mut entropy = OsEntropy::open().unwrap();
            let mut op_raw = [0_u8; 32];
            entropy.fill_256_bits(&mut op_raw).unwrap();
            let mut space_raw = [0_u8; 32];
            entropy.fill_256_bits(&mut space_raw).unwrap();
            let space = handle_a
                .create_space(
                    OperationId::from_bytes(op_raw),
                    SpaceId::from_bytes(space_raw),
                    EntryName::new("epoch-test").unwrap(),
                )
                .unwrap();
            let inv = handle_a
                .create_space_invitation(
                    space.space,
                    Role::Editor,
                    true,
                    GrantAudience::Targeted(subj_b.user),
                    None,
                )
                .unwrap();
            let _ = handle_b
                .claim_invitation(inv, vec![(handle_a.endpoint_id(), addrs_a)], None)
                .await
                .unwrap();
            handle_a
                .register_peer_addr(handle_b.endpoint_id(), addrs_b)
                .unwrap();

            // Bump A's epoch to 2 so `epoch == 2` is current and cannot be
            // evicted by the background sync loop.
            let cur_epoch = handle_a.inner.state.lock().unwrap().sync_state.bump_epoch();
            assert_eq!(cur_epoch, 2);

            let ep_old = endpoint_from_u32(101);
            let ep_new = endpoint_from_u32(102);

            let (conn_old, watch_old) = sync::connect_device_session_for_test(
                &handle_a.inner,
                cur_epoch,
                handle_b.endpoint_id(),
                subj_b,
            )
            .await
            .unwrap();
            let (conn_new, watch_new) = sync::connect_device_session_for_test(
                &handle_a.inner,
                cur_epoch,
                handle_b.endpoint_id(),
                subj_b,
            )
            .await
            .unwrap();

            let rt_old =
                dial_realtime_connection(&handle_a.inner, 1, subj_b, handle_b.endpoint_id())
                    .await
                    .unwrap();
            let rt_new =
                dial_realtime_connection(&handle_a.inner, 2, subj_b, handle_b.endpoint_id())
                    .await
                    .unwrap();

            {
                let mut conns = handle_a.inner.peer_conns.lock().await;
                conns.clear();
                conns.insert(
                    ep_old,
                    PooledPeerConnection {
                        epoch: 1,
                        peer_subject: subj_b,
                        conn: conn_old,
                        watch_task: watch_old,
                    },
                );
                conns.insert(
                    ep_new,
                    PooledPeerConnection {
                        epoch: 2,
                        peer_subject: subj_b,
                        conn: conn_new,
                        watch_task: watch_new,
                    },
                );
            }
            {
                let mut rt = handle_a.inner.realtime_conns.lock().await;
                rt.clear();
                rt.insert(ep_old, rt_old);
                rt.insert(ep_new, rt_new);
            }

            // While peer_conns lock is contended, try_clear_peer_conns must report false.
            {
                let _hold = handle_a.inner.peer_conns.lock().await;
                assert!(!handle_a.inner.try_clear_peer_conns());
            }

            // Re-insert rt_old & rt_new because try_clear_peer_conns drained uncontended realtime_conns.
            let rt_old =
                dial_realtime_connection(&handle_a.inner, 1, subj_b, handle_b.endpoint_id())
                    .await
                    .unwrap();
            let rt_new =
                dial_realtime_connection(&handle_a.inner, 2, subj_b, handle_b.endpoint_id())
                    .await
                    .unwrap();
            {
                let mut rt = handle_a.inner.realtime_conns.lock().await;
                rt.insert(ep_old, rt_old);
                rt.insert(ep_new, rt_new);
            }

            // Closing connections before epoch 2 must remove epoch 1 and preserve epoch 2.
            handle_a.inner.close_peer_connections_before_epoch(2).await;

            {
                let conns = handle_a.inner.peer_conns.lock().await;
                assert!(!conns.contains_key(&ep_old));
                let kept = conns.get(&ep_new).expect("epoch 2 peer conn preserved");
                assert_eq!(kept.epoch, 2);
                assert!(!kept.conn.is_closed());
            }
            {
                let rt = handle_a.inner.realtime_conns.lock().await;
                assert!(!rt.contains_key(&ep_old));
                let kept = rt.get(&ep_new).expect("epoch 2 realtime conn preserved");
                assert_eq!(kept.epoch, 2);
                assert!(!kept.conn.is_closed());
            }

            assert!(handle_a.inner.try_clear_peer_conns());
            assert!(handle_a.inner.peer_conns.lock().await.is_empty());
            assert!(handle_a.inner.realtime_conns.lock().await.is_empty());

            handle_a.shutdown().await;
            handle_b.shutdown().await;
        }
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
#[path = "actor/web_tests.rs"]
mod web_tests;
