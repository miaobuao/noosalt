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
use n0_future::task::{AbortOnDropHandle, JoinHandle, spawn};
use n0_future::time::{Instant, sleep};
use peer_transport::{
    BodyPreparation, DeviceConnection, PairingEnrolleeConnection, PairingPollResponder,
    ReplicaIncoming, TransportConnection, TransportEndpoint, TransportError, TransportIncoming,
    TransportProtocol,
};
use peer_workflows::product::{
    DirectoryListing, DomainSummary, FileHistoryListing, FileReadResult, FileSaveReceipt,
    SpaceSummary,
};
use peer_workflows::{
    ApproverPairingStatus, ClaimerInvitationStatus, CustodyReceiptSigner, EnrolleePairingPhase,
    EnrolleePairingStatus, FileProtectionStatus, Host, HostError, HostLockState, HostStatus,
    IntentError, KeyHostError, KeyHostInteraction, LocalCustodySpec, LocalCustodyStatus,
    OutboxStatus, PendingCustodyTask, ProductError, RecoveryMaterialHost, RecoverySetupRequest,
    RecoveryTargetSpec, RecoveryTargetStatus, ResourceSession, StoreKeyHost,
};
use protocol_crypto::{CustodianSigningKey, DeviceSigningKey, EntropySource};
#[cfg(target_arch = "wasm32")]
use protocol_types::ObjectId;
use protocol_types::recovery::CustodyActor;
use protocol_types::{
    AccessDomainId, BackupId, DomainControlId, EndpointId, EntryId, EntryName, FactId,
    FileImportId, FileVersionId, IdentityProfileId, IntentNonce, LocalStoreId, OperationId,
    PairingCeremonyId, ProtocolProfileId, RecoveryTargetId, ResourceId, ResourceRef, SpaceId,
    UserId,
};
use replica_kernel::authority::Role;
use replica_kernel::replication::{
    DomainInvitationV1, InvitationClaimResponse, PairingOfferV1, PairingPollResponse,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository, RepositoryError};
use replica_kernel::{Caller, RuleError, Subject};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};

use crate::cursor::{
    EventLog, ObservationBatch, ObserveScope, ProductEvent, RuntimeCursor, SyncCoordinatorState,
};
use crate::entropy::OsEntropy;
use crate::sync;

const DEFAULT_EVENT_LOG_CAPACITY: usize = 4096;
const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_HANDSHAKES: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ADDRS_PER_PEER: usize = 16;
const MAX_UNLISTED_PEER_HINTS: usize = 256;
pub(crate) const IDLE_BACKOFF_MAX: Duration = Duration::from_secs(300);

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
    pub verified_complete_bodies: BTreeSet<(AccessDomainId, ResourceId, FactId)>,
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

    pub fn host_mut(&mut self) -> Result<&mut Host<R, O>, RuntimeError> {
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

    pub(crate) fn authoritative_peer_endpoints(&mut self) -> BTreeSet<EndpointId> {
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
        let mut peers = self.authoritative_peer_endpoints();
        peers.remove(&local_endpoint);
        self.peer_backoff.retain(|ep, _| peers.contains(ep));
        self.peer_idle.retain(|ep, _| peers.contains(ep));
        let now = respect_backoff.then(Instant::now);
        let mut requested = false;
        for ep in peers {
            if let Some(now) = now
                && (self
                    .peer_backoff
                    .get(&ep)
                    .is_some_and(|(_, retry_at)| *retry_at > now)
                    || self
                        .peer_idle
                        .get(&ep)
                        .is_some_and(|(_, retry_at)| *retry_at > now))
            {
                continue;
            }
            if !respect_backoff {
                self.peer_backoff.remove(&ep);
                self.peer_idle.remove(&ep);
            }
            if self.sync_state.request_sync(ep) {
                requested = true;
            }
        }
        requested
    }
}

pub(crate) struct RuntimeInner<R: InstallationRepository, O: ObjectRepository> {
    pub state: Mutex<RuntimeState<R, O>>,
    pub endpoint: TransportEndpoint,
    pub event_notify: Notify,
    pub work_notify: Notify,
    pub shutdown_tx: watch::Sender<bool>,
    pub handshake_permits: Arc<Semaphore>,
    pub peer_conns: tokio::sync::Mutex<BTreeMap<EndpointId, PooledPeerConnection>>,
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
        self.committed_poll(|state, cx| {
            if epoch.is_some_and(|epoch| !state.sync_state.is_current_epoch(epoch)) {
                return Poll::Ready(Err(RuntimeError::Rule(RuleError::StaleGeneration)));
            }
            future.as_mut().poll(cx).map_err(RuntimeError::Transport)
        })
        .await
        .map_err(runtime_to_transport)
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
    }

    pub(crate) fn try_clear_peer_conns(&self) {
        if let Ok(mut guard) = self.peer_conns.try_lock() {
            let drained = std::mem::take(&mut *guard);
            drop(guard);
            for (_, conn) in drained {
                conn.close();
            }
        }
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
        self.endpoint.close().await;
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
                verified_complete_bodies: BTreeSet::new(),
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
            event_notify: Notify::new(),
            work_notify: Notify::new(),
            shutdown_tx,
            handshake_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            peer_conns: tokio::sync::Mutex::new(BTreeMap::new()),
            enrollee_conn: tokio::sync::Mutex::new(None),
        });

        let accept_task = spawn(run_accept_loop(Arc::clone(&inner)));
        let sync_task = spawn(sync::run_sync_loop(Arc::clone(&inner)));
        #[cfg_attr(not(target_arch = "wasm32"), expect(unused_mut))]
        let mut tasks = vec![accept_task, sync_task];
        #[cfg(target_arch = "wasm32")]
        if let Some((namespace, generation)) = inner.storage_namespace().zip(storage_generation) {
            tasks.push(spawn(watch_storage_failure(
                Arc::clone(&inner),
                namespace,
                generation,
            )));
        }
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
            if state.host.as_ref().is_some_and(|h| h.caller().is_ok()) {
                state.collect_sync_peers(local);
            }
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub fn sync_now(&self) -> Result<(), RuntimeError> {
        let local = self.endpoint_id();
        self.inner.with_state(|state| {
            state.peer_backoff.clear();
            state.peer_idle.clear();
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
        self.inner.with_committed_state_now(|state| {
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            f(host, entropy)
        })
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
            state.collect_sync_peers(local_ep);
            Ok(authed)
        });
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
            state.collect_sync_peers(local_ep);
            Ok((store, subject))
        })?;
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn lock(&self) -> Result<HostLockState, RuntimeError> {
        let out = self.inner.with_state(|state| {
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
            sync_state.bump_epoch();
            events.append(ProductEvent::HostChanged {
                lock_state,
                subject: None,
            });
            Ok(lock_state)
        })?;
        self.inner.try_clear_peer_conns();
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
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn list_spaces(&self) -> Result<Vec<SpaceSummary>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_spaces()?))
    }

    pub async fn list_spaces_committed(&self) -> Result<Vec<SpaceSummary>, RuntimeError> {
        self.inner
            .with_committed_state(|state| Ok(state.host_mut()?.list_spaces()?))
            .await
    }

    pub fn create_domain(
        &self,
        operation: OperationId,
        domain: AccessDomainId,
    ) -> Result<DomainSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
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
        self.inner.notify_sync_work();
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
            .with_committed_state(|state| Ok(state.host_mut()?.domain_summary(domain)?))
            .await
    }

    pub fn create_directory(
        &self,
        operation: OperationId,
        directory: ResourceRef,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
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
        self.inner.notify_sync_work();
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
        self.inner.notify_sync_work();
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
            .with_committed_state(|state| Ok(state.host_mut()?.list_directory(directory)?))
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
        self.inner.notify_sync_work();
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
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn remove_directory_entry(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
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
        self.inner.notify_sync_work();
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
        self.inner.notify_sync_work();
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
        self.inner.notify_sync_work();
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
        self.inner.notify_sync_work();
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
        self.inner.notify_sync_work();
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
        self.inner.notify_sync_work();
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
            .with_committed_state(|state| Ok(state.host_mut()?.list_file_tips(target)?))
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

        let mut sent = 0_usize;
        for (peer_subject, peer_ep) in peers {
            if send_realtime_to_peer(&self.inner, peer_subject, peer_ep, &envelope)
                .await
                .is_ok()
            {
                sent += 1;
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
        self.inner.with_committed_state(|_| Ok(())).await?;
        with_web_object_prefetch(&self.inner, |state| {
            Ok(state.host_mut()?.read_file(target)?)
        })
        .await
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
        self.inner.with_committed_state(|_| Ok(())).await?;
        with_web_object_prefetch(&self.inner, |state| {
            Ok(state.host_mut()?.read_file_version(target, version)?)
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
            .with_committed_state(|state| Ok(state.host_mut()?.list_file_history(target)?))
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
                state.collect_sync_peers(local_ep);
            }
            Ok(status)
        });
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
            .with_committed_state(|state| Ok(state.host_mut()?.approver_pairings()?))
            .await
    }

    pub fn approve_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, RuntimeError> {
        let local_ep = self.endpoint_id();
        let status = self.inner.with_state(|state| {
            let nonce = state.next_nonce()?;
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
        self.inner.work_notify.notify_one();
        Ok(status)
    }

    pub fn reject_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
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
        expected_user: Option<UserId>,
    ) -> Result<DomainInvitationV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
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
                expected_user,
                local_ep,
                entropy,
            )?;
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv.invitation,
                domain: inv.domain,
                space: inv.space,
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
        expected_user: Option<UserId>,
    ) -> Result<DomainInvitationV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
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
                expected_user,
                local_ep,
                entropy,
            )?;
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv.invitation,
                domain: inv.domain,
                space: inv.space,
            });
            Ok(inv)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn approve_recovery_target(
        &self,
        id: RecoveryTargetId,
        spec: RecoveryTargetSpec,
    ) -> Result<RecoveryTargetStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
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
        inviter_addrs: Vec<SocketAddr>,
    ) -> Result<ClaimerInvitationStatus, RuntimeError> {
        self.claim_invitation_transport(
            invitation,
            inviter_addrs.into_iter().map(TransportAddr::Ip).collect(),
        )
        .await
    }

    pub async fn claim_invitation_transport(
        &self,
        invitation: DomainInvitationV1,
        inviter_addrs: Vec<TransportAddr>,
    ) -> Result<ClaimerInvitationStatus, RuntimeError> {
        let inviter_ep = invitation.inviter_endpoint;
        let inv_id = invitation.invitation;
        let domain = invitation.domain;
        let domain_genesis = invitation.domain_genesis;
        let space = invitation.space;
        let local_ep = self.endpoint_id();

        self.inner.with_state(|state| {
            for addr in inviter_addrs {
                state.record_peer_addr_if_new(inviter_ep, addr);
            }
            let identity_profile = state.identity_profile;
            let RuntimeState {
                host,
                entropy,
                events,
                domain_anchors,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let status = host.import_invitation(&invitation, identity_profile, entropy)?;
            domain_anchors.insert(domain, domain_genesis);
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv_id,
                domain,
                space,
            });
            Ok::<_, RuntimeError>(status)
        })?;

        let addr = sync::peer_addr_for(&self.inner, inviter_ep)?;
        let (transport, watcher) = self.inner.endpoint.connect_invitation(addr).await?;
        let watch_task = AbortOnDropHandle::new(spawn(watcher));

        let claim_res = async {
            let init = self.inner.with_state(|state| {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut res = None;
                host.with_session_and_objects(|session, _, caller| {
                    res = Some(
                        transport
                            .begin_invitation_claim(session, caller, inv_id, entropy)
                            .map_err(|err| match err {
                                TransportError::Rule(r) => ProductError::Rule(r),
                                TransportError::Service(i) => ProductError::Intent(i),
                                _ => ProductError::InvalidInput,
                            }),
                    );
                    Ok(())
                })?;
                match res {
                    Some(Ok(init)) => Ok(init),
                    Some(Err(err)) => Err(RuntimeError::Product(err)),
                    None => Err(RuntimeError::Shutdown),
                }
            })?;
            let challenged = init.exchange_hello().await?;
            let proving = self
                .inner
                .with_state(|state| {
                    let host = state.host_mut()?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        out = Some(challenged.prove(session, caller));
                        Ok(())
                    })?;
                    out.transpose().map_err(Into::into)
                })?
                .ok_or(RuntimeError::Shutdown)?;
            let max_frame = self
                .inner
                .state
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)?
                .max_frame_bytes;
            let _ = max_frame;
            let claimed = proving.exchange_claim().await?;
            self.inner.with_state(|state| {
                let (response, admitted) = {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        out = Some(claimed.finish(session, caller, entropy));
                        Ok(())
                    })?;
                    let (response, conn) = out.ok_or(RuntimeError::Shutdown)??;
                    drop(conn);
                    let admitted = matches!(response, InvitationClaimResponse::Admitted { .. });
                    (response, admitted)
                };
                if admitted {
                    state.collect_sync_peers(local_ep);
                }
                state.emit(ProductEvent::InvitationUpdated {
                    invitation: inv_id,
                    domain,
                    space,
                });
                Ok::<_, RuntimeError>(response)
            })
        }
        .await;

        let _ = watch_task.await;
        claim_res?;
        self.inner.work_notify.notify_one();
        self.inner
            .with_state(|state| Ok(state.host_mut()?.claimer_invitation_status(inv_id)?))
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
        }
    }
}

impl<R: InstallationRepository, O: ObjectRepository> RuntimeState<R, O> {
    pub(crate) fn record_peer_addr_if_new(&mut self, endpoint: EndpointId, addr: TransportAddr) {
        self.insert_peer_addr(endpoint, addr);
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

pub(crate) async fn with_web_object_prefetch<R, O, T, F>(
    inner: &RuntimeInner<R, O>,
    mut op: F,
) -> Result<T, RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    F: FnMut(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        inner.with_state(|state| op(state))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let ns = inner.storage_namespace();
        loop {
            inner.with_committed_state(|_| Ok(())).await?;
            if let Some(ns) = ns.as_deref() {
                local_repository::wasm::clear_cache_misses(ns);
            }
            match inner.with_state(|state| op(state)) {
                Ok(v) => return Ok(v),
                Err(err) => {
                    if let Some(ns) = ns.as_deref() {
                        let misses = local_repository::wasm::take_cache_misses(ns);
                        if !misses.is_empty() {
                            local_repository::wasm::prefetch_objects(ns, &misses).await?;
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
        res = incoming.finish() => res,
    };
    let Ok((transport, watcher)) = finish_res else {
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
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| TransportError::WrongProtocol)?
        .max_frame_bytes;
    let res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(None),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let responder = transport.accept_invitation_claim()?;
            let hello = responder.receive_hello().await?;
            let challenging = with_session_caller_entropy(inner, |session, caller, entropy| {
                hello.challenge(session, caller, None, entropy)
            })
            .await?;
            let verifying = inner
                .committed_transport(None, challenging.exchange_challenge(max_frame))
                .await?;
            let responding = inner
                .with_durable_transition(|state| {
                    let profile = state.identity_profile;
                    let nonce = state.next_nonce().map_err(|_| RuntimeError::NoHost)?;
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        out = Some(verifying.verify_and_admit(session, caller, profile, nonce, entropy));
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

async fn send_realtime_to_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    peer_ep: EndpointId,
    envelope: &crdt_doc::RealtimeEnvelope,
) -> Result<(), RuntimeError> {
    let addr = sync::peer_addr_for(inner, peer_ep)?;
    let mut shutdown_rx = inner.subscribe_shutdown();
    let (transport, watcher) = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
        res = inner.endpoint.connect_realtime_crdt(addr) => res?,
    };
    let _watch_task = AbortOnDropHandle::new(spawn(watcher));
    let handshake = inner
        .with_committed_state(|state| {
            let profile = state.protocol_profile;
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
    let device_conn = inner
        .with_committed_session(|session| {
            proof
                .finish(session.kernel()?)
                .map_err(TransportError::from)
        })
        .await?;
    crdt_doc::send_realtime_envelope(&device_conn, envelope).await?;
    Ok(())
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
            let pinned_ids = prefetch_and_pin_version_objects(inner, scope.target, scope.version)
                .await
                .map_err(runtime_to_transport)?;
            let res = async {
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
                        .send_committed_session_and_objects(|s, obj, cx| {
                            reply.poll_send(s, obj, cx)
                        })
                        .await?;
                }
                Ok::<(), TransportError>(())
            }
            .await;
            #[cfg(target_arch = "wasm32")]
            if let Some(ns) = inner.storage_namespace()
                && !pinned_ids.is_empty()
            {
                let _ = local_repository::wasm::unpin_objects(&ns, &pinned_ids);
            }
            res?;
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
                            }
                        }
                        replica_kernel::replication::ManagementSubmitResponse::AcceptedUser(_) => {
                            let host = state.host()?;
                            state.emit(ProductEvent::HostChanged {
                                lock_state: host.lock_state(),
                                subject: host.status().subject,
                            });
                        }
                        _ => {}
                    }
                    state.collect_sync_peers(inner.endpoint.id());
                    Ok(())
                })
                .map_err(runtime_to_transport)?;
            inner.committed_transport(None, fut).await?;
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
) -> Result<Vec<ObjectId>, RuntimeError> {
    let Some(ns) = inner.storage_namespace() else {
        return Ok(Vec::new());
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
        return Ok(Vec::new());
    };
    let mut all_pinned = Vec::new();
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
        all_pinned.extend(batch.iter().copied());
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
    Ok(all_pinned)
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

#[allow(dead_code)]
fn _assert_host_error_variant(_: HostError) {}

#[cfg(all(test, target_arch = "wasm32"))]
#[path = "actor/web_tests.rs"]
mod web_tests;
