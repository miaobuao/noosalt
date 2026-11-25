use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::poll_fn;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::Future;
use iroh::TransportAddr;
use iroh::address_lookup::memory::MemoryLookup;
use iroh_gossip::Gossip;
use n0_future::task::JoinHandle;
use n0_future::time::Instant;
use peer_transport::{PairingEnrolleeConnection, TransportEndpoint, TransportError};
use peer_workflows::{
    BlindDepotCursorStateV1, ClaimerInvitationPhase, Host, ProductError, ResourceSession,
};
use protocol_crypto::EntropySource;
use protocol_types::blind_mailbox::{PeerCapsV1, StorageClass};
use protocol_types::recovery::CustodyActor;
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, FileImportId, IdentityProfileId, IntentNonce,
    ObjectId, ProtocolProfileId, ResourceId, ResourceKind, ResourceRef, UserId,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository, RepositoryError};
use replica_kernel::{Caller, RuleError, Subject};
use tokio::sync::{Notify, Semaphore, mpsc, watch};

use super::types::{
    BodySyncPolicy, BoundedBodyCache, CachedDomainSyncIndex, DomainAreaSubscription,
    DomainSyncIndexVersion, GcPolicy, MAX_ADDRS_PER_PEER, MAX_ANTI_ENTROPY_QUEUE_BATCH,
    MAX_CACHED_SYNC_INDICES, MAX_UNLISTED_PEER_HINTS, PooledPeerConnection, RuntimeError,
    SyncPolicy, product_to_transport, runtime_to_transport,
};
use crate::cursor::{EventLog, ProductEvent, RuntimeCursor, SyncCoordinatorState};
use crate::entropy::OsEntropy;
use crate::gossip::{OutboundGossipEvent, PeerSyncHints, SyncHintKind};
use crate::sync::{self, DomainSyncProgress};

const MAX_CACHED_PEER_CAPS: usize = 4096;

pub(crate) struct RuntimeState<R: InstallationRepository, O: ObjectRepository> {
    pub host: Option<Host<R, O>>,
    pub entropy: OsEntropy,
    pub events: EventLog,
    pub sync_state: SyncCoordinatorState,
    pub sync_policy: SyncPolicy,
    pub body_sync_policy: BodySyncPolicy,
    pub domain_areas: BTreeMap<AccessDomainId, DomainAreaSubscription>,
    pub domain_sync_index_cache: BTreeMap<(AccessDomainId, UserId), CachedDomainSyncIndex>,
    pub gc_policy: GcPolicy,
    pub peer_addrs: BTreeMap<EndpointId, VecDeque<TransportAddr>>,
    pub peer_backoff: BTreeMap<EndpointId, (u32, Instant)>,
    pub peer_idle: BTreeMap<EndpointId, (u32, Instant)>,
    pub peer_hints: BTreeMap<EndpointId, PeerSyncHints>,
    pub local_storage_class: StorageClass,
    pub peer_caps: BTreeMap<EndpointId, PeerCapsV1>,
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
    pub replicated_resources: BTreeMap<(AccessDomainId, ResourceId), BTreeSet<UserId>>,
    pub identity_profile: IdentityProfileId,
    pub protocol_profile: ProtocolProfileId,
    pub max_frame_bytes: usize,
    pub poll_interval: Duration,
    pub connect_timeout: Duration,
    pub invitation_entrypoint_timeout: Duration,
    pub invitation_retry_base: Duration,
    pub backoff_base: Duration,
    pub realtime_idle_timeout: Duration,
    #[cfg_attr(
        not(target_arch = "wasm32"),
        expect(dead_code, reason = "read only in wasm32 storage fencing paths")
    )]
    pub storage_namespace: Option<String>,
    #[cfg(target_arch = "wasm32")]
    pub storage_generation: Option<local_repository::wasm::NamespaceGeneration>,
    pub blind_cursor_state: BlindDepotCursorStateV1,
    pub blind_cursor_hydrated: bool,
    pub active_streaming_imports: BTreeMap<FileImportId, ResourceRef>,
    pub aborted_streaming_imports: BTreeSet<FileImportId>,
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

    pub(crate) fn local_peer_caps(&self) -> PeerCapsV1 {
        PeerCapsV1 {
            storage_class: self.local_storage_class,
        }
    }

    pub(crate) fn record_peer_caps(&mut self, endpoint: EndpointId, caps: PeerCapsV1) {
        if !self.peer_caps.contains_key(&endpoint) && self.peer_caps.len() >= MAX_CACHED_PEER_CAPS {
            let auth = self.authoritative_peer_endpoints();
            let victim = self
                .peer_caps
                .keys()
                .copied()
                .find(|ep| !auth.contains(ep))
                .or_else(|| self.peer_caps.keys().next().copied());
            if let Some(victim) = victim {
                self.peer_caps.remove(&victim);
            }
        }
        self.peer_caps.insert(endpoint, caps);
    }

    pub(crate) fn mark_peer_not_custodian(&mut self, endpoint: EndpointId) {
        self.record_peer_caps(
            endpoint,
            PeerCapsV1 {
                storage_class: StorageClass::Ephemeral,
            },
        );
    }

    pub(crate) fn record_replicated_resource(
        &mut self,
        domain: AccessDomainId,
        resource: ResourceId,
        user: UserId,
    ) {
        self.replicated_resources
            .entry((domain, resource))
            .or_default()
            .insert(user);
    }

    pub(crate) fn effective_domain_area(&self, domain: AccessDomainId) -> DomainAreaSubscription {
        if let Some(area) = self.domain_areas.get(&domain) {
            return area.clone();
        }
        match self.body_sync_policy {
            BodySyncPolicy::Eager => DomainAreaSubscription::All,
            BodySyncPolicy::OnDemand => DomainAreaSubscription::MetadataOnly,
        }
    }

    pub(crate) fn domain_sync_index_version(
        &self,
        domain: AccessDomainId,
    ) -> Result<DomainSyncIndexVersion, RuntimeError> {
        let session = self.session()?;
        let kernel = session.kernel()?;
        Ok(DomainSyncIndexVersion {
            authority_generation: kernel.authority(domain)?.generation(),
            identities_epoch: kernel.identities_epoch(),
            retained_fact_count: kernel.retained_fact_count(),
            seal_cache_generation: session.seal_cache_generation(),
        })
    }

    pub(crate) fn get_cached_sync_index(
        &self,
        domain: AccessDomainId,
        user: UserId,
        version: DomainSyncIndexVersion,
    ) -> Option<Arc<protocol_types::replication::DomainSyncIndex>> {
        self.domain_sync_index_cache
            .get(&(domain, user))
            .filter(|entry| entry.version == version)
            .map(|entry| Arc::clone(&entry.index))
    }

    pub(crate) fn put_cached_sync_index(
        &mut self,
        domain: AccessDomainId,
        user: UserId,
        version: DomainSyncIndexVersion,
        index: Arc<protocol_types::replication::DomainSyncIndex>,
    ) {
        if self.domain_sync_index_cache.len() >= MAX_CACHED_SYNC_INDICES
            && !self.domain_sync_index_cache.contains_key(&(domain, user))
            && let Some(first_key) = self.domain_sync_index_cache.keys().next().copied()
        {
            self.domain_sync_index_cache.remove(&first_key);
        }
        self.domain_sync_index_cache
            .insert((domain, user), CachedDomainSyncIndex { version, index });
    }

    /// Resolve all file `ResourceId`s in `domain` subscribed by `area`.
    /// Returns `None` for `DomainAreaSubscription::All` (unrestricted).
    pub(crate) fn resolve_area_files(
        host: &mut Host<R, O>,
        domain: AccessDomainId,
        area: &DomainAreaSubscription,
    ) -> Option<BTreeSet<ResourceId>> {
        match area {
            DomainAreaSubscription::All => None,
            DomainAreaSubscription::MetadataOnly => Some(BTreeSet::new()),
            DomainAreaSubscription::Subtrees { directories, files } => {
                let mut resolved_files = files.clone();
                let mut visited_dirs = BTreeSet::new();
                let mut queue: VecDeque<ResourceId> = directories.iter().copied().collect();
                while let Some(dir_id) = queue.pop_front() {
                    if !visited_dirs.insert(dir_id) {
                        continue;
                    }
                    let Ok(listing) = host.list_directory(ResourceRef {
                        domain,
                        resource: dir_id,
                    }) else {
                        continue;
                    };
                    for entry in listing.entries {
                        if entry.is_removed() || entry.target.domain != domain {
                            continue;
                        }
                        match entry.kind {
                            Some(ResourceKind::File | ResourceKind::AppendLog) => {
                                resolved_files.insert(entry.target.resource);
                            }
                            Some(ResourceKind::Directory)
                                if !visited_dirs.contains(&entry.target.resource) =>
                            {
                                queue.push_back(entry.target.resource);
                            }
                            Some(ResourceKind::Directory) | None => {}
                        }
                    }
                }
                Some(resolved_files)
            }
        }
    }

    /// Compute the set of live current-tip file roots to preserve during GC,
    /// honoring per-domain `DomainAreaSubscription` and global `BodySyncPolicy`.
    pub(crate) fn resolve_gc_keep_roots(&mut self) -> Result<BTreeSet<ObjectId>, RuntimeError> {
        let domains = self.session()?.kernel()?.domain_ids();
        let policy = self.body_sync_policy;
        let areas = self.domain_areas.clone();
        let host = self.host.as_mut().ok_or(RuntimeError::NoHost)?;
        let mut keep_roots = BTreeSet::new();
        let mut eager_domains = BTreeSet::new();
        let mut allowed_resources = BTreeSet::new();
        for domain in domains {
            let area = areas.get(&domain).cloned().unwrap_or(match policy {
                BodySyncPolicy::Eager => DomainAreaSubscription::All,
                BodySyncPolicy::OnDemand => DomainAreaSubscription::MetadataOnly,
            });
            match Self::resolve_area_files(host, domain, &area) {
                None => {
                    eager_domains.insert(domain);
                }
                Some(files) => {
                    for res in files {
                        allowed_resources.insert((domain, res));
                    }
                }
            }
        }
        if !eager_domains.is_empty() {
            keep_roots.extend(host.live_current_file_roots(Some(&eager_domains), None)?);
        }
        if !allowed_resources.is_empty() {
            keep_roots.extend(host.live_current_file_roots(None, Some(&allowed_resources))?);
        }
        Ok(keep_roots)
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
            let addrs: Vec<TransportAddr> = deque.iter().rev().cloned().collect();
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

    pub(crate) fn record_peer_addr_if_new(&mut self, endpoint: EndpointId, addr: TransportAddr) {
        self.insert_peer_addr(endpoint, addr);
    }

    pub(crate) fn hydrate_blind_cursor_state(&mut self) {
        if self.blind_cursor_hydrated {
            return;
        }
        let Some(host) = self.host.as_mut() else {
            return;
        };
        if host.caller().is_err() {
            return;
        }
        if let Ok(state) = host.load_blind_depot_cursor_state() {
            self.blind_cursor_state = state;
            self.blind_cursor_hydrated = true;
        }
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

type PeerIncomingCancelMap = BTreeMap<EndpointId, (Subject, u64, watch::Sender<bool>)>;

pub(crate) struct RuntimeInner<R: InstallationRepository, O: ObjectRepository> {
    pub state: Mutex<RuntimeState<R, O>>,
    pub endpoint: TransportEndpoint,
    pub gossip: Gossip,
    pub gossip_tx: mpsc::UnboundedSender<OutboundGossipEvent>,
    pub event_notify: Notify,
    pub work_notify: Notify,
    pub shutdown_tx: watch::Sender<bool>,
    pub handshake_permits: Arc<Semaphore>,
    pub peer_incoming_permits: Arc<Semaphore>,
    pub peer_incoming_cancels: Mutex<PeerIncomingCancelMap>,
    pub peer_conns: Mutex<BTreeMap<EndpointId, Arc<PooledPeerConnection>>>,
    pub peer_dial_locks: Mutex<BTreeMap<EndpointId, Weak<tokio::sync::Mutex<()>>>>,
    pub gossip_topic_neighbors: Mutex<BTreeMap<AccessDomainId, BTreeSet<EndpointId>>>,
    pub depot_hint_in_flight: Mutex<BTreeMap<(EndpointId, AccessDomainId), bool>>,
    pub blind_mailbox: tokio::sync::Mutex<crate::blind_mailbox::BlindMailboxStore>,
    pub blind_outbox_flush_lock: tokio::sync::Mutex<()>,
    pub enrollee_conn:
        tokio::sync::Mutex<Option<(EndpointId, PairingEnrolleeConnection, JoinHandle<()>)>>,
}

impl<R: InstallationRepository, O: ObjectRepository> RuntimeInner<R, O> {
    pub(crate) fn peer_dial_lock(&self, peer_ep: EndpointId) -> Arc<tokio::sync::Mutex<()>> {
        match self.peer_dial_locks.lock() {
            Ok(mut map) => {
                if let Some(existing) = map.get(&peer_ep).and_then(Weak::upgrade) {
                    return existing;
                }
                if map.len() >= 256 {
                    map.retain(|_, weak| weak.strong_count() > 0);
                }
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(peer_ep, Arc::downgrade(&lock));
                lock
            }
            Err(_) => Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub(crate) fn connect_timeout(&self) -> Duration {
        self.state
            .lock()
            .map(|s| s.connect_timeout)
            .unwrap_or(super::types::DEFAULT_CONNECT_TIMEOUT)
    }

    pub(crate) fn invitation_entrypoint_timeout(&self) -> Duration {
        self.state
            .lock()
            .map(|s| s.invitation_entrypoint_timeout)
            .unwrap_or(super::types::DEFAULT_INVITATION_ENTRYPOINT_TIMEOUT)
    }

    pub(crate) fn invitation_retry_base(&self) -> Duration {
        self.state
            .lock()
            .map(|s| s.invitation_retry_base)
            .unwrap_or(super::types::DEFAULT_INVITATION_RETRY_BASE)
    }

    pub(crate) fn backoff_base(&self) -> Duration {
        self.state
            .lock()
            .map(|s| s.backoff_base)
            .unwrap_or(super::types::DEFAULT_BACKOFF_BASE)
    }

    pub(crate) fn realtime_idle_timeout(&self) -> Duration {
        self.state
            .lock()
            .map(|s| s.realtime_idle_timeout)
            .unwrap_or(super::types::DEFAULT_REALTIME_IDLE_TIMEOUT)
    }

    pub(crate) fn gossip_neighbor_count(&self, domain: AccessDomainId) -> usize {
        self.gossip_topic_neighbors
            .lock()
            .ok()
            .and_then(|map| map.get(&domain).map(BTreeSet::len))
            .unwrap_or(0)
    }

    pub(crate) fn set_gossip_neighbor(&self, domain: AccessDomainId, peer: EndpointId, up: bool) {
        if let Ok(mut map) = self.gossip_topic_neighbors.lock() {
            if up {
                map.entry(domain).or_default().insert(peer);
            } else if let Some(set) = map.get_mut(&domain) {
                set.remove(&peer);
                if set.is_empty() {
                    map.remove(&domain);
                }
            }
        }
    }

    pub(crate) fn clear_gossip_domain_neighbors(&self, domain: AccessDomainId) {
        if let Ok(mut map) = self.gossip_topic_neighbors.lock() {
            map.remove(&domain);
        }
    }

    pub(crate) fn clear_all_gossip_neighbors(&self) {
        if let Ok(mut map) = self.gossip_topic_neighbors.lock() {
            map.clear();
        }
    }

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

    pub(super) fn with_committed_state_now<T>(
        &self,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        self.with_state(|state| {
            state.ensure_committed_now()?;
            f(state)
        })
    }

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
            let Some(func) = f.take() else {
                return Poll::Ready(Err(RuntimeError::Shutdown));
            };
            Poll::Ready(func(state))
        })
        .await
    }

    pub(crate) async fn with_durable_transition<T>(
        &self,
        f: impl FnOnce(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
    ) -> Result<Result<T, RuntimeError>, RuntimeError> {
        let outcome = self.with_committed_state(|state| Ok(f(state))).await?;
        self.with_committed_state(|_| Ok(())).await?;
        Ok(outcome)
    }

    pub(super) async fn with_committed_session<T>(
        &self,
        f: impl FnOnce(&ResourceSession<R>) -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        self.with_committed_state(|state| Ok(f(state.session()?)?))
            .await
            .map_err(runtime_to_transport)
    }

    pub(super) async fn with_committed_session_and_objects<T>(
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

    pub(super) async fn send_committed_session<T>(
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

    pub(super) async fn send_committed_session_and_objects<T>(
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

    pub(crate) fn current_epoch(&self) -> u64 {
        self.state
            .lock()
            .map(|guard| guard.sync_state.epoch())
            .unwrap_or(0)
    }

    pub(crate) fn is_current_epoch(&self, epoch: u64) -> bool {
        self.state
            .lock()
            .map(|guard| {
                guard.ensure_available().is_ok() && guard.sync_state.is_current_epoch(epoch)
            })
            .unwrap_or(false)
    }

    #[cfg_attr(
        not(target_arch = "wasm32"),
        expect(dead_code, reason = "used only in wasm32 storage fencing paths")
    )]
    pub(crate) fn storage_namespace(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.storage_namespace.clone())
    }

    pub(crate) fn update_state_if_active(&self, f: impl FnOnce(&mut RuntimeState<R, O>)) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "background state updates are intentionally skipped once the runtime is shut down or faulted"
        )]
        let _ = self.with_state(|state| {
            f(state);
            Ok(())
        });
    }

    pub(crate) fn notify_sync_work(&self) {
        let local_ep = self.endpoint.id();
        self.update_state_if_active(|state| {
            state.peer_idle.clear();
            if state.host.as_ref().is_some_and(|h| h.caller().is_ok()) {
                state.collect_sync_peers_with_backoff(local_ep, true);
            }
        });
        self.work_notify.notify_one();
    }

    pub(crate) fn update_domain_sync_progress(
        &self,
        progress: DomainSyncProgress,
        force_emit: bool,
    ) {
        self.update_state_if_active(|state| {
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
        });
    }

    pub(crate) fn clear_domain_sync_progress(&self, domain: AccessDomainId) {
        self.update_state_if_active(|state| {
            let had = state.domain_sync_progress.remove(&domain).is_some();
            state.last_progress_emit.remove(&domain);
            if had {
                state.emit(ProductEvent::DomainSyncProgress { domain });
            }
        });
    }

    fn send_gossip(&self, event: OutboundGossipEvent) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "gossip worker receiver is dropped only during runtime shutdown"
        )]
        let _ = self.gossip_tx.send(event);
    }

    pub(crate) fn notify_domain_gossip(&self, domain: AccessDomainId, hint: SyncHintKind) {
        self.send_gossip(OutboundGossipEvent::DomainHint { domain, hint });
    }

    pub(crate) fn notify_depot_hint(
        &self,
        parent_domain: AccessDomainId,
        custodian_endpoint: EndpointId,
        boot_epoch: u64,
        depot_seq: u64,
        storage_class: StorageClass,
    ) {
        self.send_gossip(OutboundGossipEvent::DepotHint {
            parent_domain,
            custodian_endpoint,
            boot_epoch,
            depot_seq,
            storage_class,
        });
    }

    pub(crate) async fn publish_blind_broadcast(
        &self,
        topic_domain: AccessDomainId,
        envelope: protocol_types::blind_mailbox::BlindEnvelopeV1,
    ) -> usize {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.send_gossip(OutboundGossipEvent::BlindBroadcast(Box::new(
            crate::gossip::OutboundBlindBroadcast {
                topic_domain,
                envelope,
                reply,
            },
        )));
        rx.await.unwrap_or(0)
    }

    pub(crate) async fn broadcast_domain_realtime_gossip(
        &self,
        domain: AccessDomainId,
        sender_subject: Subject,
        envelope: crdt_doc::RealtimeEnvelope,
        signature: protocol_types::Ed25519Signature,
    ) -> usize {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.send_gossip(OutboundGossipEvent::DomainRealtime(Box::new(
            crate::gossip::OutboundDomainRealtime {
                domain,
                sender_subject,
                envelope,
                signature,
                reply,
            },
        )));
        rx.await.unwrap_or(0)
    }

    pub(crate) fn notify_user_gossip(&self) {
        self.send_gossip(OutboundGossipEvent::UserHint);
    }

    pub(crate) fn reconcile_gossip_topics(&self) {
        self.send_gossip(OutboundGossipEvent::ReconcileTopics);
    }

    pub(crate) fn reset_gossip_topics(&self) {
        self.send_gossip(OutboundGossipEvent::ResetAllTopics);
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
                    .map(|s| s.iter().rev().cloned().collect())
            })
            .unwrap_or_default()
    }

    pub(crate) fn lock_peer_conns(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<EndpointId, Arc<PooledPeerConnection>>> {
        match self.peer_conns.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(crate) fn lock_peer_incoming_cancels(
        &self,
    ) -> std::sync::MutexGuard<'_, PeerIncomingCancelMap> {
        match self.peer_incoming_cancels.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(crate) fn drain_and_cancel_peer_connections(&self) -> Vec<Arc<PooledPeerConnection>> {
        let drained = {
            let mut guard = self.lock_peer_conns();
            std::mem::take(&mut *guard)
        };
        let drained_in = {
            let mut guard = self.lock_peer_incoming_cancels();
            std::mem::take(&mut *guard)
        };
        for conn in drained.values() {
            conn.signal_cancel();
        }
        for (_, (_, _, tx)) in drained_in {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "inbound PeerLink loop may have already exited"
            )]
            let _ = tx.send(true);
        }
        drained.into_values().collect()
    }

    pub(crate) async fn close_all_peer_connections(&self) {
        let drained = self.drain_and_cancel_peer_connections();
        for conn in drained {
            conn.close().await;
        }
    }

    pub(crate) async fn close_peer_connections_before_epoch(&self, min_epoch: u64) {
        let stale: Vec<_> = {
            let mut guard = self.lock_peer_conns();
            let keys: Vec<_> = guard
                .iter()
                .filter(|(_, pooled)| pooled.epoch < min_epoch)
                .map(|(ep, _)| *ep)
                .collect();
            keys.into_iter()
                .filter_map(|ep| guard.remove(&ep))
                .collect()
        };
        let stale_in: Vec<_> = {
            let mut guard = self.lock_peer_incoming_cancels();
            let keys: Vec<_> = guard
                .iter()
                .filter(|(_, (_, epoch, _))| *epoch < min_epoch)
                .map(|(ep, _)| *ep)
                .collect();
            keys.into_iter()
                .filter_map(|ep| guard.remove(&ep))
                .collect()
        };
        for conn in &stale {
            conn.signal_cancel();
        }
        for (_, _, tx) in stale_in {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "inbound PeerLink loop may have already exited"
            )]
            let _ = tx.send(true);
        }
        for conn in stale {
            conn.close().await;
        }
    }

    pub(crate) fn try_clear_peer_conns(&self) -> bool {
        let mut cleared_all = true;
        if let Ok(mut guard) = self.peer_conns.try_lock() {
            let drained = std::mem::take(&mut *guard);
            drop(guard);
            for (_, conn) in drained {
                conn.try_close_or_spawn();
            }
        } else {
            cleared_all = false;
        }
        if let Ok(mut guard) = self.peer_incoming_cancels.try_lock() {
            let drained = std::mem::take(&mut *guard);
            drop(guard);
            for (_, (_, _, tx)) in drained {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "inbound PeerLink loop may have already exited"
                )]
                let _ = tx.send(true);
            }
        } else {
            cleared_all = false;
        }
        cleared_all
    }

    pub(crate) fn is_peer_domain_authorized(
        &self,
        domain: AccessDomainId,
        peer_subject: Subject,
    ) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let Ok(host) = guard.host() else {
            return false;
        };
        let Ok(caller) = host.caller() else {
            return false;
        };
        let Ok(session) = host.host().session() else {
            return false;
        };
        let Ok(kernel) = session.kernel() else {
            return false;
        };
        let Ok(local) = kernel.caller_subject(caller) else {
            return false;
        };
        let Ok(auth) = kernel.authority(domain) else {
            return false;
        };
        kernel
            .identity(peer_subject.user)
            .and_then(|id| id.current_device(peer_subject.device))
            .is_ok()
            && auth.can_read_content(local.user).is_ok()
            && auth.can_read_content(peer_subject.user).is_ok()
    }

    pub(crate) fn evict_unauthorized_peers(&self, domain: AccessDomainId) {
        let candidates: Vec<(EndpointId, Subject)> = {
            let guard = self.lock_peer_conns();
            guard
                .iter()
                .map(|(ep, pooled)| (*ep, pooled.peer_subject))
                .collect()
        };
        let evict_eps: Vec<EndpointId> = candidates
            .into_iter()
            .filter_map(|(ep, peer_subject)| {
                (!self.is_peer_domain_authorized(domain, peer_subject)).then_some(ep)
            })
            .collect();
        if !evict_eps.is_empty() {
            let removed: Vec<_> = {
                let mut guard = self.lock_peer_conns();
                evict_eps
                    .into_iter()
                    .filter_map(|ep| guard.remove(&ep))
                    .collect()
            };
            for conn in removed {
                conn.try_close_or_spawn();
            }
        }

        let inbound_candidates: Vec<(EndpointId, Subject, watch::Sender<bool>)> = {
            let guard = self.lock_peer_incoming_cancels();
            guard
                .iter()
                .map(|(ep, (peer_subject, _, tx))| (*ep, *peer_subject, tx.clone()))
                .collect()
        };
        for (_ep, peer_subject, tx) in inbound_candidates {
            if !self.is_peer_domain_authorized(domain, peer_subject) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "inbound PeerLink loop may have already exited"
                )]
                let _ = tx.send(true);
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "background tasks may already have exited and dropped their shutdown watch receivers"
        )]
        let _ = self.shutdown_tx.send(true);
        self.work_notify.notify_waiters();
        self.event_notify.notify_waiters();
        for conn in self.drain_and_cancel_peer_connections() {
            conn.try_close_or_spawn();
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "gossip shutdown during storage fault teardown is best-effort"
        )]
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

pub(crate) async fn wait_for_watch_flag(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

pub(crate) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    wait_for_watch_flag(rx).await;
}

pub(super) async fn with_session_caller_entropy<
    R: InstallationRepository,
    O: ObjectRepository,
    T,
>(
    inner: &RuntimeInner<R, O>,
    f: impl FnOnce(&mut ResourceSession<R>, &Caller, &mut OsEntropy) -> Result<T, TransportError>,
) -> Result<T, TransportError> {
    inner
        .with_durable_transition(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let out = host
                .with_session_and_objects(|session, _, caller| Ok(f(session, caller, entropy)))?;
            Ok(out?)
        })
        .await
        .map_err(runtime_to_transport)?
        .map_err(runtime_to_transport)
}
