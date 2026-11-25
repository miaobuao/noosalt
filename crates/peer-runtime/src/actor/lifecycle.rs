use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use iroh::TransportAddr;
use iroh::address_lookup::memory::MemoryLookup;
use iroh_gossip::Gossip;
use n0_future::task::spawn;
use peer_transport::TransportEndpoint;
use peer_workflows::{
    DeviceSummary, Host, HostLockState, HostStatus, KeyHostInteraction, OutboxExecution,
    OutboxStatus, ProductError, RecoveryMaterialHost, RecoverySetupRequest, StoreKeyHost,
};
use protocol_types::{
    AccessDomainId, DeviceId, DomainControlId, EndpointId, EntryName, LocalStoreId, OperationId,
    UserControlId,
};
use replica_kernel::Subject;
use replica_kernel::repository::{InstallationRepository, ObjectRepository, RepositoryError};
use tokio::sync::{Notify, Semaphore, mpsc, watch};

use super::RuntimeHandle;
use super::incoming::run_accept_loop;
use super::state::{RuntimeInner, RuntimeState, wait_for_shutdown};
use super::types::{
    BodySyncPolicy, BoundedBodyCache, DomainAreaSubscription, GcPolicy, MAX_ACTIVE_PEER_CONNS,
    MAX_CONCURRENT_HANDSHAKES, RuntimeConfig, RuntimeError, SyncPolicy, current_unix_secs,
};
#[cfg(target_arch = "wasm32")]
use super::web_storage::watch_storage_failure;
use crate::blind_mailbox::BlindMailboxStore;
use crate::cursor::{
    EventLog, ObservationBatch, ObserveScope, ProductEvent, RuntimeCursor, SyncCoordinatorState,
};
use crate::entropy::OsEntropy;
use crate::gossip::{self, SyncHintKind};
use crate::sync::{self, DomainSyncProgress};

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
        let local_storage_class = config.blind_mailbox.local_storage_class();
        let blind_mailbox = tokio::sync::Mutex::new(BlindMailboxStore::open(
            config.blind_mailbox,
            current_unix_secs().saturating_mul(1000),
        )?);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let inner = Arc::new(RuntimeInner {
            state: Mutex::new(RuntimeState {
                host: Some(host),
                entropy,
                events: EventLog::with_capacity(config.event_log_capacity),
                sync_state: SyncCoordinatorState::new(),
                sync_policy: config.sync_policy,
                body_sync_policy: config.body_sync_policy,
                domain_areas: BTreeMap::new(),
                domain_sync_index_cache: BTreeMap::new(),
                gc_policy: config.gc_policy,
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
                replicated_resources: BTreeMap::new(),
                identity_profile: config.identity_profile,
                protocol_profile: config.protocol_profile,
                max_frame_bytes: config.max_frame_bytes,
                poll_interval: config.poll_interval,
                connect_timeout: config.connect_timeout,
                invitation_entrypoint_timeout: config.invitation_entrypoint_timeout,
                invitation_retry_base: config.invitation_retry_base,
                backoff_base: config.backoff_base,
                realtime_idle_timeout: config.realtime_idle_timeout,
                storage_namespace: config.storage_namespace,
                #[cfg(target_arch = "wasm32")]
                storage_generation,
                local_storage_class,
                peer_caps: BTreeMap::new(),
                blind_cursor_state: Default::default(),
                blind_cursor_hydrated: false,
                active_streaming_imports: BTreeMap::new(),
                aborted_streaming_imports: BTreeSet::new(),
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
            peer_incoming_permits: Arc::new(Semaphore::new(MAX_ACTIVE_PEER_CONNS)),
            peer_incoming_cancels: Mutex::new(BTreeMap::new()),
            peer_conns: Mutex::new(BTreeMap::new()),
            peer_dial_locks: Mutex::new(BTreeMap::new()),
            gossip_topic_neighbors: Mutex::new(BTreeMap::new()),
            depot_hint_in_flight: Mutex::new(BTreeMap::new()),
            blind_mailbox,
            blind_outbox_flush_lock: tokio::sync::Mutex::new(()),
            enrollee_conn: tokio::sync::Mutex::new(None),
        });

        let local_ep = inner.endpoint.id();
        inner.update_state_if_active(|state| {
            state.hydrate_pending_invitations();
            let unlocked = {
                let RuntimeState { host, entropy, .. } = state;
                if let Some(host) = host.as_mut()
                    && host.caller().is_ok()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "opportunistic startup GC batch; remaining work runs on future cycles"
                    )]
                    let _ = host.with_session_and_objects(|session, objects, _| {
                        let _ = session.advance_collection_batch(objects, entropy)?;
                        Ok(())
                    });
                    true
                } else {
                    false
                }
            };
            if unlocked {
                state.hydrate_blind_cursor_state();
                state.collect_sync_peers(local_ep);
            }
        });
        let accept_task = spawn(run_accept_loop(Arc::clone(&inner)));
        let sync_task = spawn(sync::run_sync_loop(Arc::clone(&inner)));
        let gossip_task = spawn(gossip::run_gossip_loop(Arc::clone(&inner), gossip_rx));
        #[cfg_attr(
            not(target_arch = "wasm32"),
            allow(unused_mut, reason = "tasks vec is mutated only in wasm32 builds")
        )]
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

    pub fn set_body_sync_policy(&self, policy: BodySyncPolicy) -> Result<(), RuntimeError> {
        let local = self.endpoint_id();
        self.inner.with_state(|state| {
            state.body_sync_policy = policy;
            if policy == BodySyncPolicy::Eager
                && state.host.as_ref().is_some_and(|h| h.caller().is_ok())
            {
                state.peer_idle.clear();
                state.collect_sync_peers(local);
            }
            Ok(())
        })?;
        if policy == BodySyncPolicy::Eager {
            self.inner.work_notify.notify_one();
        }
        Ok(())
    }

    pub fn set_domain_area_subscription(
        &self,
        domain: AccessDomainId,
        area: DomainAreaSubscription,
    ) -> Result<(), RuntimeError> {
        let local = self.endpoint_id();
        let wake = !matches!(area, DomainAreaSubscription::MetadataOnly);
        self.inner.with_state(|state| {
            state.domain_areas.insert(domain, area);
            if wake && state.host.as_ref().is_some_and(|h| h.caller().is_ok()) {
                state.peer_idle.clear();
                state.collect_sync_peers(local);
            }
            Ok(())
        })?;
        if wake {
            self.inner.work_notify.notify_one();
        }
        Ok(())
    }

    pub fn clear_domain_area_subscription(
        &self,
        domain: AccessDomainId,
    ) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.domain_areas.remove(&domain);
            Ok(())
        })
    }

    pub fn set_gc_policy(&self, policy: GcPolicy) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.gc_policy = policy;
            Ok(())
        })
    }

    /// Reclaim crash-interrupted deletions and unprotected cached remote body
    /// objects outside live current-tip file closures (honoring Area subscriptions).
    pub fn collect_garbage(&self) -> Result<peer_workflows::GcReport, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            let keep = state.resolve_gc_keep_roots()?;
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.collect_garbage(&keep, entropy)?)
        })
    }

    /// Async committed variant of `collect_garbage`.
    pub async fn collect_garbage_committed(
        &self,
    ) -> Result<peer_workflows::GcReport, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(|state| {
                    let keep = state.resolve_gc_keep_roots()?;
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    Ok(host.collect_garbage(&keep, entropy)?)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.inner
                .with_committed_state(|state| {
                    let keep = state.resolve_gc_keep_roots()?;
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    Ok(host.collect_garbage(&keep, entropy)?)
                })
                .await
        }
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
    ) -> Result<(K, Subject), (Option<K>, RuntimeError)> {
        let attempt = match self
            .inner
            .with_state(|state| Ok(state.host_mut()?.host_mut().begin_unlock(subject)?))
        {
            Ok(attempt) => attempt,
            Err(err) => return Err((Some(key_host), err)),
        };

        let store_id = attempt.store_id();
        let (key_host, unseal_res) = match run_keyhost_blocking(move || {
            let res = key_host.unseal(store_id, interaction);
            (key_host, res)
        })
        .await
        {
            Ok(res) => res,
            Err(err) => {
                self.inner.update_state_if_active(|state| {
                    if let Ok(host) = state.host_mut() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "rollback cleanup of pending unlock attempt while returning primary error"
                        )]
                        let _ = host.host_mut().cancel_unlock(&attempt);
                    }
                });
                return Err((None, err));
            }
        };

        let key = match unseal_res {
            Ok(key) => key,
            Err(err) => {
                self.inner.update_state_if_active(|state| {
                    if let Ok(host) = state.host_mut() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "rollback cleanup of pending unlock attempt while returning unseal error"
                        )]
                        let _ = host.host_mut().cancel_unlock(&attempt);
                    }
                });
                return Err((Some(key_host), err.into()));
            }
        };

        let local_ep = self.endpoint_id();
        let finish = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            state.domain_sync_index_cache.clear();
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "opportunistic post-unlock GC batch; remaining work runs on future cycles"
            )]
            let _ = host.with_session_and_objects(|session, objects, _| {
                let _ = session.advance_collection_batch(objects, entropy)?;
                Ok(())
            });
            sync_state.bump_epoch();
            events.append(ProductEvent::HostChanged {
                lock_state: host.lock_state(),
                subject: Some(authed),
            });
            state.hydrate_pending_invitations();
            state.hydrate_blind_cursor_state();
            state.collect_sync_peers(local_ep);
            Ok(authed)
        });
        self.inner.reconcile_gossip_topics();
        self.inner.work_notify.notify_one();
        match finish {
            Ok(subj) => Ok((key_host, subj)),
            Err(err) => Err((Some(key_host), err)),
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
            state.domain_sync_index_cache.clear();
            let RuntimeState {
                host,
                entropy,
                events,
                sync_state,
                protocol_profile,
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
            let personal_name = EntryName::new("Personal")
                .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
            let personal_summary =
                host.ensure_personal_space(*protocol_profile, personal_name, entropy)?;
            let store = host.store_id();
            sync_state.bump_epoch();
            events.append(ProductEvent::HostChanged {
                lock_state: host.lock_state(),
                subject: Some(subject),
            });
            events.append(ProductEvent::SpaceChanged {
                space: personal_summary.space,
                domain: personal_summary.default_domain,
            });
            state.hydrate_pending_invitations();
            state.hydrate_blind_cursor_state();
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
            state.domain_sync_index_cache.clear();
            state.peer_caps.clear();
            state.blind_cursor_state = Default::default();
            state.blind_cursor_hydrated = false;
            state.active_streaming_imports.clear();
            state.aborted_streaming_imports.clear();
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
        self.inner.clear_all_gossip_neighbors();
        if !self.inner.try_clear_peer_conns() {
            let inner = Arc::downgrade(&self.inner);
            spawn(async move {
                if let Some(inner) = inner.upgrade() {
                    inner.close_peer_connections_before_epoch(new_epoch).await;
                }
            });
        }
        self.inner.work_notify.notify_waiters();
        Ok(out)
    }

    pub fn outbox_status(&self, operation: OperationId) -> Result<OutboxStatus, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.outbox_status(operation)?))
    }

    pub fn domain_sync_progress(&self) -> Result<Vec<DomainSyncProgress>, RuntimeError> {
        self.inner
            .with_state(|state| Ok(state.domain_sync_progress.values().cloned().collect()))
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
                        phase: status.phase.clone(),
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
            match host.reauthenticate_caller() {
                Ok(_)
                | Err(peer_workflows::ProductError::Rule(
                    replica_kernel::RuleError::DeviceRetired,
                ))
                | Err(peer_workflows::ProductError::Host(peer_workflows::HostError::Locked)) => {}
                Err(err) => return Err(err.into()),
            }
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
                        phase: status.phase.clone(),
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "background tasks may already have exited and dropped their shutdown watch receivers"
        )]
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
        let drained_conns = self.inner.drain_and_cancel_peer_connections();
        if let Some((_, mut conn, watch)) = self.inner.enrollee_conn.lock().await.take() {
            conn.close();
            drop(conn);
            tasks.push(watch);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "gossip shutdown during runtime teardown is best-effort"
        )]
        let _ = self.inner.gossip.shutdown().await;
        while let Some(task) = tasks.last_mut() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "shutdown joins all owned actor tasks to completion regardless of cancellation"
            )]
            let _ = task.await;
            tasks.pop();
        }
        for conn in drained_conns {
            conn.close().await;
        }
        self.inner.close_all_peer_connections().await;
        // iroh::Endpoint::close() is not cancel-safe: cancelling mid-drain leaves
        // is_closing()==true && is_closed()==false so later close()/Drop::abort()
        // early-return and permanently leak the bound UDP socket.
        self.inner.endpoint.close().await;
        if let Ok(mut guard) = self.inner.state.lock() {
            guard.host = None;
            guard.invalidate_authoritative_peers();
        }
    }
}

pub(super) async fn run_keyhost_blocking<F, R>(f: F) -> Result<R, RuntimeError>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::task::spawn_blocking(f).await.map_err(|err| {
            if err.is_panic() {
                RuntimeError::LockPoisoned
            } else {
                RuntimeError::Shutdown
            }
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        Ok(f())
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
