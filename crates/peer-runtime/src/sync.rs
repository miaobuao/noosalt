use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use iroh::{EndpointAddr, PublicKey};
use n0_future::task::{AbortOnDropHandle, JoinHandle, spawn};
use n0_future::time::{Instant, sleep};
use peer_transport::{
    BodyFetchProgress, CustodyCheckProgress, CustodyUploadProgress, DeviceConnection,
    DomainConvergenceProgress, DomainSealFetchProgress, DomainUserControlFetchProgress,
    MetadataFetchProgress, PairingEnrolleeConnection, ResourceSealFetchProgress, TransportError,
    UserControlFetchProgress,
};
use peer_workflows::{
    CustodyTaskKind, EnrolleePairingOutcome, EnrolleePairingPhase, IntentError, OutboxPhase,
    PendingCustodyTask, ProductError,
};
use protocol_types::control::ControlScope;
use protocol_types::recovery::CustodyActor;
use protocol_types::replication::{
    ReplicaBodyScope, ReplicaBodySelection, ReplicaCustodyScope, ReplicaMetadataScope,
};
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, FileVersionId, ResourceKind, ResourceRef,
};
use replica_kernel::replication::{
    ManagementSubmitRequest, ManagementSubmitResponse, ReplicaDomainCatalogResponse,
    ReplicaUserCatalogResponse,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{FileReadRequest, RuleError};

use crate::actor::{
    IDLE_BACKOFF_MAX, PooledPeerConnection, RuntimeError, RuntimeInner, RuntimeState, SyncPolicy,
    flush_web_namespace, product_to_transport, wait_for_shutdown, with_web_object_prefetch,
};
use crate::cursor::{ProductEvent, SyncCompletion};

const MAX_CONCURRENT_PEER_SYNCS: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

fn next_backoff_delay(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(6);
    1_u32
        .checked_shl(shift)
        .and_then(|mult| BACKOFF_BASE.checked_mul(mult))
        .unwrap_or(BACKOFF_MAX)
        .min(BACKOFF_MAX)
}

fn next_idle_delay(poll_interval: Duration, streak: u32) -> Duration {
    let cap = IDLE_BACKOFF_MAX.max(poll_interval);
    let shift = streak.saturating_sub(1).min(6);
    1_u32
        .checked_shl(shift)
        .and_then(|mult| poll_interval.checked_mul(mult))
        .unwrap_or(cap)
        .min(cap)
}

fn compute_next_sleep<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    poll_interval: Duration,
    has_pending_enrollee: bool,
    enrollee_backoff: Option<(u32, Instant)>,
    in_flight_empty: bool,
) -> Duration {
    let min_sleep = Duration::from_millis(50);
    let Ok(mut guard) = inner.state.lock() else {
        return poll_interval;
    };
    let now = Instant::now();
    if has_pending_enrollee {
        return match enrollee_backoff {
            Some((_, retry_at)) if retry_at > now => {
                poll_interval.min(retry_at.saturating_duration_since(now).max(min_sleep))
            }
            Some(_) => min_sleep,
            None => poll_interval,
        };
    }

    let local_ep = inner.endpoint.id();
    let unlocked = guard.host.as_ref().is_some_and(|h| h.caller().is_ok());
    if !unlocked {
        return poll_interval;
    }

    let mut known_peers = guard.authoritative_peer_endpoints();
    known_peers.remove(&local_ep);
    let earliest_failure = known_peers
        .iter()
        .filter_map(|ep| guard.peer_backoff.get(ep).map(|(_, at)| *at))
        .min();

    let mut sleep_dur = poll_interval;
    if !known_peers.is_empty()
        && in_flight_empty
        && guard.sync_state.pending().is_empty()
        && guard.sync_state.in_flight().is_empty()
    {
        let mut all_delayed = true;
        let mut earliest_peer_due: Option<Instant> = None;
        for ep in &known_peers {
            let b = guard.peer_backoff.get(ep).map(|(_, at)| *at);
            let i = guard.peer_idle.get(ep).map(|(_, at)| *at);
            let peer_due = match (b, i) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            match peer_due {
                Some(at) if at > now => {
                    earliest_peer_due = Some(match earliest_peer_due {
                        Some(cur) => cur.min(at),
                        None => at,
                    });
                }
                _ => {
                    all_delayed = false;
                    break;
                }
            }
        }
        if all_delayed && let Some(due) = earliest_peer_due {
            let cap = IDLE_BACKOFF_MAX.max(poll_interval);
            sleep_dur = due.saturating_duration_since(now).max(min_sleep).min(cap);
        }
    }
    if let Some(fail_due) = earliest_failure {
        let fail_wait = if fail_due > now {
            fail_due.saturating_duration_since(now).max(min_sleep)
        } else {
            min_sleep
        };
        sleep_dur = sleep_dur.min(fail_wait);
    }
    sleep_dur
}

pub(crate) async fn run_sync_loop<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: Arc<RuntimeInner<R, O>>,
) {
    let mut shutdown_rx = inner.subscribe_shutdown();
    #[cfg(not(target_arch = "wasm32"))]
    type SyncFuture =
        Pin<Box<dyn Future<Output = (u64, EndpointId, Result<bool, RuntimeError>)> + Send>>;
    #[cfg(target_arch = "wasm32")]
    type SyncFuture = Pin<Box<dyn Future<Output = (u64, EndpointId, Result<bool, RuntimeError>)>>>;
    let mut in_flight: FuturesUnordered<SyncFuture> = FuturesUnordered::new();
    let mut enrollee_backoff: Option<(u32, Instant)> = None;

    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        // Peer discovery and identity stages must start from a committed
        // host, not an enrolment or control transition still in flight.
        if inner.with_committed_state(|_| Ok(())).await.is_err() {
            break;
        }
        let (poll_interval, current_epoch) = inner
            .state
            .lock()
            .map(|s| (s.poll_interval, s.sync_state.epoch()))
            .unwrap_or((Duration::from_secs(10), 0));

        // Evict stale-epoch or already-closed pooled connections without nesting locks.
        {
            let stale: Vec<_> = {
                let mut conns = inner.peer_conns.lock().await;
                let keys: Vec<_> = conns
                    .iter()
                    .filter(|(_, pooled)| pooled.epoch != current_epoch || pooled.conn.is_closed())
                    .map(|(ep, _)| *ep)
                    .collect();
                keys.into_iter()
                    .filter_map(|ep| conns.remove(&ep))
                    .collect()
            };
            for pooled in stale {
                pooled.close();
            }
        }

        // 1. Poll pending enrollee pairing unlock ceremony if not yet enrolled.
        let approver = pending_enrollee_approver(&inner);
        let has_pending_enrollee = approver.is_some();
        if let Some(approver_ep) = approver {
            let now = Instant::now();
            if enrollee_backoff.is_none_or(|(_, retry_at)| retry_at <= now) {
                match poll_enrollee_once(&inner, approver_ep).await {
                    Ok(_) => enrollee_backoff = None,
                    Err(_) => {
                        let failures = enrollee_backoff
                            .map(|(n, _)| n)
                            .unwrap_or(0)
                            .saturating_add(1);
                        enrollee_backoff =
                            Some((failures, Instant::now() + next_backoff_delay(failures)));
                    }
                }
            }
        } else {
            enrollee_backoff = None;
        }

        // 2. Gather ready peers when unlocked and launch up to MAX_CONCURRENT_PEER_SYNCS.
        let local_ep = inner.endpoint.id();
        let _ = inner.with_state(|state| {
            let unlocked = state.host.as_ref().is_some_and(|h| h.caller().is_ok());
            if unlocked {
                state.collect_sync_peers_with_backoff(local_ep, true);
            }
            Ok(())
        });

        while in_flight.len() < MAX_CONCURRENT_PEER_SYNCS {
            let Some((epoch, peer_ep)) = next_sync_task(&inner) else {
                break;
            };
            let task_inner = Arc::clone(&inner);
            in_flight.push(Box::pin(async move {
                let res = sync_one_peer(&task_inner, epoch, peer_ep).await;
                (epoch, peer_ep, res)
            }));
        }

        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }

        let next_sleep = compute_next_sleep(
            &inner,
            poll_interval,
            has_pending_enrollee,
            enrollee_backoff,
            in_flight.is_empty(),
        );

        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            Some((epoch, peer_ep, res)) = in_flight.next(), if !in_flight.is_empty() => {
                let _ = inner.with_state(|state| {
                    let poll_interval = state.poll_interval;
                    let completion = state.sync_state.complete_sync(epoch, peer_ep);
                    if completion == SyncCompletion::Completed {
                        match res {
                            Ok(changed) => {
                                state.peer_backoff.remove(&peer_ep);
                                if changed {
                                    state.peer_idle.remove(&peer_ep);
                                } else {
                                    let streak = state
                                        .peer_idle
                                        .get(&peer_ep)
                                        .map(|(n, _)| *n)
                                        .unwrap_or(0)
                                        .saturating_add(1);
                                    let delay = next_idle_delay(poll_interval, streak);
                                    state
                                        .peer_idle
                                        .insert(peer_ep, (streak, Instant::now() + delay));
                                }
                            }
                            Err(_) => {
                                state.peer_idle.remove(&peer_ep);
                                let failures = state
                                    .peer_backoff
                                    .get(&peer_ep)
                                    .map(|(n, _)| *n)
                                    .unwrap_or(0)
                                    .saturating_add(1);
                                let delay = next_backoff_delay(failures);
                                state
                                    .peer_backoff
                                    .insert(peer_ep, (failures, Instant::now() + delay));
                            }
                        }
                    }
                    Ok(())
                });
            }
            () = inner.work_notify.notified() => {}
            () = sleep(next_sleep) => {}
        }
    }

    drop(in_flight);
    inner.close_all_peer_connections().await;
}

fn pending_enrollee_approver<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
) -> Option<EndpointId> {
    let guard = inner.state.lock().ok()?;
    guard.ensure_committed_now().ok()?;
    let host = guard.host.as_ref()?;
    if host.caller().is_ok() {
        return None;
    }
    match host.enrollee_pairing_approver_endpoint().ok().flatten() {
        Some((ep, phase)) if phase != EnrolleePairingPhase::Rejected => Some(ep),
        _ => None,
    }
}

fn next_sync_task<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
) -> Option<(u64, EndpointId)> {
    let mut guard = inner.state.lock().ok()?;
    if guard.ensure_committed_now().is_err()
        || guard.host.as_ref().is_none_or(|h| h.caller().is_err())
    {
        return None;
    }
    guard.sync_state.begin_next_sync()
}

pub(crate) fn peer_addr_for<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
) -> Result<EndpointAddr, RuntimeError> {
    let pk = PublicKey::from_bytes(peer_ep.as_bytes()).map_err(|_| RuntimeError::NoHost)?;
    let addrs = inner.peer_addrs_for(peer_ep);
    Ok(EndpointAddr::from_parts(pk, addrs))
}

async fn close_enrollee_slot(
    slot: &mut Option<(EndpointId, PairingEnrolleeConnection, JoinHandle<()>)>,
) {
    if let Some((_, mut conn, watch)) = slot.take() {
        conn.close();
        drop(conn);
        let _ = watch.await;
    }
}

pub(crate) async fn poll_enrollee_once<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    approver_ep: EndpointId,
) -> Result<Option<EnrolleePairingOutcome>, RuntimeError> {
    let mut slot = inner.enrollee_conn.lock().await;

    let already_unlocked = inner
        .with_committed_state(|state| Ok(state.host()?.caller().is_ok()))
        .await?;
    if already_unlocked {
        close_enrollee_slot(&mut slot).await;
        return Ok(None);
    }

    if slot.as_ref().is_some_and(|(ep, _, _)| *ep != approver_ep) {
        close_enrollee_slot(&mut slot).await;
    }

    if slot.is_none() {
        let addr = peer_addr_for(inner, approver_ep)?;
        let mut shutdown_rx = inner.subscribe_shutdown();
        let (transport, watcher) = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
            () = sleep(CONNECT_TIMEOUT) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
            res = inner.endpoint.connect_pairing(addr) => res?,
        };
        let watch_task = spawn(watcher);

        let connect_res = async {
            let init = inner
                .with_committed_state(|state| {
                    let session = state.session()?;
                    Ok(transport.begin_pairing_enrollee(session)?)
                })
                .await?;
            let challenged = inner
                .committed_transport(None, init.exchange_hello())
                .await?;
            let proving = inner
                .with_committed_state(|state| {
                    let session = state.session()?;
                    Ok(challenged.prove(session)?)
                })
                .await?;
            let verifying = inner
                .committed_transport(None, proving.exchange_proof())
                .await?;
            inner
                .with_durable_transition(|state| {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let sess = host.host_mut().session_mut()?;
                    Ok(verifying.finish(sess, entropy)?)
                })
                .await?
        }
        .await;

        match connect_res {
            Ok(conn) => *slot = Some((approver_ep, conn, watch_task)),
            Err(err) => {
                watch_task.abort();
                let _ = watch_task.await;
                return Err(err);
            }
        }
    }

    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes;

    let poll_resp = match inner
        .committed_transport(None, slot.as_ref().unwrap().1.poll(max_frame))
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            close_enrollee_slot(&mut slot).await;
            return Err(err.into());
        }
    };

    let outcome = inner
        .with_durable_transition(|state| {
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.complete_enrollee_pairing_poll(poll_resp, entropy)?)
        })
        .await??;

    inner
        .with_committed_state(|state| {
            let local_ep = inner.endpoint.id();
            match outcome {
                EnrolleePairingOutcome::Enrolled(subj) => {
                    let lock_state = state.host()?.lock_state();
                    state.sync_state.bump_epoch();
                    state.emit(ProductEvent::HostChanged {
                        lock_state,
                        subject: Some(subj),
                    });
                    state.collect_sync_peers(local_ep);
                }
                EnrolleePairingOutcome::Rejected => {
                    if let Ok(Some(st)) = state.host()?.enrollee_pairing_status() {
                        state.emit(ProductEvent::PairingUpdated {
                            ceremony: st.ceremony,
                        });
                    }
                }
                EnrolleePairingOutcome::PendingApproval
                | EnrolleePairingOutcome::PendingManagementHost { .. } => {}
            }
            Ok(())
        })
        .await?;

    if matches!(
        outcome,
        EnrolleePairingOutcome::Enrolled(_) | EnrolleePairingOutcome::Rejected
    ) {
        close_enrollee_slot(&mut slot).await;
    }
    Ok(Some(outcome))
}

async fn sync_one_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
) -> Result<bool, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let Some(mut peer_subject) = resolve_peer_subject(inner, peer_ep) else {
        return Ok(false);
    };

    let pooled = {
        let mut conns = inner.peer_conns.lock().await;
        conns.remove(&peer_ep)
    };
    let (mut conn, mut watch_task) = match pooled {
        Some(pooled) => {
            let reusable = pooled.epoch == epoch
                && pooled.peer_subject == peer_subject
                && !pooled.conn.is_closed()
                && inner
                    .with_committed_state(|state| {
                        if !state.sync_state.is_current_epoch(epoch) {
                            return Ok(false);
                        }
                        let kernel = state.session()?.kernel()?;
                        Ok(kernel
                            .check_device_session(pooled.conn.session(), pooled.conn.observation())
                            .is_ok())
                    })
                    .await
                    .unwrap_or(false);
            if reusable {
                (pooled.conn, pooled.watch_task)
            } else {
                pooled.close();
                connect_device_session(inner, epoch, peer_ep, peer_subject).await?
            }
        }
        None => connect_device_session(inner, epoch, peer_ep, peer_subject).await?,
    };

    let result = async {
        let mut changed = false;
        let local_subject = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            state
                .host()?
                .caller()
                .map(|c| c.subject())
                .map_err(Into::into)
        });
        let local_subject = match local_subject {
            Ok(subject) => subject,
            Err(RuntimeError::Rule(RuleError::StaleGeneration)) => return Ok(false),
            Err(err) => return Err(err),
        };

        if peer_subject.user == local_subject.user {
            if sync_user_control_once(inner, epoch, &conn).await? {
                changed = true;
            }
            if !inner.is_current_epoch(epoch) {
                return Ok(false);
            }
            ensure_device_connection(
                inner,
                epoch,
                peer_ep,
                &mut peer_subject,
                &mut conn,
                &mut watch_task,
            )
            .await?;
            if sync_user_catalog_once(inner, epoch, &conn, local_subject.user).await? {
                changed = true;
            }
        }

        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        let need_reconnect = drain_outbox_over_link(inner, epoch, &conn, peer_subject).await?;
        if need_reconnect {
            changed = true;
            ensure_device_connection(
                inner,
                epoch,
                peer_ep,
                &mut peer_subject,
                &mut conn,
                &mut watch_task,
            )
            .await?;
        }

        let anchors = collect_known_anchors(inner)?;
        for (domain, genesis) in anchors {
            if !inner.is_current_epoch(epoch) || conn.is_closed() {
                break;
            }
            match sync_domain_with_peer(inner, epoch, &conn, domain, genesis).await {
                Ok(dom_changed) => changed |= dom_changed,
                Err(err @ RuntimeError::Repository(_)) => return Err(err),
                Err(_) => {} // A remote/domain failure does not block other domains.
            }
        }

        if inner.is_current_epoch(epoch)
            && !conn.is_closed()
            && sync_custody_with_peer(inner, epoch, &conn, peer_subject).await?
        {
            changed = true;
        }

        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        if conn.is_closed() {
            return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
        }

        flush_web_namespace(inner).await?;
        if changed && inner.is_current_epoch(epoch) {
            inner.with_state(|state| {
                if state.sync_state.is_current_epoch(epoch) {
                    state.emit(ProductEvent::PeerSynced {
                        endpoint: peer_ep,
                        changed: true,
                    });
                }
                Ok(())
            })?;
        }
        Ok(changed)
    }
    .await;

    let result = match result {
        Err(RuntimeError::Rule(RuleError::StaleGeneration)) => Ok(false),
        other => other,
    };

    if result.is_ok() && !conn.is_closed() && inner.is_current_epoch(epoch) {
        let displaced = {
            let mut conns = inner.peer_conns.lock().await;
            if inner.is_current_epoch(epoch) && !conn.is_closed() {
                conns.insert(
                    peer_ep,
                    PooledPeerConnection {
                        epoch,
                        peer_subject,
                        conn,
                        watch_task,
                    },
                )
            } else {
                conn.close();
                drop(conn);
                drop(watch_task);
                None
            }
        };
        if let Some(old) = displaced {
            old.close();
        }
    } else {
        conn.close();
        drop(conn);
        drop(watch_task);
    }
    result
}

fn resolve_peer_subject<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
) -> Option<replica_kernel::Subject> {
    let mut guard = inner.state.lock().ok()?;
    guard.ensure_committed_now().ok()?;
    let host = guard.host.as_mut()?;
    if let Ok(subj) = host
        .host()
        .session()
        .ok()?
        .kernel()
        .ok()?
        .subject_for_endpoint(peer_ep)
    {
        return Some(subj);
    }
    if let Ok(peers) = host.known_invitation_peers()
        && let Some((subj, _)) = peers.into_iter().find(|(_, ep)| *ep == peer_ep)
    {
        return Some(subj);
    }
    if let Ok(tasks) = host.pending_custody_tasks()
        && let Ok(session) = host.host().session()
        && let Ok(kernel) = session.kernel()
    {
        for task in tasks {
            if let CustodyActor::PeerDevice(subj) = task.actor
                && let Ok(id) = kernel.identity(subj.user)
                && let Ok(dev) = id.current_device(subj.device)
                && dev.registration().endpoint == peer_ep
            {
                return Some(subj);
            }
        }
    }
    None
}

async fn ensure_device_connection<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
    peer_subject: &mut replica_kernel::Subject,
    conn: &mut DeviceConnection,
    watch_task: &mut AbortOnDropHandle<()>,
) -> Result<(), RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    let still_valid = if conn.is_closed() {
        false
    } else {
        inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Err(RuntimeError::Rule(RuleError::StaleGeneration));
                }
                let host = state.host_mut()?;
                if host.caller().is_err() {
                    let _ = host.reauthenticate_caller();
                }
                let session = host.host().session()?;
                if let Ok(kernel) = session.kernel() {
                    Ok(kernel
                        .check_device_session(conn.session(), conn.observation())
                        .is_ok())
                } else {
                    Ok(false)
                }
            })
            .await?
    };
    if still_valid {
        return Ok(());
    }
    let retired = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            let RuntimeState {
                host,
                events,
                sync_state,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            if host.caller().is_err()
                && let Err(ProductError::Rule(RuleError::DeviceRetired)) =
                    host.reauthenticate_caller()
            {
                if let Some(subj) = host.status().subject {
                    events.append(ProductEvent::LocalRetired { subject: subj });
                }
                sync_state.retire();
                return Ok(true);
            }
            Ok(false)
        })
        .await?;
    if retired {
        return Err(RuntimeError::Rule(RuleError::DeviceRetired));
    }

    // Close the previous connection BEFORE dropping/replacing its watcher so
    // replacing an idle session never blocks on the old transport task.
    conn.close();
    let next_subj = resolve_peer_subject(inner, peer_ep).unwrap_or(*peer_subject);
    *peer_subject = next_subj;
    let (new_conn, new_watch) =
        connect_device_session(inner, epoch, peer_ep, *peer_subject).await?;
    *conn = new_conn;
    *watch_task = new_watch;
    Ok(())
}

async fn connect_device_session<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
    peer_subject: replica_kernel::Subject,
) -> Result<(DeviceConnection, AbortOnDropHandle<()>), RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    let addr = peer_addr_for(inner, peer_ep)?;
    let mut shutdown_rx = inner.subscribe_shutdown();
    let (transport, watcher) = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = sleep(CONNECT_TIMEOUT) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
        res = inner.endpoint.connect(addr) => res?,
    };
    let watch_task = AbortOnDropHandle::new(spawn(watcher));

    let handshake = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            let profile = state.protocol_profile;
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let r = host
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
            Ok(r??)
        })
        .await?;
    let hello = inner
        .committed_transport(Some(epoch), handshake.exchange_hello())
        .await?;
    let proving = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            let host = state.host_mut()?;
            let r = host
                .host_mut()
                .with_local_device(|session, _, signer| Ok(hello.prove(session.kernel()?, signer)));
            let _ = host.reauthenticate_caller();
            Ok(r??)
        })
        .await?;
    let proof = inner
        .committed_transport(Some(epoch), proving.exchange_proof())
        .await?;
    let conn = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            let kernel = state.session()?.kernel()?;
            Ok(proof.finish(kernel)?)
        })
        .await?;
    Ok((conn, watch_task))
}

async fn sync_user_control_once<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
) -> Result<bool, RuntimeError> {
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes;
    let Some(opening) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_user_control(kernel, max_frame)?))
        })
        .await?
    else {
        return Ok(false);
    };
    let client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let Some(mut fetch) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(client.begin_reconcile(state.session()?)?))
        })
        .await?
    else {
        return Ok(false);
    };

    let mut changed = false;
    loop {
        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        let Some(progress) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut out = None;
            host.with_session_and_objects(|session, _, _| {
                out = Some(fetch.advance(session, entropy));
                Ok(())
            })?;
            Ok(Some(out.unwrap()?))
        })?
        else {
            return Ok(false);
        };
        match progress {
            UserControlFetchProgress::NeedsNetwork(_) => {
                fetch = inner
                    .committed_transport(Some(epoch), fetch.exchange())
                    .await?;
            }
            UserControlFetchProgress::Unavailable(_) => {
                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
            }
            UserControlFetchProgress::Complete => break,
            UserControlFetchProgress::Retained(_) => {
                changed = true;
            }
            UserControlFetchProgress::DiscoveredHead(_) | UserControlFetchProgress::Staged(_) => {}
        }
    }

    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let host = state.host_mut()?;
        host.with_session_and_objects(|session, _, _| {
            fetch.finish(session).map_err(|err| match err {
                TransportError::Rule(r) => ProductError::Rule(r),
                TransportError::Service(i) => ProductError::Intent(i),
                _ => ProductError::InvalidInput,
            })?;
            Ok(())
        })?;
        if let Err(ProductError::Rule(RuleError::DeviceRetired)) = host.reauthenticate_caller() {
            if let Some(subj) = host.status().subject {
                state
                    .events
                    .append(ProductEvent::LocalRetired { subject: subj });
            }
            state.sync_state.retire();
            return Err(RuntimeError::Rule(RuleError::DeviceRetired));
        }
        Ok(changed)
    })
}

async fn sync_user_catalog_once<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    user: protocol_types::UserId,
) -> Result<bool, RuntimeError> {
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes
        .min(ReplicaUserCatalogResponse::MAX_ENCODED_LEN);
    let Some(opening) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_user_catalog(kernel, user, max_frame)?))
        })
        .await?
    else {
        return Ok(false);
    };
    let mut client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let mut after = None;
    let mut domains = Vec::new();
    loop {
        let Some(fut) = inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let kernel = state.session()?.kernel()?;
                Ok(Some(client.page(kernel, after)))
            })
            .await?
        else {
            return Ok(false);
        };
        let (next_client, page) = inner.committed_transport(Some(epoch), fut).await?;
        client = next_client;
        let has_more = page.has_more;
        if has_more && page.domains.is_empty() {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        }
        if let (Some(prev), Some(first), Some(last)) =
            (after, page.domains.first(), page.domains.last())
            && (first.domain <= prev || last.domain <= prev)
        {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        }
        after = page.domains.last().map(|anchor| anchor.domain);
        domains.extend(page.domains);
        if !has_more {
            break;
        }
    }
    client.finish()?;
    inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(false);
            }
            let mut changed = false;
            for anchor in domains {
                if state
                    .domain_anchors
                    .insert(anchor.domain, anchor.genesis)
                    .is_none_or(|prev| prev != anchor.genesis)
                {
                    changed = true;
                }
            }
            Ok(changed)
        })
        .await
}

async fn drain_outbox_over_link<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    peer_subject: replica_kernel::Subject,
) -> Result<bool, RuntimeError> {
    let ops = inner
        .with_committed_state(|state| Ok(state.host_mut()?.pending_outbox_operations(None)?))
        .await?;
    let mut changed_control = false;
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes;

    for op in ops {
        let scope = inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let host = state.host_mut()?;
                let status = host.outbox_status(op)?;
                let kernel = host.host().session()?.kernel()?;
                let is_peer_host = match status.scope {
                    ControlScope::User(user) => kernel
                        .identity(user)
                        .ok()
                        .and_then(|id| id.manager().ok())
                        .is_some_and(|manager| manager.host == peer_subject),
                    ControlScope::Domain(domain) => kernel
                        .authority(domain)
                        .ok()
                        .and_then(|authority| authority.manager().ok())
                        .is_some_and(|manager| manager.host == peer_subject),
                };
                Ok(is_peer_host.then_some(status.scope))
            })
            .await?;
        let Some(scope) = scope else {
            if !inner.is_current_epoch(epoch) {
                return Ok(false);
            }
            continue;
        };
        let opening = inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let kernel = state.session()?.kernel()?;
                Ok(Some(
                    conn.begin_management_request(kernel, scope, max_frame)?,
                ))
            })
            .await?;
        let Some(opening) = opening else {
            return Ok(false);
        };
        let client = inner
            .committed_transport(Some(epoch), opening.open())
            .await?;

        // A rebase, a satisfied intent, and a fail-closed result all change the
        // outbox. Settle even the error path before exposing a phase or request.
        let prepared = inner
            .with_durable_transition(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let previous = host.outbox_status(op)?.phase;
                let mut result = None;
                host.with_session_and_objects(|session, _, caller| {
                    result = Some(session.prepare_outbox_submission(caller, op, entropy));
                    Ok(())
                })?;
                let result = result.expect("outbox preparation invoked");
                let phase = host.outbox_status(op).ok().map(|status| status.phase);
                let changed_phase = phase.filter(|phase| *phase != previous || result.is_err());
                Ok(Some((result, changed_phase)))
            })
            .await??;
        let Some((prepared, changed_phase)) = prepared else {
            return Ok(false);
        };
        if let Err(IntentError::Repository(error)) = &prepared {
            return Err((*error).into());
        }
        if matches!(&prepared, Err(IntentError::RecoveryRequired)) {
            return Err(IntentError::RecoveryRequired.into());
        }
        if let Some(phase) = changed_phase {
            let current = inner
                .with_committed_state(|state| {
                    if !state.sync_state.is_current_epoch(epoch) {
                        return Ok(false);
                    }
                    state.emit(ProductEvent::OutboxUpdated {
                        operation: op,
                        phase,
                    });
                    Ok(true)
                })
                .await?;
            if !current {
                return Ok(false);
            }
        }
        let req = match prepared {
            Ok(Some(request)) => request,
            Ok(None) | Err(_) => continue,
        };
        let request_scope = match &req {
            ManagementSubmitRequest::User(request) => request.body.scope,
            ManagementSubmitRequest::Domain { request, .. } => request.body.scope,
        };
        if request_scope != scope {
            return Err(RuntimeError::Rule(RuleError::WrongScope));
        }
        let future = inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let kernel = state.session()?.kernel()?;
                Ok(Some(client.submit(kernel, &req)))
            })
            .await?;
        let Some(future) = future else {
            return Ok(false);
        };
        let resp = inner.committed_transport(Some(epoch), future).await?;
        let is_control_update = matches!(
            resp,
            ManagementSubmitResponse::AcceptedUser(_) | ManagementSubmitResponse::AcceptedDomain(_)
        );

        let applied = inner
            .with_durable_transition(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, _, caller| {
                    out = Some(session.apply_outbox_response(caller, op, resp, entropy));
                    Ok(())
                })?;
                let status = out.expect("outbox response applied")?;
                let retired = status.phase == OutboxPhase::FailedClosed
                    && matches!(
                        host.reauthenticate_caller(),
                        Err(ProductError::Rule(RuleError::DeviceRetired))
                    );
                Ok(Some((
                    status.phase,
                    retired.then(|| host.status().subject).flatten(),
                    retired,
                )))
            })
            .await??;
        let Some((phase, retired_subject, retired)) = applied else {
            return Ok(false);
        };
        let current = inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(false);
                }
                state.emit(ProductEvent::OutboxUpdated {
                    operation: op,
                    phase,
                });
                if retired {
                    if let Some(subject) = retired_subject {
                        state.emit(ProductEvent::LocalRetired { subject });
                    }
                    state.sync_state.retire();
                }
                Ok(true)
            })
            .await?;
        if !current {
            return Ok(false);
        }
        if is_control_update || phase == OutboxPhase::NeedsResync {
            changed_control = true;
        }
    }
    Ok(changed_control)
}

fn collect_known_anchors<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
) -> Result<Vec<(AccessDomainId, DomainControlId)>, RuntimeError> {
    inner.with_state(|state| {
        let mut combined = state.domain_anchors.clone();
        if let Some(host) = state.host.as_mut()
            && let Ok(anchors) = host.known_domain_anchors()
        {
            for (d, g) in anchors {
                combined.entry(d).or_insert(g);
            }
        }
        state
            .domain_anchors
            .extend(combined.iter().map(|(d, g)| (*d, *g)));
        Ok(combined.into_iter().collect())
    })
}

async fn sync_domain_with_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    domain: AccessDomainId,
    genesis: DomainControlId,
) -> Result<bool, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let Some(before_state) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let snap = state
            .session()
            .ok()
            .and_then(|s| s.kernel().ok())
            .and_then(|k| k.authority(domain).ok())
            .map(|auth| (auth.qualified_control().ok(), auth.generation()));
        Ok(Some(snap))
    })?
    else {
        return Ok(false);
    };
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes;
    let Some(mut work) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let session = state.session()?;
        Ok(Some(conn.begin_domain_convergence(
            session,
            domain,
            Some(genesis),
            max_frame,
        )?))
    })?
    else {
        return Ok(false);
    };
    let mut deferred_seals = Vec::new();

    loop {
        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        let Some(step_res) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let sync_policy = state.sync_policy;
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut captured = None;
            let res = host.with_session_and_objects(|session, _, caller| {
                let step = match work.advance(session, caller, entropy) {
                    Ok(step) => step,
                    Err(err) => {
                        captured = Some(err);
                        return Err(ProductError::InvalidInput);
                    }
                };
                if sync_policy == SyncPolicy::SparseResourceSeals
                    && matches!(step, DomainConvergenceProgress::OpeningSeal(_))
                    && session
                        .kernel()?
                        .authority(domain)?
                        .can_read(caller.subject().user)
                        .is_ok()
                    && let Ok(deferred) = work.defer_seal()
                {
                    return Ok(DomainConvergenceProgress::SealDeferred(deferred));
                }
                if let DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(_)) =
                    step
                    && session
                        .kernel()?
                        .authority(domain)?
                        .can_read(caller.subject().user)
                        .is_ok()
                    && let Ok(deferred) = work.defer_seal()
                {
                    return Ok(DomainConvergenceProgress::SealDeferred(deferred));
                }
                Ok(step)
            });
            match res {
                Ok(step) => Ok(Some(step)),
                Err(err) => Err(RuntimeError::Transport(
                    captured.unwrap_or_else(|| product_to_transport(err)),
                )),
            }
        })?
        else {
            return Ok(false);
        };

        match step_res {
            DomainConvergenceProgress::OpeningDomainControl
            | DomainConvergenceProgress::OpeningUserControl { .. }
            | DomainConvergenceProgress::OpeningSeal(_)
            | DomainConvergenceProgress::DomainControl(
                peer_transport::DomainControlFetchProgress::NeedUserControl { .. }
                | peer_transport::DomainControlFetchProgress::NeedsNetwork(_),
            )
            | DomainConvergenceProgress::UserControl {
                progress: DomainUserControlFetchProgress::NeedsNetwork(_),
                ..
            }
            | DomainConvergenceProgress::Seal(DomainSealFetchProgress::NeedsNetwork(_)) => {
                work = inner
                    .committed_transport(Some(epoch), work.exchange())
                    .await?;
            }
            DomainConvergenceProgress::SealDeferred(ctrl) => {
                deferred_seals.push(ctrl);
            }
            DomainConvergenceProgress::Complete => break,
            DomainConvergenceProgress::DomainControl(
                peer_transport::DomainControlFetchProgress::Unavailable(_),
            )
            | DomainConvergenceProgress::UserControl {
                progress: DomainUserControlFetchProgress::Unavailable(_),
                ..
            }
            | DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(_)) => {
                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
            }
            DomainConvergenceProgress::DomainControl(_)
            | DomainConvergenceProgress::UserControl { .. }
            | DomainConvergenceProgress::FirstMaterialPass(_)
            | DomainConvergenceProgress::Seal(_)
            | DomainConvergenceProgress::SecondMaterialPass(_) => {}
        }
    }

    flush_web_namespace(inner).await?;
    let Some((can_read_local, after_state)) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let host = state.host()?;
        let caller = host.caller()?;
        let kernel = host.host().session()?.kernel()?;
        let auth = kernel.authority(domain)?;
        let can_read = auth.can_read(caller.subject().user).is_ok();
        let snap = Some((auth.qualified_control().ok(), auth.generation()));
        Ok(Some((can_read, snap)))
    })?
    else {
        return Ok(false);
    };
    if !can_read_local {
        return Ok(false);
    }

    let mut domain_changed = before_state != after_state;
    if domain_changed && inner.is_current_epoch(epoch) {
        inner.with_state(|state| {
            if state.sync_state.is_current_epoch(epoch) {
                state.emit(ProductEvent::DomainConverged {
                    domain,
                    deferred_seals: deferred_seals.clone(),
                });
            }
            Ok(())
        })?;
    }

    // Check if this peer can also serve DomainCatalog for `domain`.
    let catalog_frame = max_frame.min(ReplicaDomainCatalogResponse::MAX_ENCODED_LEN);
    let Ok(Some(opening)) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_domain_catalog(
                kernel,
                domain,
                catalog_frame,
            )?))
        })
        .await
    else {
        return Ok(domain_changed && inner.is_current_epoch(epoch));
    };
    let Ok(client) = inner.committed_transport(Some(epoch), opening.open()).await else {
        return Ok(domain_changed && inner.is_current_epoch(epoch));
    };
    let mut client = Some(client);
    let mut after = None;
    let mut entries = Vec::new();
    loop {
        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        let active_client = client
            .take()
            .expect("catalog client present for page request");
        let Some(fut) = inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let kernel = state.session()?.kernel()?;
                Ok(Some(active_client.page(kernel, after)))
            })
            .await?
        else {
            return Ok(false);
        };
        let (next_client, page) = match inner.committed_transport(Some(epoch), fut).await {
            Ok(pair) => pair,
            Err(err) => {
                if !inner.is_current_epoch(epoch) {
                    return Ok(false);
                }
                if entries.is_empty() {
                    return Err(err.into());
                }
                break;
            }
        };
        client = Some(next_client);
        let has_more = page.has_more;
        if has_more && page.resources.is_empty() {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        }
        if let (Some(prev), Some(first), Some(last)) =
            (after, page.resources.first(), page.resources.last())
            && (first.resource <= prev || last.resource <= prev)
        {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        }
        after = page.resources.last().map(|entry| entry.resource);
        entries.extend(page.resources);
        if !has_more {
            break;
        }
    }
    if let Some(client) = client {
        let _ = client.finish();
    }

    for entry in entries {
        if !inner.is_current_epoch(epoch) || conn.is_closed() {
            break;
        }
        let target = ResourceRef {
            domain,
            resource: entry.resource,
        };
        if needs_resource_seal_proofs(inner, epoch, target)? {
            let _ = ensure_resource_seal_proofs(inner, epoch, conn, target, max_frame).await;
        }
        let retained_meta = match sync_inventory_metadata(
            inner,
            epoch,
            conn,
            ReplicaMetadataScope::Inventory {
                target,
                kind: entry.kind,
            },
            max_frame,
        )
        .await
        {
            Ok(retained) => retained,
            Err(err @ RuntimeError::Repository(_)) => return Err(err),
            Err(_) => false,
        };
        if retained_meta && inner.is_current_epoch(epoch) {
            domain_changed = true;
        }
        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }

        match entry.kind {
            ResourceKind::Directory => {
                if retained_meta {
                    let _ = inner.with_state(|state| {
                        if !state.sync_state.is_current_epoch(epoch) {
                            return Ok(());
                        }
                        state.emit(ProductEvent::ResourceUpdated {
                            target,
                            version: None,
                        });
                        let host = state.host_mut()?;
                        let mut found = None;
                        host.with_session_and_objects(|session, _, caller| {
                            let proofs = session.cached_resource_seal_proofs(target)?;
                            let kernel = session.kernel()?;
                            if kernel.space_root(caller, domain).ok().flatten() == Some(target) {
                                let handle = kernel.open_read(
                                    caller,
                                    target.domain,
                                    target.resource,
                                    &proofs,
                                )?;
                                if let Some(hdr) = kernel.directory_view(&handle)?.space() {
                                    found = Some(hdr.space());
                                }
                            }
                            Ok(())
                        })?;
                        if let Some(space) = found {
                            state.emit(ProductEvent::SpaceChanged { space, domain });
                        }
                        Ok(())
                    });
                }
            }
            ResourceKind::File => {
                let current_version = inner.with_state(|state| {
                    if !state.sync_state.is_current_epoch(epoch) {
                        return Ok(None);
                    }
                    let host = state.host_mut()?;
                    Ok(host.list_file_history(target).ok().and_then(|h| h.current))
                })?;
                if let Some(version) = current_version {
                    let complete = is_local_body_complete(inner, epoch, target, version).await?;
                    if !inner.is_current_epoch(epoch) {
                        return Ok(false);
                    }
                    if !complete {
                        match sync_file_body(inner, epoch, conn, target, version, max_frame).await {
                            Ok(true) => domain_changed = true,
                            Ok(false) => {}
                            Err(err @ RuntimeError::Repository(_)) => return Err(err),
                            Err(_) => {}
                        }
                    } else if retained_meta {
                        inner.with_state(|state| {
                            if state.sync_state.is_current_epoch(epoch) {
                                state.emit(ProductEvent::ResourceUpdated {
                                    target,
                                    version: None,
                                });
                            }
                            Ok(())
                        })?;
                    }
                } else if retained_meta {
                    inner.with_state(|state| {
                        if state.sync_state.is_current_epoch(epoch) {
                            state.emit(ProductEvent::ResourceUpdated {
                                target,
                                version: None,
                            });
                        }
                        Ok(())
                    })?;
                }
            }
        }
    }
    Ok(domain_changed && inner.is_current_epoch(epoch))
}

fn needs_resource_seal_proofs<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    target: ResourceRef,
) -> Result<bool, RuntimeError> {
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let session = state.session()?;
        let kernel = session.kernel()?;
        let authority = kernel.authority(target.domain)?;
        let head = authority.qualified_control()?;
        let plan = authority.seal_boundary_plan(head)?;
        if plan.controls().is_empty() {
            return Ok(false);
        }
        Ok(session.cached_resource_seal_proofs(target)?.is_empty())
    })
}

async fn ensure_resource_seal_proofs<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    target: ResourceRef,
    max_frame: usize,
) -> Result<(), RuntimeError> {
    let Some(mut fetch) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        let through = kernel.authority(target.domain)?.qualified_control()?;
        Ok(Some(conn.begin_resource_seal_fetch(
            kernel, target, through, max_frame,
        )?))
    })?
    else {
        return Ok(());
    };
    loop {
        let Some(progress) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let session = state.session()?;
            Ok(Some(fetch.advance(session)?))
        })?
        else {
            return Ok(());
        };
        match progress {
            ResourceSealFetchProgress::NeedsNetwork(_) => {
                fetch = inner
                    .committed_transport(Some(epoch), fetch.exchange())
                    .await?;
            }
            ResourceSealFetchProgress::Authenticated(_) => {}
            ResourceSealFetchProgress::Complete => break,
        }
    }
    let Some(proofs) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(fetch.finish(state.session()?)?))
    })?
    else {
        return Ok(());
    };

    let Some(missing) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        Ok(Some(kernel.missing_resource_seal_chain_facts(
            target.domain,
            target.resource,
            &proofs,
        )?))
    })?
    else {
        return Ok(());
    };
    if !missing.as_slice().is_empty() {
        let Some(opening) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_metadata(
                kernel,
                ReplicaMetadataScope::Facts { target },
                max_frame,
            )?))
        })?
        else {
            return Ok(());
        };
        let client = inner
            .committed_transport(Some(epoch), opening.open())
            .await?;
        let Some(mut facts_fetch) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(client.begin_fetch(state.session()?, &missing)?))
        })?
        else {
            return Ok(());
        };
        loop {
            let Some(progress) = inner.with_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, _, _| {
                    out = Some(facts_fetch.advance(session, entropy));
                    Ok(())
                })?;
                Ok(Some(out.unwrap()?))
            })?
            else {
                return Ok(());
            };
            match progress {
                MetadataFetchProgress::NeedsNetwork(_) => {
                    facts_fetch = inner
                        .committed_transport(Some(epoch), facts_fetch.exchange())
                        .await?;
                }
                MetadataFetchProgress::Unavailable(_) => {
                    return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                }
                MetadataFetchProgress::Complete => break,
                MetadataFetchProgress::Compared
                | MetadataFetchProgress::WaitingDependencies(_)
                | MetadataFetchProgress::Retained(_) => {}
            }
        }
        inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(());
            }
            let session = state.session()?;
            Ok(facts_fetch.finish(session)?)
        })?;
    }

    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(());
        }
        let RuntimeState { host, entropy, .. } = state;
        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
        host.with_session_and_objects(|session, _, _| {
            Ok(session.cache_resource_seal_proofs(target.domain, &proofs, entropy)?)
        })?;
        Ok(())
    })
}

async fn sync_inventory_metadata<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    scope: ReplicaMetadataScope,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    let target = scope.target();
    let Some(opening) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        Ok(Some(conn.begin_metadata(kernel, scope, max_frame)?))
    })?
    else {
        return Ok(false);
    };
    let client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let Some(mut fetch) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let session = state.session()?;
        let proofs = session.cached_resource_seal_proofs(target)?;
        Ok(Some(client.begin_reconcile(session, &proofs)?))
    })?
    else {
        return Ok(false);
    };

    let mut retained_any = false;
    loop {
        let Some(progress) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut out = None;
            host.with_session_and_objects(|session, _, _| {
                out = Some(fetch.advance(session, entropy));
                Ok(())
            })?;
            Ok(Some(out.unwrap()?))
        })?
        else {
            return Ok(false);
        };
        match progress {
            MetadataFetchProgress::NeedsNetwork(_) => {
                fetch = inner
                    .committed_transport(Some(epoch), fetch.exchange())
                    .await?;
            }
            MetadataFetchProgress::Retained(_) => {
                retained_any = true;
            }
            MetadataFetchProgress::Unavailable(_) => {
                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
            }
            MetadataFetchProgress::Complete => break,
            MetadataFetchProgress::Compared | MetadataFetchProgress::WaitingDependencies(_) => {}
        }
    }

    let applied = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let host = state.host_mut()?;
        host.with_session_and_objects(|session, _, _| {
            fetch.finish(session).map_err(|err| match err {
                TransportError::Rule(r) => ProductError::Rule(r),
                TransportError::Service(i) => ProductError::Intent(i),
                _ => ProductError::InvalidInput,
            })?;
            Ok(())
        })?;
        Ok(true)
    })?;
    if !applied {
        return Ok(false);
    }
    flush_web_namespace(inner).await?;
    Ok(retained_any && inner.is_current_epoch(epoch))
}

async fn is_local_body_complete<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    target: ResourceRef,
    version: FileVersionId,
) -> Result<bool, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let cache_key = (target.domain, target.resource, version.fact_id());
    if inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .verified_complete_bodies
        .contains(&cache_key)
    {
        return Ok(true);
    }
    let Ok(Some(index)) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(
            state.host_mut()?.load_domain_index_key(target.domain)?,
        ))
    }) else {
        return Ok(false);
    };
    let Ok(Some(mut check)) = with_web_object_prefetch(inner, |state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(
            state
                .host_mut()?
                .begin_file_protection_check(target, version, &index)?,
        ))
    })
    .await
    else {
        return Ok(false);
    };
    loop {
        if !inner.is_current_epoch(epoch) {
            let _ = inner.with_state(|state| {
                if let Ok(host) = state.host_mut() {
                    let _ = host.cancel_file_protection_check(check);
                }
                Ok(())
            });
            return Ok(false);
        }
        match with_web_object_prefetch(inner, |state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            Ok(state.host_mut()?.step_file_body_check(&mut check)?)
        })
        .await
        {
            Ok(Some(_)) => {
                #[cfg(not(target_arch = "wasm32"))]
                tokio::task::yield_now().await;
            }
            Ok(None) => {
                let recorded = inner
                    .with_state(|state| {
                        let current = state.sync_state.is_current_epoch(epoch);
                        if let Ok(host) = state.host_mut() {
                            let _ = host.cancel_file_protection_check(check);
                        }
                        if current {
                            state.verified_complete_bodies.insert(cache_key);
                        }
                        Ok(current)
                    })
                    .unwrap_or(false);
                return Ok(recorded);
            }
            Err(_) => {
                let _ = inner.with_state(|state| {
                    if let Ok(host) = state.host_mut() {
                        let _ = host.cancel_file_protection_check(check);
                    }
                    Ok(())
                });
                return Ok(false);
            }
        }
    }
}

async fn sync_file_body<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    target: ResourceRef,
    version: FileVersionId,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    let Some(index) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(
            state.host_mut()?.load_domain_index_key(target.domain)?,
        ))
    })?
    else {
        return Ok(false);
    };
    let scope = ReplicaBodyScope {
        target,
        version: version.fact_id(),
        selection: ReplicaBodySelection::Full,
    };
    let Some(opening) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        Ok(Some(conn.begin_body(kernel, scope, max_frame)?))
    })?
    else {
        return Ok(false);
    };
    let client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let Some(mut fetch) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let host = state.host_mut()?;
        let mut out = None;
        host.with_session_and_objects(|session, objects, _| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            out = Some(client.begin_fetch(session, objects, &index, &proofs));
            Ok(())
        })?;
        Ok(Some(out.unwrap()?))
    })?
    else {
        return Ok(false);
    };

    loop {
        let progress = match with_web_object_prefetch(inner, |state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut out = None;
            host.with_session_and_objects(|session, objects, _| {
                out = Some(fetch.advance(session, objects, entropy));
                Ok(())
            })?;
            Ok(out.unwrap()?)
        })
        .await
        {
            Ok(progress) => progress,
            Err(RuntimeError::Rule(RuleError::StaleGeneration)) => return Ok(false),
            Err(err) => return Err(err),
        };
        match progress {
            BodyFetchProgress::NeedsNetwork => {
                fetch = inner
                    .committed_transport(Some(epoch), fetch.exchange())
                    .await?;
            }
            BodyFetchProgress::Complete => break,
            BodyFetchProgress::Retained(_)
            | BodyFetchProgress::Staged(_)
            | BodyFetchProgress::Discarded(_) => {}
            BodyFetchProgress::WaitingForShared => {
                sleep(Duration::from_millis(2)).await;
            }
        }
    }

    let finished = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let host = state.host_mut()?;
        host.with_session_and_objects(|session, objects, _| {
            fetch.finish(session, objects).map_err(|err| match err {
                TransportError::Rule(r) => ProductError::Rule(r),
                TransportError::Service(i) => ProductError::Intent(i),
                _ => ProductError::InvalidInput,
            })?;
            Ok(())
        })?;
        Ok(true)
    })?;
    if !finished {
        return Ok(false);
    }
    flush_web_namespace(inner).await?;
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        state.emit(ProductEvent::ResourceUpdated {
            target,
            version: Some(version.fact_id()),
        });
        Ok(true)
    })
}

async fn sync_custody_with_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    peer_subject: replica_kernel::Subject,
) -> Result<bool, RuntimeError> {
    let tasks = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(Vec::new());
            }
            let tasks = state.host_mut()?.pending_custody_tasks()?;
            Ok(tasks
                .into_iter()
                .filter(|task| task.actor == CustodyActor::PeerDevice(peer_subject))
                .collect::<Vec<_>>())
        })
        .await?;
    if tasks.is_empty() || !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes;
    let mut changed = false;
    for task in tasks {
        if !inner.is_current_epoch(epoch) || conn.is_closed() {
            break;
        }
        let res: Result<bool, RuntimeError> = async {
            let mut task_changed = false;
            let mut ready_to_verify = true;
            if matches!(
                task.kind,
                CustodyTaskKind::UploadAndVerify | CustodyTaskKind::RepairAndVerify
            ) {
                let (uploaded, upload_changed) =
                    run_custody_upload_task(inner, epoch, conn, &task, max_frame).await?;
                task_changed |= upload_changed;
                ready_to_verify = uploaded;
            }
            if ready_to_verify && inner.is_current_epoch(epoch) && !conn.is_closed() {
                let verify_changed =
                    run_custody_verify_task(inner, epoch, conn, &task, max_frame).await?;
                task_changed |= verify_changed;
            }
            Ok(task_changed)
        }
        .await;
        match res {
            Ok(c) => changed |= c,
            Err(err @ RuntimeError::Repository(_)) => return Err(err),
            Err(_) => {}
        }
    }
    Ok(changed)
}

async fn run_custody_upload_task<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    task: &PendingCustodyTask,
    max_frame: usize,
) -> Result<(bool, bool), RuntimeError> {
    let scope = ReplicaCustodyScope {
        destination: task.key.destination,
        backup: task.backup,
    };
    let Some(opening) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_custody(kernel, scope, max_frame)?))
        })
        .await?
    else {
        return Ok((false, false));
    };
    let client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let Some(mut upload) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let host = state.host_mut()?;
            let mut out = None;
            host.with_session_and_objects(|session, _, caller| {
                out = Some(client.begin_upload(session, caller, task.key.target, task.key.version));
                Ok(())
            })?;
            Ok(Some(out.unwrap()?))
        })
        .await?
    else {
        return Ok((false, false));
    };

    let mut changed = false;
    let mut unavailable = false;
    loop {
        let Some(progress) = inner
            .with_durable_transition(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, objects, caller| {
                    out = Some(upload.advance(session, caller, objects, entropy));
                    Ok(())
                })?;
                Ok(Some(out.unwrap()?))
            })
            .await??
        else {
            return Ok((false, false));
        };
        match progress {
            CustodyUploadProgress::NeedsNetwork => {
                upload = inner
                    .committed_transport(Some(epoch), upload.exchange())
                    .await?;
            }
            CustodyUploadProgress::NeedBodyObject(id) => {
                #[cfg(target_arch = "wasm32")]
                if let Some(ns) = inner.storage_namespace() {
                    local_repository::wasm::prefetch_objects(&ns, &[id]).await?;
                }
                #[cfg(not(target_arch = "wasm32"))]
                let _ = id;
            }
            CustodyUploadProgress::ReceiptRecorded(_) => {
                changed = true;
            }
            CustodyUploadProgress::Unavailable => {
                unavailable = true;
                break;
            }
            CustodyUploadProgress::Complete => break,
        }
    }
    if !inner.is_current_epoch(epoch) {
        return Ok((false, false));
    }
    let (client, receipt) = upload.finish()?;
    if receipt.is_some() {
        changed = true;
    }
    client.finish()?;
    if changed {
        let _ = inner
            .with_committed_state(|state| {
                if state.sync_state.is_current_epoch(epoch) {
                    state.emit(ProductEvent::ResourceUpdated {
                        target: task.key.target,
                        version: Some(task.key.version.fact_id()),
                    });
                }
                Ok(())
            })
            .await;
    }
    Ok((!unavailable, changed))
}

async fn run_custody_verify_task<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    task: &PendingCustodyTask,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    let Some(index) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(
                state
                    .host_mut()?
                    .load_domain_index_key(task.key.target.domain)?,
            ))
        })
        .await?
    else {
        return Ok(false);
    };
    let scope = ReplicaCustodyScope {
        destination: task.key.destination,
        backup: task.backup,
    };
    let Some(opening) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_custody(kernel, scope, max_frame)?))
        })
        .await?
    else {
        return Ok(false);
    };
    let client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let Some(mut fetch) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let host = state.host_mut()?;
            let mut out = None;
            host.with_session_and_objects(|session, _, caller| {
                let proofs = session.cached_resource_seal_proofs(task.key.target)?;
                let check = session.begin_custody_replica_check(
                    caller,
                    task.key.destination,
                    FileReadRequest {
                        target: task.key.target,
                        version: task.key.version.fact_id(),
                        proofs: &proofs,
                    },
                    &index,
                )?;
                out = Some(client.begin_replica_check(session, caller, check));
                Ok(())
            })?;
            Ok(Some(out.unwrap()?))
        })
        .await?
    else {
        return Ok(false);
    };

    let changed = loop {
        let Some(progress) = inner
            .with_durable_transition(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, _, caller| {
                    out = Some(fetch.advance(session, caller, entropy));
                    Ok(())
                })?;
                Ok(Some(out.unwrap()?))
            })
            .await??
        else {
            return Ok(false);
        };
        match progress {
            CustodyCheckProgress::NeedsNetwork => {
                fetch = inner
                    .committed_transport(Some(epoch), fetch.exchange())
                    .await?;
            }
            CustodyCheckProgress::BundleVerified | CustodyCheckProgress::ObjectVerified(_) => {}
            CustodyCheckProgress::Verified(_) | CustodyCheckProgress::Failed(_) => break true,
        }
    };
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    fetch.into_client()?.finish()?;
    if changed {
        let _ = inner
            .with_committed_state(|state| {
                if state.sync_state.is_current_epoch(epoch) {
                    state.emit(ProductEvent::ResourceUpdated {
                        target: task.key.target,
                        version: Some(task.key.version.fact_id()),
                    });
                }
                Ok(())
            })
            .await;
    }
    Ok(changed)
}
