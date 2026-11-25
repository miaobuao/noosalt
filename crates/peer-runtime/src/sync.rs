use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use iroh::{EndpointAddr, PublicKey, TransportAddr};
use n0_future::task::AbortOnDropHandle;
use n0_future::time::{Instant, sleep};
use peer_workflows::{ClaimerInvitationPhase, EnrolleePairingPhase};
use protocol_types::{AccessDomainId, EndpointId, InvitationId};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use crate::actor::{IDLE_BACKOFF_MAX, RuntimeError, RuntimeInner, wait_for_shutdown};
use crate::cursor::SyncCompletion;

mod control;
mod custody;
mod domain;
mod onboarding;
pub(crate) mod peer;
mod resources;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use peer::connect_device_session_for_test;

pub(crate) use domain::fetch_specific_file_body;
pub(crate) use onboarding::{poll_enrollee_once, try_claim_invitation_entrypoints};

const MAX_CONCURRENT_PEER_SYNCS: usize = 8;
const PENDING_INVITATION_IDLE_CAP: Duration = Duration::from_secs(2);
const INVITATION_RETRY_MAX: Duration = Duration::from_secs(15);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainSyncPhase {
    Idle,
    WaitingPeer,
    WaitingHost,
    Connecting,
    SyncingMetadata,
    SyncingBodies,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSyncProgress {
    pub domain: AccessDomainId,
    pub phase: DomainSyncPhase,
    pub meta_done: u64,
    pub meta_total: u64,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

fn next_invitation_retry_delay(base: Duration, failures: u32) -> Duration {
    let cap = INVITATION_RETRY_MAX.max(base);
    let shift = failures.saturating_sub(1).min(4);
    1_u32
        .checked_shl(shift)
        .and_then(|mult| base.checked_mul(mult))
        .unwrap_or(cap)
        .min(cap)
}

pub(crate) fn parse_transport_addr(raw: &str) -> Option<TransportAddr> {
    if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
        Some(TransportAddr::Ip(sock))
    } else if let Ok(relay) = raw.parse::<iroh::RelayUrl>() {
        Some(TransportAddr::Relay(relay))
    } else {
        None
    }
}

fn next_backoff_delay(base: Duration, failures: u32) -> Duration {
    let cap = BACKOFF_MAX.max(base);
    let shift = failures.saturating_sub(1).min(6);
    1_u32
        .checked_shl(shift)
        .and_then(|mult| base.checked_mul(mult))
        .unwrap_or(cap)
        .min(cap)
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
    earliest_inv_due: Option<Instant>,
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

    let known_peers = guard.authoritative_peer_endpoints();
    let has_remote_peers = known_peers.iter().any(|ep| *ep != local_ep);
    let earliest_failure = known_peers
        .iter()
        .filter(|ep| **ep != local_ep)
        .filter_map(|ep| guard.peer_backoff.get(ep).map(|(_, at)| *at))
        .min();

    let mut sleep_dur = poll_interval;
    let pending_inv = !guard.pending_invitation_domains.is_empty();
    if has_remote_peers
        && in_flight_empty
        && guard.sync_state.pending().is_empty()
        && guard.sync_state.in_flight().is_empty()
    {
        let mut all_delayed = true;
        let mut earliest_peer_due: Option<Instant> = None;
        for ep in known_peers.iter().filter(|ep| **ep != local_ep) {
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
            let cap = if pending_inv {
                PENDING_INVITATION_IDLE_CAP
            } else {
                IDLE_BACKOFF_MAX.max(poll_interval)
            };
            sleep_dur = due.saturating_duration_since(now).max(min_sleep).min(cap);
        }
    }
    if pending_inv {
        sleep_dur = sleep_dur.min(PENDING_INVITATION_IDLE_CAP);
    }
    if let Some(fail_due) = earliest_failure {
        let fail_wait = if fail_due > now {
            fail_due.saturating_duration_since(now).max(min_sleep)
        } else {
            min_sleep
        };
        sleep_dur = sleep_dur.min(fail_wait);
    }
    if let Some(inv_due) = earliest_inv_due {
        let inv_wait = if inv_due > now {
            inv_due.saturating_duration_since(now).max(min_sleep)
        } else {
            min_sleep
        };
        sleep_dur = sleep_dur.min(inv_wait);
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
    type SyncTaskHandle = AbortOnDropHandle<(u64, EndpointId, Result<bool, RuntimeError>)>;
    let mut in_flight: FuturesUnordered<SyncTaskHandle> = FuturesUnordered::new();
    let mut aux_tasks: FuturesUnordered<AbortOnDropHandle<()>> = FuturesUnordered::new();
    let mut enrollee_backoff: Option<(u32, Instant)> = None;
    let mut inv_backoff: BTreeMap<InvitationId, (u32, Instant)> = BTreeMap::new();
    let mut last_wake_seq: u64 = 0;

    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        // Peer discovery and identity stages must start from a committed
        // host, not an enrolment or control transition still in flight.
        if inner.with_committed_state(|_| Ok(())).await.is_err() {
            break;
        }
        let (poll_interval, current_epoch, wake_seq) = inner
            .state
            .lock()
            .map(|s| (s.poll_interval, s.sync_state.epoch(), s.sync_wake_seq))
            .unwrap_or((Duration::from_secs(10), 0, last_wake_seq));
        if wake_seq != last_wake_seq {
            inv_backoff.clear();
            last_wake_seq = wake_seq;
        }

        // Evict stale-epoch or already-closed pooled connections without nesting locks.
        {
            let stale: Vec<_> = {
                let mut conns = inner.lock_peer_conns();
                let keys: Vec<_> = conns
                    .iter()
                    .filter(|(_, pooled)| pooled.epoch != current_epoch || pooled.is_closed())
                    .map(|(ep, _)| *ep)
                    .collect();
                keys.into_iter()
                    .filter_map(|ep| conns.remove(&ep))
                    .collect()
            };
            for pooled in stale {
                pooled.try_close_or_spawn();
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
                        let base = inner.backoff_base();
                        enrollee_backoff = Some((
                            failures,
                            Instant::now() + next_backoff_delay(base, failures),
                        ));
                    }
                }
            }
        } else {
            enrollee_backoff = None;
        }

        // 1b. Retry persisted offline-imported invitations across their candidate entrypoints.
        let pending_imports = inner
            .with_committed_state(|state| {
                let Some(host) = state.host.as_mut() else {
                    return Ok(Vec::new());
                };
                if host.caller().is_err() {
                    return Ok(Vec::new());
                }
                let list = host.list_claimer_invitations()?;
                Ok(list
                    .into_iter()
                    .filter(|rec| rec.status.phase == ClaimerInvitationPhase::Imported)
                    .collect::<Vec<_>>())
            })
            .await
            .unwrap_or_default();
        inv_backoff.retain(|id, _| pending_imports.iter().any(|r| r.status.invitation == *id));
        for rec in pending_imports {
            if *shutdown_rx.borrow() || inner.is_shutdown() {
                break;
            }
            let inv_id = rec.status.invitation;
            let now = Instant::now();
            if inv_backoff
                .get(&inv_id)
                .is_some_and(|(_, retry_at)| *retry_at > now)
            {
                continue;
            }
            let parsed_eps: Vec<(EndpointId, Vec<TransportAddr>)> = rec
                .entrypoints
                .into_iter()
                .map(|(ep, raw)| {
                    let addrs = raw.iter().filter_map(|s| parse_transport_addr(s)).collect();
                    (ep, addrs)
                })
                .collect();
            match try_claim_invitation_entrypoints(
                &inner,
                inv_id,
                rec.status.domain,
                rec.status.space,
                &parsed_eps,
            )
            .await
            {
                Ok(status) if status.phase == ClaimerInvitationPhase::Imported => {
                    let failures = inv_backoff
                        .get(&inv_id)
                        .map(|(n, _)| *n)
                        .unwrap_or(0)
                        .saturating_add(1);
                    let delay =
                        next_invitation_retry_delay(inner.invitation_retry_base(), failures);
                    inv_backoff.insert(inv_id, (failures, Instant::now() + delay));
                }
                Ok(_) => {
                    inv_backoff.remove(&inv_id);
                }
                Err(RuntimeError::Repository(_)) | Err(RuntimeError::Shutdown) => break,
                Err(_) => {
                    let failures = inv_backoff
                        .get(&inv_id)
                        .map(|(n, _)| *n)
                        .unwrap_or(0)
                        .saturating_add(1);
                    let delay =
                        next_invitation_retry_delay(inner.invitation_retry_base(), failures);
                    inv_backoff.insert(inv_id, (failures, Instant::now() + delay));
                }
            }
        }
        let earliest_inv_due = inv_backoff.values().map(|(_, at)| *at).min();

        // 2. Gather ready peers when unlocked and launch up to MAX_CONCURRENT_PEER_SYNCS.
        let local_ep = inner.endpoint.id();
        inner.update_state_if_active(|state| {
            let unlocked = state.host.as_ref().is_some_and(|h| h.caller().is_ok());
            let launchable = state
                .sync_state
                .pending()
                .iter()
                .filter(|ep| !state.sync_state.in_flight().contains_key(ep))
                .count();
            if unlocked && launchable < MAX_CONCURRENT_PEER_SYNCS {
                state.collect_sync_peers_with_backoff(local_ep, true);
            }
        });

        while in_flight.len() < MAX_CONCURRENT_PEER_SYNCS {
            let Some((epoch, peer_ep)) = next_sync_task(&inner) else {
                break;
            };
            let task_inner = Arc::clone(&inner);
            in_flight.push(AbortOnDropHandle::new(n0_future::task::spawn(async move {
                let mut sd = task_inner.subscribe_shutdown();
                let res = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut sd) => Err(RuntimeError::Shutdown),
                    res = Box::pin(peer::sync_one_peer(&task_inner, epoch, peer_ep)) => res,
                };
                (epoch, peer_ep, res)
            })));
        }

        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }

        let next_sleep = compute_next_sleep(
            &inner,
            poll_interval,
            has_pending_enrollee,
            enrollee_backoff,
            earliest_inv_due,
            in_flight.is_empty(),
        );

        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            Some(join_res) = in_flight.next(), if !in_flight.is_empty() => {
                if let Ok((epoch, peer_ep, res)) = join_res {
                    inner.update_state_if_active(|state| {
                        let poll_interval = state.poll_interval;
                        let completion = state.sync_state.complete_sync(epoch, peer_ep);
                        if completion == SyncCompletion::Completed {
                            match res {
                                Ok(changed) => {
                                    state.peer_backoff.remove(&peer_ep);
                                    if changed
                                        || state.sync_state.pending().contains(&peer_ep)
                                        || state.peer_hints.contains_key(&peer_ep)
                                    {
                                        state.peer_idle.remove(&peer_ep);
                                    } else {
                                        let streak = state
                                            .peer_idle
                                            .get(&peer_ep)
                                            .map(|(n, _)| *n)
                                            .unwrap_or(0)
                                            .saturating_add(1);
                                        let delay = if state.pending_invitation_domains.is_empty() {
                                            next_idle_delay(poll_interval, streak)
                                        } else {
                                            next_idle_delay(
                                                poll_interval.min(PENDING_INVITATION_IDLE_CAP),
                                                streak,
                                            )
                                            .min(PENDING_INVITATION_IDLE_CAP)
                                        };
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
                                    let delay = next_backoff_delay(state.backoff_base, failures);
                                    state
                                        .peer_backoff
                                        .insert(peer_ep, (failures, Instant::now() + delay));
                                    if has_unrelayed_domain_outbox_for_endpoint(state, peer_ep) {
                                        let task_inner = Arc::clone(&inner);
                                        aux_tasks.push(AbortOnDropHandle::new(n0_future::task::spawn(async move {
                                            let mut sd = task_inner.subscribe_shutdown();
                                            tokio::select! {
                                                biased;
                                                _ = wait_for_shutdown(&mut sd) => {}
                                                res = Box::pin(
                                                    crate::actor::depot::outbox::relay_pending_outbox_via_blind_mailbox_inner(
                                                        &task_inner,
                                                    ),
                                                ) => {
                                                    #[expect(
                                                        clippy::let_underscore_must_use,
                                                        reason = "best-effort offline outbox relay on peer sync failure"
                                                    )]
                                                    let _ = res;
                                                }
                                            }
                                        })));
                                    }
                                }
                            }
                        }
                    });
                }
            }
            Some(_) = aux_tasks.next(), if !aux_tasks.is_empty() => {}
            () = inner.work_notify.notified() => {}
            () = sleep(next_sleep) => {}
        }
    }

    for task in &in_flight {
        task.abort();
    }
    while in_flight.next().await.is_some() {}
    for task in &aux_tasks {
        task.abort();
    }
    while aux_tasks.next().await.is_some() {}
    inner.close_all_peer_connections().await;
}

fn has_unrelayed_domain_outbox_for_endpoint<R: InstallationRepository, O: ObjectRepository>(
    state: &mut crate::actor::RuntimeState<R, O>,
    peer_ep: EndpointId,
) -> bool {
    state.hydrate_blind_cursor_state();
    let crate::actor::RuntimeState {
        host,
        blind_cursor_state,
        ..
    } = state;
    let Some(host) = host.as_mut() else {
        return false;
    };
    let Ok(ops) = host.pending_outbox_operations(None) else {
        return false;
    };
    for op in ops {
        if blind_cursor_state.blind_relayed_outbox.contains_key(&op) {
            continue;
        }
        let Ok(status) = host.outbox_status(op) else {
            continue;
        };
        if status.phase != peer_workflows::OutboxPhase::Prepared {
            continue;
        }
        let protocol_types::control::ControlScope::Domain(domain) = status.scope else {
            continue;
        };
        let Ok(session) = host.host().session() else {
            continue;
        };
        let Ok(kernel) = session.kernel() else {
            continue;
        };
        if let Ok(manager) = kernel.authority(domain).and_then(|auth| auth.manager())
            && kernel
                .identity(manager.host.user)
                .ok()
                .and_then(|id| id.current_device(manager.host.device).ok())
                .is_some_and(|dev| dev.registration().endpoint == peer_ep)
        {
            return true;
        }
    }
    false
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
