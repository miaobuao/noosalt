use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use n0_future::time::sleep;
use peer_transport::{TransportError, call_blind_mailbox};
use protocol_types::blind_mailbox::{
    BlindEnvelopeV1, BlindMailboxRequestV1, BlindMailboxResponseV1, BlindRejectReason,
    DEFAULT_BLIND_TTL_SECS, StorageClass,
};
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, EndpointId, UserId};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{RuleError, Subject};

use super::super::state::{RuntimeInner, wait_for_shutdown, wait_for_watch_flag};
use super::super::types::RuntimeError;
use super::routing::{CustodianCandidate, rank_custodians};
use crate::gossip::REALTIME_GOSSIP_MAX_PAYLOAD_BYTES;
use crate::sync;

pub(crate) const DIRECT_PUSH_AUDIENCE_THRESHOLD: usize = 8;
pub(crate) const MAX_CONCURRENT_BLIND_DIRECT_SENDS: usize = 8;
pub(crate) const BLIND_DEPOT_CALL_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const BLIND_DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const BLIND_CUSTODIAN_REPLICATION_FACTOR: usize = 3;

pub(crate) fn default_ttl_ms() -> u64 {
    DEFAULT_BLIND_TTL_SECS.saturating_mul(1000)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct EnvelopeDeliveryOutcome {
    pub(crate) delivered_users: BTreeSet<UserId>,
    pub(crate) stored_custodians: usize,
    pub(crate) all_recipients_covered: bool,
}

fn is_retryable_blind_transport_error(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::Connect(_)
            | TransportError::Connection(_)
            | TransportError::Write(_)
            | TransportError::ReadExact(_)
            | TransportError::Read(_)
            | TransportError::ReadToEnd(_)
            | TransportError::Finish(_)
            | TransportError::UnexpectedEnd
            | TransportError::WriteZero
    )
}

fn is_retryable_link_connect_error(err: &RuntimeError, retry_timeout: bool) -> bool {
    match err {
        RuntimeError::Rule(RuleError::StaleGeneration) => true,
        RuntimeError::Transport(t_err) => is_retryable_blind_transport_error(t_err),
        RuntimeError::Io(std::io::ErrorKind::TimedOut) => retry_timeout,
        _ => false,
    }
}

pub(crate) async fn call_blind_depot_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    peer_ep: EndpointId,
    request: &BlindMailboxRequestV1,
) -> Result<BlindMailboxResponseV1, RuntimeError> {
    Box::pin(call_blind_depot_peer_inner(
        inner,
        peer_subject,
        peer_ep,
        request,
        None,
    ))
    .await
}

async fn call_blind_depot_peer_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    peer_ep: EndpointId,
    request: &BlindMailboxRequestV1,
    connect_cap: Option<Duration>,
) -> Result<BlindMailboxResponseV1, RuntimeError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let deadline = sleep(BLIND_DEPOT_CALL_TIMEOUT);
    futures_util::pin_mut!(deadline);
    let retry_timeout = connect_cap.is_none();

    for attempt in 0_u8..2 {
        let current_epoch = inner.current_epoch();
        let link = match tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
            () = &mut deadline => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
            () = async {
                match connect_cap {
                    Some(cap) => sleep(cap).await,
                    None => std::future::pending::<()>().await,
                }
            }, if connect_cap.is_some() => {
                return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
            }
            res = sync::peer::get_or_connect_peer_link(inner, current_epoch, peer_ep, peer_subject) => res,
        } {
            Ok(link) => link,
            Err(err)
                if attempt == 0
                    && !*shutdown_rx.borrow()
                    && !inner.is_shutdown()
                    && is_retryable_link_connect_error(&err, retry_timeout) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };

        let mut cancel_rx = link.subscribe_cancel();
        let call_res = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
                return Err(RuntimeError::Shutdown);
            }
            () = &mut deadline => {
                sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
                return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
            }
            _ = wait_for_watch_flag(&mut cancel_rx) => None,
            conn_guard = link.read_conn() => {
                if let Some(conn) = conn_guard.as_ref() {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_rx) => {
                            drop(conn_guard);
                            sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
                            return Err(RuntimeError::Shutdown);
                        }
                        () = &mut deadline => {
                            drop(conn_guard);
                            sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
                            return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
                        }
                        _ = wait_for_watch_flag(&mut cancel_rx) => None,
                        res = call_blind_mailbox(conn, request) => Some(res),
                    }
                } else {
                    None
                }
            }
        };

        let Some(call_res) = call_res else {
            sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
            if attempt == 0
                && inner.is_current_epoch(current_epoch)
                && !*shutdown_rx.borrow()
                && !inner.is_shutdown()
            {
                continue;
            }
            return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
        };

        match call_res {
            Ok(resp) => {
                if matches!(
                    resp,
                    BlindMailboxResponseV1::Rejected {
                        reason: BlindRejectReason::NotCustodian
                    }
                ) {
                    inner.update_state_if_active(|state| {
                        state.mark_peer_not_custodian(peer_ep);
                    });
                }
                if link.is_closed() {
                    sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
                }
                return Ok(resp);
            }
            Err(err) => {
                sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
                if attempt == 0
                    && is_retryable_blind_transport_error(&err)
                    && inner.is_current_epoch(current_epoch)
                {
                    continue;
                }
                return Err(err.into());
            }
        }
    }

    Err(RuntimeError::Transport(TransportError::UnexpectedEnd))
}

#[expect(
    clippy::too_many_arguments,
    reason = "continuous L2 propagation orchestrates direct/mesh delivery, durable custody, and DepotHint emission"
)]
pub(crate) async fn propagate_blind_envelope<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    parent_domain: AccessDomainId,
    topic_domain: AccessDomainId,
    envelope: BlindEnvelopeV1,
    routing_key: [u8; 32],
    audience_users: &[UserId],
    user_targets: &[(UserId, Vec<(Subject, EndpointId)>)],
    all_custodians: &[CustodianCandidate],
) -> EnvelopeDeliveryOutcome {
    let mut outcome = EnvelopeDeliveryOutcome::default();
    if user_targets.is_empty() {
        outcome.all_recipients_covered = true;
        return outcome;
    }

    let wire_len = envelope.to_canonical_bytes().len();
    let use_mesh = user_targets.len() > DIRECT_PUSH_AUDIENCE_THRESHOLD
        && wire_len <= REALTIME_GOSSIP_MAX_PAYLOAD_BYTES
        && inner.gossip_neighbor_count(topic_domain) > 0;

    let mut failed_direct_endpoints = BTreeSet::new();
    let need_custody;
    if use_mesh {
        let mesh_delivered = inner
            .publish_blind_broadcast(topic_domain, envelope.clone())
            .await;
        if mesh_delivered > 0 {
            for (user, _) in user_targets {
                outcome.delivered_users.insert(*user);
            }
            // In > 8 groups, some recipients may still be offline; attempt durable custody too
            // whenever durable custodians exist.
            need_custody = !all_custodians.is_empty();
        } else {
            need_custody = true;
            deliver_direct_bounded(
                inner,
                &envelope,
                user_targets,
                &mut outcome.delivered_users,
                &mut failed_direct_endpoints,
            )
            .await;
        }
    } else {
        let all_direct_ok = deliver_direct_bounded(
            inner,
            &envelope,
            user_targets,
            &mut outcome.delivered_users,
            &mut failed_direct_endpoints,
        )
        .await;
        need_custody = !all_direct_ok;
    }

    if need_custody {
        let ranked = rank_custodians(&routing_key, all_custodians, audience_users);
        let req = BlindMailboxRequestV1::StoreEnvelope {
            envelope: envelope.clone(),
        };
        for cand in ranked {
            if outcome.stored_custodians >= BLIND_CUSTODIAN_REPLICATION_FACTOR {
                break;
            }
            if cand.storage_class == StorageClass::Ephemeral
                || failed_direct_endpoints.contains(&cand.endpoint)
            {
                continue;
            }
            let is_ephemeral_now = inner
                .state
                .lock()
                .ok()
                .and_then(|s| s.peer_caps.get(&cand.endpoint).copied())
                .is_some_and(|c| c.storage_class == StorageClass::Ephemeral);
            if is_ephemeral_now {
                continue;
            }
            if let Ok(BlindMailboxResponseV1::Stored {
                boot_epoch, seq, ..
            }) = call_blind_depot_peer(inner, cand.subject, cand.endpoint, &req).await
            {
                outcome.stored_custodians += 1;
                inner.notify_depot_hint(
                    parent_domain,
                    cand.endpoint,
                    boot_epoch,
                    seq,
                    cand.storage_class,
                );
            }
        }
    }

    outcome.all_recipients_covered = user_targets
        .iter()
        .all(|(user, _)| outcome.delivered_users.contains(user))
        || outcome.stored_custodians > 0;
    outcome
}

async fn deliver_direct_bounded<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    envelope: &BlindEnvelopeV1,
    user_targets: &[(UserId, Vec<(Subject, EndpointId)>)],
    delivered_users: &mut BTreeSet<UserId>,
    failed_direct_endpoints: &mut BTreeSet<EndpointId>,
) -> bool {
    let mut flat_targets: Vec<(UserId, Subject, EndpointId)> = Vec::new();
    let mut pending_counts = std::collections::BTreeMap::new();
    for (user, devs) in user_targets {
        pending_counts.insert(*user, devs.len());
        for &(subj, ep) in devs {
            flat_targets.push((*user, subj, ep));
        }
    }

    let req = BlindMailboxRequestV1::DeliverDirect {
        envelope: envelope.clone(),
    };
    let mut pending = flat_targets.into_iter();
    let mut in_flight = FuturesUnordered::new();

    for _ in 0..MAX_CONCURRENT_BLIND_DIRECT_SENDS {
        let Some((user, subj, ep)) = pending.next() else {
            break;
        };
        in_flight.push(send_direct_blind_push(inner, user, subj, ep, &req));
    }

    let mut failed_users = BTreeSet::new();
    let mut delivered_device_counts: std::collections::BTreeMap<UserId, usize> =
        std::collections::BTreeMap::new();
    while let Some((user, ep, ok)) = in_flight.next().await {
        if ok {
            let count = delivered_device_counts.entry(user).or_insert(0);
            *count += 1;
        } else {
            failed_users.insert(user);
            failed_direct_endpoints.insert(ep);
        }
        if let Some((next_user, subj, ep)) = pending.next() {
            in_flight.push(send_direct_blind_push(inner, next_user, subj, ep, &req));
        }
    }

    for (user, needed) in &pending_counts {
        if !failed_users.contains(user)
            && delivered_device_counts.get(user).copied().unwrap_or(0) == *needed
        {
            delivered_users.insert(*user);
        }
    }
    failed_users.is_empty() && delivered_users.len() == pending_counts.len()
}

async fn send_direct_blind_push<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    user: UserId,
    subj: Subject,
    ep: EndpointId,
    req: &BlindMailboxRequestV1,
) -> (UserId, EndpointId, bool) {
    let ok = matches!(
        Box::pin(call_blind_depot_peer_inner(
            inner,
            subj,
            ep,
            req,
            Some(BLIND_DIRECT_CONNECT_TIMEOUT),
        ))
        .await,
        Ok(BlindMailboxResponseV1::Delivered { .. })
    );
    (user, ep, ok)
}
