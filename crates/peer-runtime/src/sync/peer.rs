use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::sleep;
use peer_transport::{DeviceConnection, TransportError, exchange_peer_caps};
use peer_workflows::ProductError;
use protocol_types::blind_mailbox::{PeerCapsV1, StorageClass};
use protocol_types::recovery::CustodyActor;
use protocol_types::{AccessDomainId, DomainControlId, EndpointId};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{RuleError, Subject};
use tokio::sync::watch;

use super::control::{drain_outbox_over_link, sync_user_catalog_once, sync_user_control_once};
use super::custody::sync_custody_with_peer;
use super::domain::{
    ResourceSyncOutcome, collect_known_anchors, sync_domain_resources_only, sync_domain_with_peer,
};
use super::peer_addr_for;
use crate::actor::{
    PooledPeerConnection, RuntimeError, RuntimeInner, RuntimeState, flush_web_namespace,
    wait_for_shutdown, wait_for_watch_flag,
};
use crate::cursor::ProductEvent;
use crate::gossip::DomainSyncHint;

const PEER_CAPS_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);

fn is_fatal_peer_sync_error(err: &RuntimeError, link_closed: bool) -> bool {
    link_closed
        || matches!(
            err,
            RuntimeError::Repository(_)
                | RuntimeError::Shutdown
                | RuntimeError::Io(_)
                | RuntimeError::Transport(TransportError::Connection(_))
        )
}

pub(crate) async fn evict_peer_link_if_same<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
    link: &Arc<PooledPeerConnection>,
) {
    let removed = {
        let mut conns = inner.lock_peer_conns();
        if conns
            .get(&peer_ep)
            .is_some_and(|cur| Arc::ptr_eq(cur, link))
        {
            conns.remove(&peer_ep)
        } else {
            None
        }
    };
    if let Some(removed) = removed {
        removed.close().await;
    } else {
        link.close().await;
    }
}

async fn with_peer_link_conn<T>(
    link: &PooledPeerConnection,
    f: impl AsyncFnOnce(&DeviceConnection) -> Result<T, RuntimeError>,
) -> Result<T, RuntimeError> {
    let mut cancel_rx = link.subscribe_cancel();
    let guard = tokio::select! {
        biased;
        _ = wait_for_watch_flag(&mut cancel_rx) => {
            return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
        }
        guard = link.read_conn() => guard,
    };
    let Some(conn) = guard.as_ref() else {
        return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
    };
    tokio::select! {
        biased;
        _ = wait_for_watch_flag(&mut cancel_rx) => {
            Err(RuntimeError::Transport(TransportError::UnexpectedEnd))
        }
        res = f(conn) => res,
    }
}

async fn is_pooled_link_valid<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_subject: Subject,
    link: &Arc<PooledPeerConnection>,
) -> bool {
    if link.epoch != epoch || link.peer_subject != peer_subject || link.is_closed() {
        return false;
    }
    let mut cancel_rx = link.subscribe_cancel();
    let conn_guard = tokio::select! {
        biased;
        _ = wait_for_watch_flag(&mut cancel_rx) => return false,
        guard = link.read_conn() => guard,
    };
    let Some(conn) = conn_guard.as_ref() else {
        return false;
    };
    tokio::select! {
        biased;
        _ = wait_for_watch_flag(&mut cancel_rx) => false,
        res = inner.with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            let kernel = state.session()?.kernel()?;
            Ok(kernel
                .check_device_session(conn.session(), conn.observation())
                .is_ok())
        }) => res.unwrap_or(false),
    }
}

pub(crate) async fn get_or_connect_peer_link<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
    peer_subject: Subject,
) -> Result<Arc<PooledPeerConnection>, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    let existing = {
        let conns = inner.lock_peer_conns();
        conns.get(&peer_ep).cloned()
    };
    if let Some(link) = existing
        && is_pooled_link_valid(inner, epoch, peer_subject, &link).await
    {
        return Ok(link);
    }

    let dial_lock = inner.peer_dial_lock(peer_ep);
    let mut shutdown_rx = inner.subscribe_shutdown();
    let _dial_guard = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        guard = dial_lock.lock() => guard,
    };

    if !inner.is_current_epoch(epoch) {
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    let existing = {
        let conns = inner.lock_peer_conns();
        conns.get(&peer_ep).cloned()
    };
    if let Some(link) = existing {
        if is_pooled_link_valid(inner, epoch, peer_subject, &link).await {
            return Ok(link);
        }
        evict_peer_link_if_same(inner, peer_ep, &link).await;
    }

    let (conn, watch_task) = connect_device_session(inner, epoch, peer_ep, peer_subject).await?;
    let link = PooledPeerConnection::new(epoch, peer_subject, conn, watch_task);
    if !inner.is_current_epoch(epoch) || link.is_closed() {
        link.close().await;
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    let displaced = {
        let mut conns = inner.lock_peer_conns();
        if inner.is_current_epoch(epoch) && !link.is_closed() {
            conns.insert(peer_ep, Arc::clone(&link))
        } else {
            None
        }
    };
    if let Some(old) = displaced {
        old.close().await;
    }
    if !inner.is_current_epoch(epoch) {
        evict_peer_link_if_same(inner, peer_ep, &link).await;
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    Ok(link)
}

pub(super) async fn sync_one_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    epoch: u64,
    peer_ep: EndpointId,
) -> Result<bool, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let Some(mut peer_subject) = resolve_peer_subject(inner, peer_ep) else {
        return Ok(false);
    };
    let hints = inner.take_peer_hints(peer_ep);

    let mut link = match get_or_connect_peer_link(inner, epoch, peer_ep, peer_subject).await {
        Ok(link) => link,
        Err(err) => {
            if !matches!(err, RuntimeError::Rule(RuleError::StaleGeneration)) {
                inner.restore_peer_hints(peer_ep, hints);
            }
            return Err(err);
        }
    };

    let result = Box::pin(async {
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

        if peer_subject.user == local_subject.user && (hints.full_sync || hints.user_sync) {
            let sync_res = with_peer_link_conn(&link, async |conn| {
                sync_user_control_once(inner, epoch, conn).await
            })
            .await?;
            if sync_res {
                changed = true;
            }
            if !inner.is_current_epoch(epoch) {
                return Ok(false);
            }
            ensure_peer_link(inner, epoch, peer_ep, &mut peer_subject, &mut link).await?;
            let cat_res = with_peer_link_conn(&link, async |conn| {
                sync_user_catalog_once(inner, epoch, conn, local_subject.user).await
            })
            .await?;
            if cat_res {
                changed = true;
            }
        }

        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        let need_reconnect = with_peer_link_conn(&link, async |conn| {
            drain_outbox_over_link(inner, epoch, conn, peer_subject).await
        })
        .await?;
        if need_reconnect {
            changed = true;
            ensure_peer_link(inner, epoch, peer_ep, &mut peer_subject, &mut link).await?;
        }

        let pending_inv = inner
            .state
            .lock()
            .map(|s| s.pending_invitation_domains.clone())
            .unwrap_or_default();
        let mut anchors = collect_known_anchors(inner)?;
        anchors.sort_by_key(|(domain, _)| (!pending_inv.contains(domain), *domain));

        if hints.full_sync {
            for (domain, genesis) in anchors {
                if !inner.is_current_epoch(epoch) || link.is_closed() {
                    break;
                }
                let sync_res = with_peer_link_conn(&link, async |conn| {
                    Box::pin(sync_domain_with_peer(
                        inner,
                        epoch,
                        conn,
                        domain,
                        genesis,
                        hints.domains.get(&domain),
                    ))
                    .await
                })
                .await;
                match sync_res {
                    Ok(dom_changed) => changed |= dom_changed,
                    Err(err) if is_fatal_peer_sync_error(&err, link.is_closed()) => {
                        return Err(err);
                    }
                    Err(_) => {} // A remote/domain failure does not block other domains.
                }
            }
        } else {
            let anchor_map: BTreeMap<AccessDomainId, DomainControlId> =
                anchors.into_iter().collect();
            let mut dirty_domains: Vec<(AccessDomainId, DomainSyncHint)> =
                hints.domains.iter().map(|(d, h)| (*d, h.clone())).collect();
            dirty_domains.sort_by_key(|(domain, _)| (!pending_inv.contains(domain), *domain));
            for (domain, dom_hint) in dirty_domains {
                if !inner.is_current_epoch(epoch) || link.is_closed() {
                    break;
                }
                let Some(genesis) = anchor_map.get(&domain).copied() else {
                    continue;
                };
                if dom_hint.control_dirty || dom_hint.catalog_dirty {
                    let sync_res = with_peer_link_conn(&link, async |conn| {
                        Box::pin(sync_domain_with_peer(
                            inner,
                            epoch,
                            conn,
                            domain,
                            genesis,
                            Some(&dom_hint),
                        ))
                        .await
                    })
                    .await;
                    match sync_res {
                        Ok(dom_changed) => changed |= dom_changed,
                        Err(err) if is_fatal_peer_sync_error(&err, link.is_closed()) => {
                            return Err(err);
                        }
                        Err(_) => {}
                    }
                } else if !dom_hint.resources.is_empty() {
                    let outcome = with_peer_link_conn(&link, async |conn| {
                        Box::pin(sync_domain_resources_only(
                            inner,
                            epoch,
                            conn,
                            domain,
                            &dom_hint.resources,
                        ))
                        .await
                    })
                    .await;
                    match outcome {
                        Ok(ResourceSyncOutcome::Done(dom_changed)) => changed |= dom_changed,
                        Ok(ResourceSyncOutcome::NeedFullDomain) => {
                            let sync_res = with_peer_link_conn(&link, async |conn| {
                                Box::pin(sync_domain_with_peer(
                                    inner,
                                    epoch,
                                    conn,
                                    domain,
                                    genesis,
                                    Some(&dom_hint),
                                ))
                                .await
                            })
                            .await;
                            match sync_res {
                                Ok(dom_changed) => changed |= dom_changed,
                                Err(err) if is_fatal_peer_sync_error(&err, link.is_closed()) => {
                                    return Err(err);
                                }
                                Err(_) => {}
                            }
                        }
                        Err(err) if is_fatal_peer_sync_error(&err, link.is_closed()) => {
                            return Err(err);
                        }
                        Err(_) => {}
                    }
                }
            }
        }

        if inner.is_current_epoch(epoch) && !link.is_closed() {
            let custody_res = with_peer_link_conn(&link, async |conn| {
                sync_custody_with_peer(inner, epoch, conn, peer_subject).await
            })
            .await?;
            if custody_res {
                changed = true;
            }
        }
        if inner.is_current_epoch(epoch)
            && !link.is_closed()
            && Box::pin(
                crate::actor::depot::inbound::pull_blind_mailbox_for_peer_best_effort(
                    inner,
                    peer_subject,
                ),
            )
            .await
        {
            changed = true;
        }
        if inner.is_current_epoch(epoch) && !link.is_closed() {
            Box::pin(inner.reconcile_all_private_conversations()).await;
        }
        if inner.is_current_epoch(epoch)
            && !link.is_closed()
            && Box::pin(crate::actor::depot::outbox::flush_blind_outbox_best_effort(
                inner,
            ))
            .await
        {
            changed = true;
        }

        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        if link.is_closed() {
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
    })
    .await;

    let result = match result {
        Err(RuntimeError::Rule(RuleError::StaleGeneration)) => Ok(false),
        other => other,
    };
    if result.is_err() {
        inner.restore_peer_hints(peer_ep, hints);
        evict_peer_link_if_same(inner, peer_ep, &link).await;
    } else if link.is_closed() || !inner.is_current_epoch(epoch) {
        evict_peer_link_if_same(inner, peer_ep, &link).await;
    }
    result
}

fn resolve_peer_subject<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
) -> Option<Subject> {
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

async fn ensure_peer_link<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
    peer_subject: &mut Subject,
    link: &mut Arc<PooledPeerConnection>,
) -> Result<(), RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    let still_valid = if link.is_closed() {
        false
    } else {
        let mut cancel_rx = link.subscribe_cancel();
        let conn_guard = tokio::select! {
            biased;
            _ = wait_for_watch_flag(&mut cancel_rx) => None,
            guard = link.read_conn() => Some(guard),
        };
        if let Some(guard) = conn_guard
            && let Some(conn) = guard.as_ref()
        {
            tokio::select! {
                biased;
                _ = wait_for_watch_flag(&mut cancel_rx) => false,
                res = inner.with_committed_state(|state| {
                    if !state.sync_state.is_current_epoch(epoch) {
                        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
                    }
                    let host = state.host_mut()?;
                    if host.caller().is_err() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort caller refresh before session check; DeviceRetired is handled below"
                        )]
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
                }) => res?,
            }
        } else {
            false
        }
    };
    if still_valid {
        return Ok(());
    }
    let retired = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            state.invalidate_authoritative_peers();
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

    evict_peer_link_if_same(inner, peer_ep, link).await;
    let next_subj = resolve_peer_subject(inner, peer_ep).unwrap_or(*peer_subject);
    *peer_subject = next_subj;
    *link = get_or_connect_peer_link(inner, epoch, peer_ep, *peer_subject).await?;
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) async fn connect_device_session_for_test<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
    peer_subject: Subject,
) -> Result<(DeviceConnection, AbortOnDropHandle<()>), RuntimeError> {
    connect_device_session(inner, epoch, peer_ep, peer_subject).await
}

async fn run_handshake_step<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    T,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    shutdown_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
    fut: impl std::future::Future<Output = Result<T, TransportError>>,
) -> Result<T, RuntimeError> {
    tokio::select! {
        biased;
        _ = wait_for_shutdown(shutdown_rx) => Err(RuntimeError::Shutdown),
        () = sleep(timeout) => Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
        res = inner.committed_transport(Some(epoch), fut) => Ok(res?),
    }
}

pub(super) async fn connect_device_session<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
    peer_subject: Subject,
) -> Result<(DeviceConnection, AbortOnDropHandle<()>), RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Err(RuntimeError::Rule(RuleError::StaleGeneration));
    }
    let addr = peer_addr_for(inner, peer_ep)?;
    let mut shutdown_rx = inner.subscribe_shutdown();
    let connect_timeout = inner.connect_timeout();
    let (transport, watcher) = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = sleep(connect_timeout) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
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
            let host = host.as_ref().ok_or(RuntimeError::NoHost)?;
            let handshake = host.with_local_device_ref(|session, caller, _signer| {
                Ok(transport.begin_device_session(
                    session.kernel()?,
                    caller,
                    profile,
                    peer_subject,
                    entropy,
                ))
            })??;
            Ok(handshake)
        })
        .await?;
    let hello = run_handshake_step(
        inner,
        epoch,
        &mut shutdown_rx,
        connect_timeout,
        handshake.exchange_hello(),
    )
    .await?;
    let proving = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            let host = state.host()?;
            let proving = host.with_local_device_ref(|session, _, signer| {
                Ok(hello.prove(session.kernel()?, signer))
            })??;
            Ok(proving)
        })
        .await?;
    let proof = run_handshake_step(
        inner,
        epoch,
        &mut shutdown_rx,
        connect_timeout,
        proving.exchange_proof(),
    )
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

    let local_caps = inner
        .state
        .lock()
        .map(|s| s.local_peer_caps())
        .unwrap_or(PeerCapsV1 {
            storage_class: StorageClass::Ephemeral,
        });
    let mut caps_shutdown_rx = inner.subscribe_shutdown();
    let caps_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut caps_shutdown_rx) => None,
        () = sleep(PEER_CAPS_EXCHANGE_TIMEOUT) => None,
        res = exchange_peer_caps(&conn, &local_caps) => res.ok(),
    };
    if let Some(remote_caps) = caps_res {
        inner.update_state_if_active(|state| {
            state.record_peer_caps(peer_ep, remote_caps);
        });
    }

    Ok((conn, watch_task))
}
