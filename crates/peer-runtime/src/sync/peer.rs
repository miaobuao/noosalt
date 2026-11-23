use std::collections::BTreeMap;

use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::sleep;
use peer_transport::{DeviceConnection, TransportError};
use peer_workflows::ProductError;
use protocol_types::recovery::CustodyActor;
use protocol_types::{AccessDomainId, DomainControlId, EndpointId};
use replica_kernel::RuleError;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::control::{drain_outbox_over_link, sync_user_catalog_once, sync_user_control_once};
use super::custody::sync_custody_with_peer;
use super::domain::{
    ResourceSyncOutcome, collect_known_anchors, sync_domain_resources_only, sync_domain_with_peer,
};
use super::peer_addr_for;
use crate::actor::{
    PooledPeerConnection, RuntimeError, RuntimeInner, RuntimeState, flush_web_namespace,
    wait_for_shutdown,
};
use crate::cursor::ProductEvent;
use crate::gossip::DomainSyncHint;

pub(super) async fn sync_one_peer<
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
    let hints = inner.take_peer_hints(peer_ep);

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
                match connect_device_session(inner, epoch, peer_ep, peer_subject).await {
                    Ok(pair) => pair,
                    Err(err) => {
                        if !matches!(err, RuntimeError::Rule(RuleError::StaleGeneration)) {
                            inner.restore_peer_hints(peer_ep, hints);
                        }
                        return Err(err);
                    }
                }
            }
        }
        None => match connect_device_session(inner, epoch, peer_ep, peer_subject).await {
            Ok(pair) => pair,
            Err(err) => {
                if !matches!(err, RuntimeError::Rule(RuleError::StaleGeneration)) {
                    inner.restore_peer_hints(peer_ep, hints);
                }
                return Err(err);
            }
        },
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

        let pending_inv = inner
            .state
            .lock()
            .map(|s| s.pending_invitation_domains.clone())
            .unwrap_or_default();
        let mut anchors = collect_known_anchors(inner)?;
        anchors.sort_by_key(|(domain, _)| (!pending_inv.contains(domain), *domain));

        if hints.full_sync {
            for (domain, genesis) in anchors {
                if !inner.is_current_epoch(epoch) || conn.is_closed() {
                    break;
                }
                match Box::pin(sync_domain_with_peer(
                    inner,
                    epoch,
                    &conn,
                    domain,
                    genesis,
                    hints.domains.get(&domain),
                ))
                .await
                {
                    Ok(dom_changed) => changed |= dom_changed,
                    Err(err @ RuntimeError::Repository(_)) => return Err(err),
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
                if !inner.is_current_epoch(epoch) || conn.is_closed() {
                    break;
                }
                let Some(genesis) = anchor_map.get(&domain).copied() else {
                    continue;
                };
                if dom_hint.control_dirty || dom_hint.catalog_dirty {
                    match Box::pin(sync_domain_with_peer(
                        inner,
                        epoch,
                        &conn,
                        domain,
                        genesis,
                        Some(&dom_hint),
                    ))
                    .await
                    {
                        Ok(dom_changed) => changed |= dom_changed,
                        Err(err @ RuntimeError::Repository(_)) => return Err(err),
                        Err(_) => {}
                    }
                } else if !dom_hint.resources.is_empty() {
                    match Box::pin(sync_domain_resources_only(
                        inner,
                        epoch,
                        &conn,
                        domain,
                        &dom_hint.resources,
                    ))
                    .await
                    {
                        Ok(ResourceSyncOutcome::Done(dom_changed)) => changed |= dom_changed,
                        Ok(ResourceSyncOutcome::NeedFullDomain) => {
                            match Box::pin(sync_domain_with_peer(
                                inner,
                                epoch,
                                &conn,
                                domain,
                                genesis,
                                Some(&dom_hint),
                            ))
                            .await
                            {
                                Ok(dom_changed) => changed |= dom_changed,
                                Err(err @ RuntimeError::Repository(_)) => return Err(err),
                                Err(_) => {}
                            }
                        }
                        Err(err @ RuntimeError::Repository(_)) => return Err(err),
                        Err(_) => {}
                    }
                }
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
    })
    .await;

    let result = match result {
        Err(RuntimeError::Rule(RuleError::StaleGeneration)) => Ok(false),
        other => other,
    };
    if result.is_err() {
        inner.restore_peer_hints(peer_ep, hints);
    }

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

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) async fn connect_device_session_for_test<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_ep: EndpointId,
    peer_subject: replica_kernel::Subject,
) -> Result<(DeviceConnection, AbortOnDropHandle<()>), RuntimeError> {
    connect_device_session(inner, epoch, peer_ep, peer_subject).await
}

pub(super) async fn connect_device_session<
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
    let hello = inner
        .committed_transport(Some(epoch), handshake.exchange_hello())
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
