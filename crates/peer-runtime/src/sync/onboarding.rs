use std::collections::BTreeSet;

use iroh::TransportAddr;
use n0_future::task::{AbortOnDropHandle, JoinHandle, spawn};
use n0_future::time::sleep;
use peer_transport::{PairingEnrolleeConnection, TransportError};
use peer_workflows::{
    ClaimerInvitationPhase, ClaimerInvitationStatus, EnrolleePairingOutcome, ProductError,
};
use protocol_types::{AccessDomainId, EndpointId, InvitationId, SpaceId};
use replica_kernel::replication::InvitationClaimResponse;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::peer_addr_for;
use crate::actor::{RuntimeError, RuntimeInner, RuntimeState, wait_for_shutdown};
use crate::cursor::ProductEvent;

enum SingleClaimAttempt {
    Finished(Box<ClaimerInvitationStatus>),
    Transient,
}

async fn claim_single_invitation_endpoint<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    inv_id: InvitationId,
    domain: AccessDomainId,
    space: Option<SpaceId>,
    candidate_count: usize,
    peer_ep: EndpointId,
) -> Result<SingleClaimAttempt, RuntimeError> {
    let local_ep = inner.endpoint.id();
    let timeout = if candidate_count > 1 {
        inner.invitation_entrypoint_timeout()
    } else {
        inner.connect_timeout()
    };
    let addr = peer_addr_for(inner, peer_ep)?;
    let mut shutdown_rx = inner.subscribe_shutdown();
    let (transport, watcher) = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = sleep(timeout) => {
            return Ok(SingleClaimAttempt::Transient);
        }
        res = inner.endpoint.connect_invitation(addr) => match res {
            Ok(pair) => pair,
            Err(_) => return Ok(SingleClaimAttempt::Transient),
        },
    };
    let watch_task = AbortOnDropHandle::new(spawn(watcher));

    let claim_res: Result<ClaimerInvitationStatus, RuntimeError> = async {
        let init = inner
            .with_committed_state(|state| {
                state.invalidate_authoritative_peers();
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
            })
            .await?;

        let challenged = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
            () = sleep(timeout) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
            res = init.exchange_hello() => res?,
        };
        let proving = inner
            .with_committed_state(|state| {
                let host = state.host_mut()?;
                let mut out = None;
                host.with_session_and_objects(|session, _, caller| {
                    out = Some(challenged.prove(session, caller));
                    Ok(())
                })?;
                out.transpose().map_err(Into::into)
            })
            .await?
            .ok_or(RuntimeError::Shutdown)?;

        let claimed = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
            () = sleep(timeout) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
            res = proving.exchange_claim() => res?,
        };

        let status = inner
            .with_committed_state(|state| {
                let profile = state.identity_profile;
                let (not_rejected, mut conn) = {
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        out = Some(claimed.finish(session, caller, profile, entropy));
                        Ok(())
                    })?;
                    let (response, conn) = out.ok_or(RuntimeError::Shutdown)??;
                    let not_rejected = !matches!(response, InvitationClaimResponse::Rejected);
                    (not_rejected, conn)
                };
                conn.close();
                drop(conn);
                if not_rejected {
                    state.pending_invitation_domains.insert(domain);
                    state.peer_backoff.remove(&peer_ep);
                    state.peer_idle.remove(&peer_ep);
                    state.peer_hints.entry(peer_ep).or_default().full_sync = true;
                    state.collect_sync_peers(local_ep);
                } else {
                    state.pending_space_roots.remove(&domain);
                    state.pending_invitation_domains.remove(&domain);
                }
                state.emit(ProductEvent::InvitationUpdated {
                    invitation: inv_id,
                    domain,
                    space,
                });
                Ok::<_, RuntimeError>(state.host_mut()?.claimer_invitation_status(inv_id)?)
            })
            .await?;
        Ok(status)
    }
    .await;

    match claim_res {
        Ok(status) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "transport watcher join completes cleanup regardless of cancellation"
            )]
            let _ = watch_task.await;
            if status.phase != ClaimerInvitationPhase::Rejected {
                inner.reconcile_gossip_topics();
            }
            inner.work_notify.notify_one();
            Ok(SingleClaimAttempt::Finished(Box::new(status)))
        }
        Err(err @ RuntimeError::Repository(_)) | Err(err @ RuntimeError::Shutdown) => {
            drop(watch_task);
            Err(err)
        }
        Err(_err) => {
            drop(watch_task);
            Ok(SingleClaimAttempt::Transient)
        }
    }
}

pub(crate) async fn try_claim_invitation_entrypoints<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    inv_id: InvitationId,
    domain: AccessDomainId,
    space: Option<SpaceId>,
    entrypoints: &[(EndpointId, Vec<TransportAddr>)],
) -> Result<ClaimerInvitationStatus, RuntimeError> {
    let local_ep = inner.endpoint.id();
    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();
    let mut addrs_to_register = Vec::new();
    for (ep, addrs) in entrypoints {
        if *ep == local_ep {
            continue;
        }
        if !addrs.is_empty() {
            addrs_to_register.push((*ep, addrs.clone()));
        }
        if seen.insert(*ep) {
            candidates.push(*ep);
        }
    }
    if !addrs_to_register.is_empty() {
        inner.with_state(|state| {
            for (ep, addrs) in addrs_to_register {
                for addr in addrs {
                    state.record_peer_addr_if_new(ep, addr);
                }
            }
            Ok(())
        })?;
    }

    let candidate_count = candidates.len();
    for ep in candidates {
        match claim_single_invitation_endpoint(inner, inv_id, domain, space, candidate_count, ep)
            .await?
        {
            SingleClaimAttempt::Finished(status) => return Ok(*status),
            SingleClaimAttempt::Transient => {}
        }
    }

    inner
        .with_committed_state(|state| Ok(state.host_mut()?.claimer_invitation_status(inv_id)?))
        .await
}

async fn close_enrollee_slot(
    slot: &mut Option<(EndpointId, PairingEnrolleeConnection, JoinHandle<()>)>,
) {
    if let Some((_, mut conn, watch)) = slot.take() {
        conn.close();
        drop(conn);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "enrollee watcher join completes cleanup after closing connection"
        )]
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
        let connect_timeout = inner.connect_timeout();
        let (transport, watcher) = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
            () = sleep(connect_timeout) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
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
                    state.invalidate_authoritative_peers();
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
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "joining aborted watcher always yields JoinError::Cancelled"
                )]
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

    let Some((_, conn, _)) = slot.as_ref() else {
        return Err(RuntimeError::Transport(TransportError::Finished));
    };
    let poll_resp = match inner.committed_transport(None, conn.poll(max_frame)).await {
        Ok(resp) => resp,
        Err(err) => {
            close_enrollee_slot(&mut slot).await;
            return Err(err.into());
        }
    };

    let outcome = inner
        .with_durable_transition(|state| {
            state.invalidate_authoritative_peers();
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

    if matches!(outcome, EnrolleePairingOutcome::Enrolled(_)) {
        inner.reconcile_gossip_topics();
    }
    if matches!(
        outcome,
        EnrolleePairingOutcome::Enrolled(_) | EnrolleePairingOutcome::Rejected
    ) {
        close_enrollee_slot(&mut slot).await;
    }
    Ok(Some(outcome))
}
