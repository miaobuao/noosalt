use peer_transport::{DeviceConnection, TransportError, UserControlFetchProgress};
use peer_workflows::{IntentError, OutboxPhase, ProductError};
use protocol_types::control::ControlScope;
use replica_kernel::RuleError;
use replica_kernel::replication::{
    ManagementSubmitRequest, ManagementSubmitResponse, ReplicaUserCatalogResponse,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use crate::actor::{RuntimeError, RuntimeInner, RuntimeState, flush_web_namespace};
use crate::cursor::ProductEvent;
use crate::gossip::SyncHintKind;

pub(super) async fn sync_user_control_once<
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
    let client = inner.epoch_transport(epoch, opening.open()).await?;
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
            state.invalidate_authoritative_peers();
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
                fetch = inner.epoch_transport(epoch, fetch.exchange()).await?;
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
    let finished = inner.with_state(|state| {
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
    })?;
    if finished {
        flush_web_namespace(inner).await?;
        inner.reconcile_gossip_topics();
    }
    Ok(finished)
}

pub(super) async fn sync_user_catalog_once<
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
    let mut client = inner.epoch_transport(epoch, opening.open()).await?;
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
        let (next_client, page) = inner.epoch_transport(epoch, fut).await?;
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

pub(super) async fn drain_outbox_over_link<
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
    let mut accepted_domains = Vec::new();
    let mut accepted_user = false;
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
                state.invalidate_authoritative_peers();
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
            &resp,
            ManagementSubmitResponse::AcceptedUser(_) | ManagementSubmitResponse::AcceptedDomain(_)
        );
        if let ManagementSubmitResponse::AcceptedDomain(rec) = &resp
            && let ControlScope::Domain(domain) = rec.request.body.scope
        {
            accepted_domains.push(domain);
        }
        if matches!(&resp, ManagementSubmitResponse::AcceptedUser(_)) {
            accepted_user = true;
        }

        let applied = inner
            .with_durable_transition(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                state.invalidate_authoritative_peers();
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
    if !accepted_domains.is_empty() || accepted_user {
        inner.reconcile_gossip_topics();
        for domain in accepted_domains {
            inner.notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
        }
        if accepted_user {
            inner.notify_user_gossip();
        }
    }
    Ok(changed_control)
}
