use std::collections::BTreeSet;

use futures_util::stream::{FuturesUnordered, StreamExt};
use n0_future::time::sleep;
use peer_transport::{
    EncodedMemberChannelFrame, MemberChannelIncoming, TransportError, encode_member_channel_frame,
    send_encoded_member_channel_frame,
};
use peer_workflows::{CustodyReplicaPhase, FileProtectionPhase, ProductError};
use protocol_types::conversation::MemberChannelFrameV1;
use protocol_types::{AccessDomainId, EndpointId, ResourceRef, UserId};
use replica_kernel::Subject;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use tokio::sync::watch;

use super::RuntimeHandle;
use super::state::{RuntimeInner, wait_for_shutdown, wait_for_watch_flag};
use super::types::{
    MAX_REALTIME_FANOUT_CONCURRENCY, MEMBER_CHANNEL_SEND_TIMEOUT, ResourceDeliveryStatus,
    RuntimeError,
};
use crate::cursor::ProductEvent;
use crate::sync;

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub async fn resource_delivery_status_committed(
        &self,
        target: ResourceRef,
    ) -> Result<ResourceDeliveryStatus, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let replicated_users: Vec<UserId> = state
                    .replicated_resources
                    .get(&(target.domain, target.resource))
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();

                let host = state.host_mut()?;
                let local_user = host.status().subject.ok_or(RuntimeError::NoHost)?.user;

                let (latest_version, latest_author_user) = {
                    let history = host.list_file_history(target)?;
                    let latest = history
                        .current
                        .and_then(|cur| history.versions.iter().find(|entry| entry.version == cur));
                    (history.current, latest.map(|entry| entry.author.user))
                };

                if latest_author_user.is_some_and(|author| author != local_user) {
                    return Ok(ResourceDeliveryStatus::Delivered);
                }

                let mut any_custodian_replicated = false;
                {
                    let kernel = host.host().session()?.kernel()?;
                    let auth = kernel.authority(target.domain)?;
                    auth.can_read_content(local_user)?;
                    for peer_user in replicated_users {
                        if peer_user == local_user {
                            continue;
                        }
                        if auth.can_read_content(peer_user).is_ok() {
                            return Ok(ResourceDeliveryStatus::Delivered);
                        }
                        any_custodian_replicated = true;
                    }
                }

                if let Some(version) = latest_version
                    && let Ok(status) = host.file_protection_status(target, version)
                    && (status.phase == FileProtectionPhase::ExtraReplicaVerified
                        || status
                            .replicas
                            .iter()
                            .any(|r| r.phase == CustodyReplicaPhase::ReplicaVerified))
                {
                    return Ok(ResourceDeliveryStatus::CustodianStored);
                }

                if any_custodian_replicated {
                    Ok(ResourceDeliveryStatus::CustodianStored)
                } else {
                    Ok(ResourceDeliveryStatus::Pending)
                }
            })
            .await
    }

    pub async fn send_member_channel_message(
        &self,
        parent_domain: AccessDomainId,
        recipient_users: Vec<UserId>,
        app_id: String,
        channel: String,
        payload: Vec<u8>,
    ) -> Result<usize, RuntimeError> {
        let (frame, peers) = self
            .inner
            .with_committed_state(move |state| {
                let host = state.host_mut()?;
                let (local, peers) = host.with_session_and_objects(|session, _, caller| {
                    let kernel = session.kernel()?;
                    let local = kernel.caller_subject(caller)?;
                    let auth = kernel.authority(parent_domain)?;
                    auth.can_read_content(local.user)?;

                    let mut unique_recipients = BTreeSet::new();
                    for user in recipient_users {
                        auth.can_read_content(user)?;
                        unique_recipients.insert(user);
                    }

                    let mut peers = Vec::new();
                    for user in unique_recipients {
                        let Ok(identity) = kernel.identity(user) else {
                            continue;
                        };
                        for dev in identity.active_devices()? {
                            let subj = dev.registration().subject;
                            if subj != local {
                                peers.push((subj, dev.registration().endpoint));
                            }
                        }
                    }
                    Ok((local, peers))
                })?;

                let frame = MemberChannelFrameV1 {
                    parent_domain,
                    app_id,
                    channel,
                    sender_subject: local,
                    payload,
                };
                frame
                    .validate()
                    .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
                Ok((frame, peers))
            })
            .await?;

        if peers.is_empty() {
            return Ok(0);
        }
        let encoded = encode_member_channel_frame(&frame)?;

        let mut pending = peers.into_iter();
        let mut in_flight = FuturesUnordered::new();
        for _ in 0..MAX_REALTIME_FANOUT_CONCURRENCY {
            let Some((peer_subject, peer_ep)) = pending.next() else {
                break;
            };
            in_flight.push(send_member_channel_to_peer(
                &self.inner,
                parent_domain,
                peer_subject,
                peer_ep,
                &encoded,
            ));
        }

        let mut shutdown_rx = self.inner.subscribe_shutdown();
        let fanout_deadline = sleep(MEMBER_CHANNEL_SEND_TIMEOUT);
        futures_util::pin_mut!(fanout_deadline);
        let mut sent = 0_usize;
        while !in_flight.is_empty() {
            let next_res = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                () = &mut fanout_deadline => break,
                res = in_flight.next() => res,
            };
            match next_res {
                Some(Ok(())) => {
                    sent += 1;
                }
                Some(Err(_)) => {}
                None => break,
            }
            if let Some((peer_subject, peer_ep)) = pending.next() {
                in_flight.push(send_member_channel_to_peer(
                    &self.inner,
                    parent_domain,
                    peer_subject,
                    peer_ep,
                    &encoded,
                ));
            }
        }
        Ok(sent)
    }
}

async fn send_member_channel_to_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    parent_domain: AccessDomainId,
    peer_subject: Subject,
    peer_ep: EndpointId,
    encoded: &EncodedMemberChannelFrame,
) -> Result<(), RuntimeError> {
    if !inner.is_peer_domain_authorized(parent_domain, peer_subject) {
        return Err(RuntimeError::Product(ProductError::Rule(
            replica_kernel::RuleError::NotAuthorized,
        )));
    }
    let current_epoch = inner.current_epoch();
    let mut shutdown_rx = inner.subscribe_shutdown();
    let deadline = sleep(MEMBER_CHANNEL_SEND_TIMEOUT);
    futures_util::pin_mut!(deadline);

    let link = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = &mut deadline => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
        res = sync::peer::get_or_connect_peer_link(inner, current_epoch, peer_ep, peer_subject) => res?,
    };

    let mut cancel_rx = link.subscribe_cancel();
    let send_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
            return Err(RuntimeError::Shutdown);
        }
        () = &mut deadline => {
            sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
            return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
        }
        _ = wait_for_watch_flag(&mut cancel_rx) => {
            Err(TransportError::UnexpectedEnd)
        }
        conn_guard = link.read_conn() => {
            let Some(conn) = conn_guard.as_ref() else {
                drop(conn_guard);
                sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
            };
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
                _ = wait_for_watch_flag(&mut cancel_rx) => Err(TransportError::UnexpectedEnd),
                res = send_encoded_member_channel_frame(conn, encoded) => res,
            }
        }
    };

    match send_res {
        Ok(()) => {
            if link.is_closed() || !inner.is_peer_domain_authorized(parent_domain, peer_subject) {
                sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
            }
            Ok(())
        }
        Err(err) => {
            sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
            Err(err.into())
        }
    }
}

pub(super) async fn handle_incoming_member_channel_stream<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    mut cancel_rx: watch::Receiver<bool>,
    mut incoming: MemberChannelIncoming<'_>,
) -> Result<(), TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    while !*shutdown_rx.borrow() && !inner.is_shutdown() && !*cancel_rx.borrow() {
        let idle_timeout = inner.realtime_idle_timeout();
        let recv = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    break;
                }
                continue;
            }
            () = sleep(idle_timeout) => break,
            res = incoming.receive() => res,
        };
        let Ok(Some(frame)) = recv else {
            break;
        };
        if frame.sender_subject != peer_subject || frame.validate().is_err() {
            break;
        }
        let authorized = inner
            .with_committed_state(|state| {
                let host = state.host_mut()?;
                host.with_session_and_objects(|session, _, caller| {
                    let kernel = session.kernel()?;
                    let local = kernel.caller_subject(caller)?;
                    kernel
                        .identity(peer_subject.user)?
                        .current_device(peer_subject.device)?;
                    let auth = kernel.authority(frame.parent_domain)?;
                    auth.can_read_content(local.user)?;
                    auth.can_read_content(peer_subject.user)?;
                    Ok::<(), ProductError>(())
                })?;
                state.emit(ProductEvent::MemberChannelMessageReceived {
                    parent_domain: frame.parent_domain,
                    app_id: frame.app_id,
                    channel: frame.channel,
                    sender_subject: frame.sender_subject,
                    payload: frame.payload,
                });
                Ok(())
            })
            .await
            .is_ok();
        if !authorized {
            break;
        }
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort FIN on member-channel stream teardown"
    )]
    let _ = incoming.finish();
    Ok(())
}
