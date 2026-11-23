use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::Future;
use futures_util::stream::{FuturesUnordered, StreamExt};
use iroh::TransportAddr;
use n0_future::task::{AbortOnDropHandle, JoinHandle, spawn};
use n0_future::time::sleep;
use peer_transport::{
    BodyPreparation, PairingPollResponder, RecoveryIncoming, ReplicaIncoming, TransportConnection,
    TransportError, TransportIncoming, TransportProtocol,
};
use peer_workflows::CustodyReceiptSigner;
use protocol_crypto::{CustodianSigningKey, DeviceSigningKey, DomainIndexKey};
use protocol_types::EndpointId;
#[cfg(target_arch = "wasm32")]
use protocol_types::ResourceRef;
use protocol_types::replication::{DomainSyncRequest, DomainSyncResponse, RecoveryPublishResponse};
use replica_kernel::RuleError;
use replica_kernel::replication::{InvitationClaimResponse, PairingPollResponse};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use tokio::sync::OwnedSemaphorePermit;

use super::realtime::handle_incoming_realtime_crdt;
use super::state::{RuntimeInner, RuntimeState, wait_for_shutdown, with_session_caller_entropy};
use super::types::{HANDSHAKE_TIMEOUT, RuntimeError, current_unix_secs, runtime_to_transport};
#[cfg(target_arch = "wasm32")]
use super::web_storage::{prefetch_and_pin_version_objects, prefetch_custody_request_objects};
use crate::cursor::ProductEvent;
use crate::gossip::SyncHintKind;

pub(super) async fn run_accept_loop<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: Arc<RuntimeInner<R, O>>,
) {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let mut conns: FuturesUnordered<JoinHandle<()>> = FuturesUnordered::new();
    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            incoming = inner.endpoint.accept_incoming() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let Ok(permit) = Arc::clone(&inner.handshake_permits).try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let task = spawn(handle_incoming_transport(Arc::clone(&inner), incoming, permit));
                conns.push(task);
            }
            Some(_) = conns.next(), if !conns.is_empty() => {}
        }
    }
    while conns.next().await.is_some() {}
}

async fn handle_incoming_transport<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: Arc<RuntimeInner<R, O>>,
    incoming: TransportIncoming,
    permit: OwnedSemaphorePermit,
) {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let finish_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return,
        () = sleep(HANDSHAKE_TIMEOUT) => return,
        res = incoming.finish_net() => res,
    };
    let Ok(net) = finish_res else {
        return;
    };
    if net.alpn() == iroh_gossip::ALPN {
        let peer_ep = net.peer_endpoint();
        let remotes = net.remote_transport_addrs();
        drop(permit);
        inner.update_state_if_active(|state| {
            for addr in &remotes {
                state.record_peer_addr_if_new(peer_ep, addr.clone());
            }
        });
        #[expect(
            clippy::let_underscore_must_use,
            reason = "per-connection gossip handler failures terminate only that accepted peer connection"
        )]
        let _ = inner.gossip.handle_connection(net.into_raw()).await;
        return;
    }
    let Ok((transport, watcher)) = TransportConnection::from_net(net) else {
        return;
    };
    let mut watch_task = AbortOnDropHandle::new(spawn(watcher));
    let peer_ep = transport.peer_endpoint();
    let remotes = transport.remote_transport_addrs();

    let _keep_inv = match transport.protocol() {
        TransportProtocol::Pairing => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "incoming peer connection errors terminate only this peer session"
            )]
            let _ = handle_incoming_pairing(&inner, peer_ep, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::Invitation => {
            handle_incoming_invitation(&inner, peer_ep, &remotes, transport, permit)
                .await
                .ok()
                .flatten()
        }
        TransportProtocol::Replication => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "incoming peer connection errors terminate only this peer session"
            )]
            let _ = handle_incoming_replication(&inner, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::RealtimeCrdt => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "incoming peer connection errors terminate only this peer session"
            )]
            let _ = handle_incoming_realtime_crdt(&inner, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::Recovery => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "incoming peer connection errors terminate only this peer session"
            )]
            let _ = handle_incoming_recovery(&inner, peer_ep, &remotes, transport, permit).await;
            None
        }
        TransportProtocol::PublicRead => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "incoming peer connection errors terminate only this peer session"
            )]
            let _ = handle_incoming_public_read(&inner, transport, permit).await;
            None
        }
        TransportProtocol::Custom(_) => {
            let mut transport = transport;
            transport.close();
            None
        }
    };

    if let Some(_keep_conn) = _keep_inv {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {}
            _ = &mut watch_task => {}
            () = sleep(Duration::from_secs(5)) => {}
        }
    } else {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "connection watcher join completes cleanup regardless of cancellation"
        )]
        let _ = watch_task.await;
    }
}

async fn handle_incoming_pairing<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let ceremony = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let responder = transport.accept_pairing_approver()?;
            let hello = responder.receive_hello().await?;
            let challenging = with_session_caller_entropy(inner, |session, caller, entropy| {
                hello.challenge(session, caller, None, entropy)
            })
            .await?;
            let verifying = inner
                .committed_transport(None, challenging.exchange_challenge())
                .await?;
            let confirming = with_session_caller_entropy(inner, |session, caller, entropy| {
                verifying.verify(session, caller, entropy)
            })
            .await?;
            inner.committed_transport(None, confirming.finish()).await
        } => res,
    };
    drop(permit);
    let (_ceremony_id, conn_a) = ceremony?;
    inner.update_state_if_active(|state| {
        for addr in remotes {
            state.record_peer_hint(peer_ep, addr.clone());
        }
        state.emit(ProductEvent::PairingUpdated {
            ceremony: conn_a.ceremony(),
        });
    });

    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        let poll_resp: PairingPollResponder<'_> = match tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = conn_a.accept_poll() => res,
        } {
            Ok(responder) => responder,
            Err(_) => break,
        };
        let response = inner
            .with_committed_session(|session| {
                Ok(session.pairing_ceremony_poll_response(poll_resp.ceremony())?)
            })
            .await?;
        let enrolled = matches!(response, PairingPollResponse::Enrolled { .. });
        inner
            .committed_transport(None, poll_resp.respond(&response))
            .await?;
        if enrolled {
            inner.notify_sync_work();
        }
    }
    Ok(())
}

async fn handle_incoming_recovery<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| TransportError::WrongProtocol)?
        .max_frame_bytes;
    let verifier_conn = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let (transport, user) = transport.receive_recovery_hello().await?;
            let handshake = inner
                .with_committed_state(|state| {
                    let profile = state.protocol_profile;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let _ = host.caller()?;
                    let session = host.host().session()?;
                    let kernel = session.kernel()?;
                    if kernel.identity(user).is_err() {
                        return Err(RuntimeError::Rule(RuleError::WrongSubject));
                    }
                    Ok(transport.begin_recovery_session(kernel, profile, user, entropy)?)
                })
                .await
                .map_err(runtime_to_transport)?;
            let peer_proof = inner
                .committed_transport(None, handshake.exchange())
                .await?;
            inner
                .with_committed_session(|s| peer_proof.finish(s.kernel()?))
                .await
        } => res?,
    };
    drop(permit);

    loop {
        let incoming = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = verifier_conn.accept_recovery() => match res {
                Ok(inc) => inc,
                Err(_) => break,
            },
        };
        match incoming {
            RecoveryIncoming::UserControl(inc) => {
                let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
                while let Some(req) = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => None,
                    res = server.receive() => res?,
                } {
                    let mut reply = inner
                        .with_committed_session(|s| req.prepare_reply(s))
                        .await?;
                    server = inner
                        .send_committed_session(|s, cx| reply.poll_send(s, cx))
                        .await?;
                }
            }
            RecoveryIncoming::PublishUserRecovery(inc) => {
                let req = inc.receive(max_frame).await?;
                let recovery = req.recovery().clone();
                let verified_user = verifier_conn.user();
                let resp = if recovery.user != verified_user {
                    RecoveryPublishResponse::Rejected
                } else {
                    let apply_res = inner
                        .with_durable_transition(|state| {
                            let protocol_profile = state.protocol_profile;
                            state.invalidate_authoritative_peers();
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            let session = host.host().session()?;
                            session.kernel()?.check_recovery_session(
                                verifier_conn.session(),
                                verifier_conn.observation(),
                            )?;
                            host.observe_verified_user_recovery(
                                &recovery,
                                protocol_profile,
                                entropy,
                            )?;
                            Ok(())
                        })
                        .await
                        .map_err(runtime_to_transport)?;
                    match apply_res {
                        Ok(()) => {
                            let local_ep = inner.endpoint.id();
                            inner.update_state_if_active(|state| {
                                for addr in remotes {
                                    state.record_peer_hint(peer_ep, addr.clone());
                                }
                                if let Ok(host) = state.host() {
                                    let lock_state = host.lock_state();
                                    let subject = host.status().subject;
                                    state.sync_state.bump_epoch();
                                    state.events.append(ProductEvent::HostChanged {
                                        lock_state,
                                        subject,
                                    });
                                    state.collect_sync_peers(local_ep);
                                }
                            });
                            inner.work_notify.notify_one();
                            RecoveryPublishResponse::Accepted
                        }
                        Err(_) => RecoveryPublishResponse::Rejected,
                    }
                };
                inner.committed_transport(None, req.respond(resp)).await?;
            }
            RecoveryIncoming::Custody(_) => {}
        }
    }
    Ok(())
}

async fn handle_incoming_invitation<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_ep: EndpointId,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<Option<TransportConnection>, TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    let (max_frame, identity_profile) = inner
        .state
        .lock()
        .map(|s| (s.max_frame_bytes, s.identity_profile))
        .map_err(|_| TransportError::WrongProtocol)?;
    let now_unix_secs = current_unix_secs();
    let res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(None),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let responder = transport.accept_invitation_claim()?;
            let hello = responder.receive_hello(max_frame).await?;
            let challenging = with_session_caller_entropy(inner, |session, caller, entropy| {
                hello.challenge(session, caller, identity_profile, None, entropy)
            })
            .await?;
            let verifying = inner
                .committed_transport(None, challenging.exchange_challenge(max_frame))
                .await?;
            let responding = inner
                .with_durable_transition(|state| {
                    let profile = state.identity_profile;
                    let nonce = state.next_nonce().map_err(|_| RuntimeError::NoHost)?;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let out = host.with_session_and_objects(|session, _, caller| {
                        Ok(verifying.verify_and_admit(
                            session,
                            caller,
                            profile,
                            nonce,
                            now_unix_secs,
                            entropy,
                        ))
                    })?;
                    Ok(out?)
                })
                .await
                .map_err(runtime_to_transport)?;
            let responding = responding.map_err(runtime_to_transport)?;
            inner.committed_transport(None, responding.finish()).await
        } => res,
    };
    drop(permit);
    let (inv_id, response, keep_conn) = res?;
    let local_ep = inner.endpoint.id();
    let mut accepted_domain = None;
    inner.update_state_if_active(|state| match response {
        InvitationClaimResponse::Admitted { domain, .. }
        | InvitationClaimResponse::PendingManagementHost { domain, .. } => {
            for addr in remotes {
                state.record_peer_hint(peer_ep, addr.clone());
            }
            state.emit(ProductEvent::InvitationUpdated {
                invitation: inv_id,
                domain,
                space: None,
            });
            state.collect_sync_peers(local_ep);
            accepted_domain = Some(domain);
        }
        InvitationClaimResponse::Rejected => {
            if let Ok(host) = state.host() {
                let lock_state = host.lock_state();
                let subject = host.status().subject;
                state.emit(ProductEvent::HostChanged {
                    lock_state,
                    subject,
                });
            }
        }
    });
    if let Some(domain) = accepted_domain {
        inner.reconcile_gossip_topics();
        inner.notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
    }
    inner.work_notify.notify_one();
    // Keep the QUIC transport alive until the claimer drains the response frame.
    Ok(Some(keep_conn))
}

async fn handle_incoming_replication<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let peer_ep = transport.peer_endpoint();
    let mut shutdown_rx = inner.subscribe_shutdown();
    let auth_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let handshake = inner
                .with_committed_state(|state| {
                    let profile = state.protocol_profile;
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_ref().ok_or(RuntimeError::NoHost)?;
                    let peer_subject = host
                        .host()
                        .session()?
                        .kernel()?
                        .subject_for_endpoint(peer_ep)?;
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
                .await
                .map_err(runtime_to_transport)?;

            let hello = inner
                .committed_transport(None, handshake.exchange_hello())
                .await?;
            let proving = inner
                .with_committed_state(|state| {
                    let host = state.host()?;
                    let proving = host.with_local_device_ref(|session, _, signer| {
                        Ok(hello.prove(session.kernel()?, signer))
                    })??;
                    Ok(proving)
                })
                .await
                .map_err(runtime_to_transport)?;
            let proof = inner
                .committed_transport(None, proving.exchange_proof())
                .await?;
            inner
                .with_committed_session(|session| proof.finish(session.kernel()?))
                .await
        } => res,
    };
    drop(permit);
    let connection = auth_res?;
    inner.update_state_if_active(|state| {
        for addr in remotes {
            state.record_peer_hint(peer_ep, addr.clone());
        }
    });

    #[cfg(not(target_arch = "wasm32"))]
    type StreamFuture<'a> = Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>>;
    #[cfg(target_arch = "wasm32")]
    type StreamFuture<'a> = Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>>;
    let mut handlers: FuturesUnordered<StreamFuture<'_>> = FuturesUnordered::new();
    let mut shutdown_rx = inner.subscribe_shutdown();

    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            inc = connection.accept_replica() => {
                match inc {
                    Ok(incoming) => {
                        handlers.push(Box::pin(serve_replica_stream(inner, incoming)));
                    }
                    Err(_) => break,
                }
            }
            Some(_) = handlers.next(), if !handlers.is_empty() => {}
        }
    }
    while handlers.next().await.is_some() {}
    Ok(())
}

async fn serve_replica_stream<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    incoming: ReplicaIncoming<'_>,
) -> Result<(), TransportError> {
    match incoming {
        ReplicaIncoming::UserControl(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::UserCatalog(inc) => {
            let mut server = inner
                .with_committed_session(|s| inc.qualify(s.kernel()?))
                .await?;
            while let Some(req) = server.receive().await? {
                let fut = inner
                    .with_committed_session(|s| {
                        let kernel = s.kernel()?;
                        let req = req.qualify(kernel)?;
                        let (responder, page_req) = req.split();
                        let replica_kernel::replication::ReplicaUserCatalogRequest::Page { after } =
                            page_req;
                        let resp = kernel.replica_user_catalog_page(
                            responder.session(),
                            responder.observation(),
                            responder.user(),
                            after,
                            replica_kernel::replication::ReplicaUserCatalogResponse::PAGE_LIMIT,
                        )?;
                        Ok(responder.respond(kernel, &resp))
                    })
                    .await?;
                server = inner.committed_transport(None, fut).await?;
            }
        }
        ReplicaIncoming::DomainControl(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::DomainUserControl(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::DomainCatalog(inc) => {
            let mut server = inner
                .with_committed_session(|s| inc.qualify(s.kernel()?))
                .await?;
            while let Some(req) = server.receive().await? {
                let fut = inner
                    .with_committed_session(|s| {
                        let kernel = s.kernel()?;
                        let req = req.qualify(kernel)?;
                        let (responder, page_req) = req.split();
                        let replica_kernel::replication::ReplicaDomainCatalogRequest::Page {
                            after,
                        } = page_req;
                        let resp = s.replica_domain_catalog_page_response(
                            responder.session(),
                            responder.observation(),
                            responder.domain(),
                            after,
                            replica_kernel::replication::ReplicaDomainCatalogResponse::PAGE_LIMIT,
                        )?;
                        Ok(responder.respond(kernel, &resp))
                    })
                    .await?;
                server = inner.committed_transport(None, fut).await?;
            }
        }
        ReplicaIncoming::DomainSync(inc) => {
            let domain = inc.domain();
            let max_frame = inner
                .state
                .lock()
                .map_err(|_| TransportError::WrongProtocol)?
                .max_frame_bytes;
            let mut server = inner
                .with_committed_session(|s| inc.qualify(s.kernel()?))
                .await?;
            let mut cached_domain_index_key: Option<DomainIndexKey> = None;
            while let Some(req) = server.receive().await? {
                let fut = match req.request() {
                    DomainSyncRequest::Reconcile { .. } => {
                        let (responder, ranges, idx) = inner
                            .with_committed_state(|state| {
                                let (responder, ranges, peer_user, auth_gen, fact_count) = {
                                    let s = state.session()?;
                                    let kernel = s.kernel()?;
                                    let req = req.qualify(kernel)?;
                                    let (responder, body_req) = req.split();
                                    let DomainSyncRequest::Reconcile { ranges } = body_req else {
                                        return Err(RuntimeError::Transport(
                                            TransportError::WrongProtocol,
                                        ));
                                    };
                                    let peer = kernel.check_replica_domain_sync_scope(
                                        responder.session(),
                                        responder.observation(),
                                        domain,
                                    )?;
                                    let auth_gen = kernel.authority(domain)?.generation();
                                    let fact_count = kernel.retained_fact_count();
                                    (responder, ranges, peer.user, auth_gen, fact_count)
                                };
                                let idx = if let Some(cached) = state
                                    .get_cached_sync_index(domain, peer_user, auth_gen, fact_count)
                                {
                                    cached
                                } else {
                                    let built = Arc::new(
                                        state.session()?.build_replica_domain_sync_index(
                                            responder.session(),
                                            responder.observation(),
                                            domain,
                                        )?,
                                    );
                                    state.put_cached_sync_index(
                                        domain,
                                        peer_user,
                                        auth_gen,
                                        fact_count,
                                        Arc::clone(&built),
                                    );
                                    built
                                };
                                Ok((responder, ranges, idx))
                            })
                            .await
                            .map_err(runtime_to_transport)?;
                        let resolutions = idx.resolve_claims(&ranges);
                        let resp = DomainSyncResponse::Reconcile { resolutions };
                        inner
                            .with_committed_session(|s| Ok(responder.respond(s.kernel()?, &resp)))
                            .await?
                    }
                    DomainSyncRequest::FetchFacts { .. } => {
                        let fact_budget = (max_frame / 2).clamp(256 * 1024, 2 * 1024 * 1024);
                        inner
                            .with_committed_session(|s| {
                                let kernel = s.kernel()?;
                                let req = req.qualify(kernel)?;
                                let (responder, body_req) = req.split();
                                let DomainSyncRequest::FetchFacts { keys } = body_req else {
                                    return Err(TransportError::WrongProtocol);
                                };
                                let (facts, has_more) = s.replica_domain_sync_facts(
                                    responder.session(),
                                    responder.observation(),
                                    domain,
                                    &keys,
                                    fact_budget,
                                )?;
                                let resp = DomainSyncResponse::Facts { facts, has_more };
                                Ok(responder.respond(s.kernel()?, &resp))
                            })
                            .await?
                    }
                    DomainSyncRequest::FetchBodies { cursors, .. } => {
                        #[cfg(target_arch = "wasm32")]
                        let wasm_targets: Vec<_> =
                            cursors.iter().map(|c| (c.target, c.version)).collect();
                        #[cfg(not(target_arch = "wasm32"))]
                        let _ = cursors;
                        let index = if let Some(idx) = cached_domain_index_key.as_ref() {
                            idx
                        } else {
                            let loaded = inner
                                .with_committed_state(|state| {
                                    Ok(state.host_mut()?.load_domain_index_key(domain)?)
                                })
                                .await
                                .map_err(runtime_to_transport)?;
                            cached_domain_index_key.insert(loaded)
                        };
                        #[cfg(target_arch = "wasm32")]
                        let _pin_guards = {
                            let mut guards = Vec::with_capacity(wasm_targets.len());
                            for (res, version) in wasm_targets {
                                if let Some(guard) = prefetch_and_pin_version_objects(
                                    inner,
                                    ResourceRef {
                                        domain,
                                        resource: res,
                                    },
                                    version,
                                )
                                .await
                                .map_err(runtime_to_transport)?
                                {
                                    guards.push(guard);
                                }
                            }
                            guards
                        };
                        inner
                            .with_committed_session_and_objects(|s, obj, _| {
                                let kernel = s.kernel()?;
                                let req = req.qualify(kernel)?;
                                let (responder, body_req) = req.split();
                                let DomainSyncRequest::FetchBodies {
                                    cursors,
                                    max_bytes,
                                    max_objects,
                                } = body_req
                                else {
                                    return Err(TransportError::WrongProtocol);
                                };
                                let effective_max_bytes = (max_bytes as usize)
                                    .min(max_frame.saturating_sub(4096).max(64 * 1024));
                                let effective_max_objects = (max_objects as usize).clamp(1, 256);
                                let resp = s.replica_domain_sync_body_batch(
                                    obj,
                                    responder.session(),
                                    responder.observation(),
                                    domain,
                                    &cursors,
                                    index,
                                    effective_max_bytes,
                                    effective_max_objects,
                                )?;
                                Ok(responder.respond(s.kernel()?, &resp))
                            })
                            .await?
                    }
                };
                server = inner.committed_transport(None, fut).await?;
            }
        }
        ReplicaIncoming::DomainSeal(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::KeyShard(inc) => {
            let mut server = inner.with_committed_session(|s| inc.qualify(s)).await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::ResourceSeal(inc) => {
            let target = inc.scope().target;
            let req = inc.receive().await?;
            let mut reply = inner
                .with_committed_session(|s| {
                    let proofs = s.cached_resource_seal_proofs(target)?;
                    req.prepare_reply(s, &proofs)
                })
                .await?;
            inner
                .send_committed_session(|s, cx| reply.poll_send(s, cx))
                .await?;
        }
        ReplicaIncoming::Metadata(inc) => {
            let target = inc.scope().target();
            let mut server = inner
                .with_committed_session(|s| {
                    let proofs = s.cached_resource_seal_proofs(target)?;
                    inc.qualify(s, &proofs)
                })
                .await?;
            while let Some(req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session(|s| req.prepare_reply(s))
                    .await?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
        ReplicaIncoming::Body(inc) => {
            let scope = inc.scope().clone();
            let index = inner
                .with_committed_state(|state| {
                    Ok(state
                        .host_mut()?
                        .load_domain_index_key(scope.target.domain)?)
                })
                .await
                .map_err(runtime_to_transport)?;
            #[cfg(target_arch = "wasm32")]
            let _pin_guard = prefetch_and_pin_version_objects(inner, scope.target, scope.version)
                .await
                .map_err(runtime_to_transport)?;
            let mut server = inner
                .with_committed_session_and_objects(|s, obj, _| {
                    let proofs = s.cached_resource_seal_proofs(scope.target)?;
                    inc.qualify(s, obj, &index, &proofs)
                })
                .await?;
            while let Some(mut req) = server.receive().await? {
                let mut reply = inner
                    .with_committed_session_and_objects(|s, obj, _| {
                        loop {
                            match req.prepare_reply(s, obj)? {
                                BodyPreparation::Pending(next) => req = next,
                                BodyPreparation::Ready(reply) => return Ok(reply),
                            }
                        }
                    })
                    .await?;
                server = inner
                    .send_committed_session_and_objects(|s, obj, cx| reply.poll_send(s, obj, cx))
                    .await?;
            }
        }
        ReplicaIncoming::ManagementRequest(inc) => {
            let max_frame = inner
                .state
                .lock()
                .map_err(|_| TransportError::WrongProtocol)?
                .max_frame_bytes;
            let server = inner
                .with_committed_session(|s| inc.qualify(s.kernel()?))
                .await?;
            let unchecked = server.receive_unverified(max_frame).await?;
            let (fut, response) = inner
                .with_durable_transition(|state| {
                    let identity_profile = state.identity_profile;
                    let protocol_profile = state.protocol_profile;
                    state.invalidate_authoritative_peers();
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        let req = match unchecked.qualify(session.kernel()?) {
                            Ok(r) => r,
                            Err(err) => {
                                out = Some(Err(err));
                                return Ok(());
                            }
                        };
                        let (responder, submit_req) = req.split();
                        match session.receive_management_request(
                            caller,
                            responder.session(),
                            responder.observation(),
                            identity_profile,
                            protocol_profile,
                            submit_req,
                            current_unix_secs(),
                            entropy,
                        ) {
                            Ok(resp) => {
                                let fut = responder.respond(session.kernel()?, &resp);
                                out = Some(Ok((fut, resp)));
                            }
                            Err(err) => out = Some(Err(err.into())),
                        }
                        Ok(())
                    })?;
                    Ok(out.ok_or(RuntimeError::NoHost)??)
                })
                .await
                .map_err(runtime_to_transport)?
                .map_err(runtime_to_transport)?;
            let mut accepted_domain = None;
            let mut accepted_user = false;
            inner
                .with_state(|state| {
                    match response {
                        replica_kernel::replication::ManagementSubmitResponse::AcceptedDomain(
                            rec,
                        ) => {
                            if let protocol_types::control::ControlScope::Domain(domain) =
                                rec.request.body.scope
                            {
                                state.emit(ProductEvent::DomainConverged {
                                    domain,
                                    deferred_seals: Vec::new(),
                                });
                                accepted_domain = Some(domain);
                            }
                        }
                        replica_kernel::replication::ManagementSubmitResponse::AcceptedUser(_) => {
                            let host = state.host()?;
                            state.emit(ProductEvent::HostChanged {
                                lock_state: host.lock_state(),
                                subject: host.status().subject,
                            });
                            accepted_user = true;
                        }
                        _ => {}
                    }
                    state.collect_sync_peers(inner.endpoint.id());
                    Ok(())
                })
                .map_err(runtime_to_transport)?;
            inner.committed_transport(None, fut).await?;
            if let Some(domain) = accepted_domain {
                inner.reconcile_gossip_topics();
                inner.notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
            }
            if accepted_user {
                inner.reconcile_gossip_topics();
                inner.notify_user_gossip();
            }
            inner.work_notify.notify_one();
        }
        ReplicaIncoming::Custody(inc) => {
            let max_frame = inner
                .state
                .lock()
                .map_err(|_| TransportError::WrongProtocol)?
                .max_frame_bytes;
            let scope = inc.scope();
            let mut server = inner
                .with_committed_session(|s| inc.qualify(s, max_frame))
                .await?;
            while let Some(req) = server.receive().await? {
                #[cfg(target_arch = "wasm32")]
                prefetch_custody_request_objects(inner, scope, &req)
                    .await
                    .map_err(runtime_to_transport)?;
                #[cfg(not(target_arch = "wasm32"))]
                let _ = scope;

                let mut reply = inner
                    .with_durable_transition(|state| {
                        state.invalidate_authoritative_peers();
                        let RuntimeState { host, entropy, .. } = state;
                        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                        let out = host.with_session_and_objects(|session, objects, _| {
                            let signer = CustodyReceiptSigner::<
                                DeviceSigningKey,
                                CustodianSigningKey,
                            >::StoredLocalDevice;
                            Ok(req.prepare_reply(session, objects, signer, entropy))
                        })?;
                        Ok(out?)
                    })
                    .await
                    .map_err(runtime_to_transport)?
                    .map_err(runtime_to_transport)?;
                server = inner
                    .send_committed_session(|s, cx| reply.poll_send(s, cx))
                    .await?;
            }
        }
    }
    Ok(())
}

async fn handle_incoming_public_read<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    drop(permit);
    let mut server = transport.accept_public_read()?;
    let mut shutdown_rx = inner.subscribe_shutdown();
    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        let next = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            req = server.receive() => req?,
        };
        let Some(req) = next else {
            break;
        };
        let resp = inner
            .with_committed_session_and_objects(|session, objects, _| {
                Ok(session.public_read_response(objects, &req)?)
            })
            .await?;
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = server.respond(&resp) => res?,
        }
    }
    server.close();
    Ok(())
}
