use std::sync::Arc;

use futures_util::stream::{FuturesUnordered, StreamExt};
use iroh::TransportAddr;
use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::sleep;
use peer_transport::{TransportConnection, TransportError};
use peer_workflows::ProductError;
use protocol_crypto::EntropySource;
use protocol_types::{EndpointId, ResourceRef};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{RuleError, Subject};
use tokio::sync::{OwnedSemaphorePermit, watch};

use super::RuntimeHandle;
use super::state::{RuntimeInner, RuntimeState, wait_for_shutdown};
use super::types::{
    HANDSHAKE_TIMEOUT, MAX_REALTIME_FANOUT_CONCURRENCY, PooledRealtimeConnection,
    REALTIME_SEND_TIMEOUT, RuntimeError, runtime_to_transport,
};
use crate::cursor::ProductEvent;
use crate::sync;

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub async fn broadcast_crdt_delta(
        &self,
        target: ResourceRef,
        update: Vec<u8>,
    ) -> Result<usize, RuntimeError> {
        let (envelope, peers) = self
            .inner
            .with_committed_state(|state| {
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let (commitment, secret) = host.load_domain_phase_secret(target.domain)?;
                let mut rand = [0_u8; 32];
                entropy.fill_256_bits(&mut rand).map_err(|_| {
                    RuntimeError::Product(ProductError::Crypto(
                        protocol_crypto::CryptoError::EntropyUnavailable,
                    ))
                })?;
                let mut nonce = [0_u8; 24];
                nonce.copy_from_slice(&rand[..24]);
                let envelope = crdt_doc::seal_realtime_payload(
                    target,
                    commitment,
                    &secret,
                    nonce,
                    &crdt_doc::RealtimePlaintext::Delta { update },
                )?;
                let peers = host.domain_peer_endpoints(target.domain)?;
                Ok((envelope, peers))
            })
            .await?;

        if peers.is_empty() {
            return Ok(0);
        }

        let mut pending = peers.into_iter();
        let mut in_flight = FuturesUnordered::new();
        for _ in 0..MAX_REALTIME_FANOUT_CONCURRENCY {
            let Some((peer_subject, peer_ep)) = pending.next() else {
                break;
            };
            in_flight.push(send_realtime_to_peer(
                &self.inner,
                peer_subject,
                peer_ep,
                &envelope,
            ));
        }

        let mut shutdown_rx = self.inner.subscribe_shutdown();
        let fanout_deadline = sleep(REALTIME_SEND_TIMEOUT);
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
                in_flight.push(send_realtime_to_peer(
                    &self.inner,
                    peer_subject,
                    peer_ep,
                    &envelope,
                ));
            }
        }
        Ok(sent)
    }
}

pub(super) async fn dial_realtime_connection<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    peer_subject: Subject,
    peer_ep: EndpointId,
) -> Result<PooledRealtimeConnection, RuntimeError> {
    let addr = sync::peer_addr_for(inner, peer_ep)?;
    let (transport, watcher) = inner.endpoint.connect_realtime_crdt(addr).await?;
    let watch_task = AbortOnDropHandle::new(spawn(watcher));
    let handshake = inner
        .with_committed_state(|state| {
            let profile = state.protocol_profile;
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_ref().ok_or(RuntimeError::NoHost)?;
            let handshake = host.with_local_device_ref(|session, caller, _signer| {
                Ok(transport.into_observed().begin_device_session_for_alpn(
                    session.kernel()?,
                    caller,
                    profile,
                    peer_subject,
                    crdt_doc::REALTIME_CRDT_ALPN,
                    entropy,
                ))
            })??;
            Ok(handshake)
        })
        .await?;
    let hello = inner
        .committed_transport(None, async {
            handshake
                .exchange_hello()
                .await
                .map_err(TransportError::from)
        })
        .await?;
    let proving = inner
        .with_committed_state(|state| {
            let host = state.host()?;
            let proving = host.with_local_device_ref(|session, _, signer| {
                Ok(hello.prove(session.kernel()?, signer))
            })??;
            Ok(proving)
        })
        .await?;
    let proof = inner
        .committed_transport(None, async {
            proving.exchange_proof().await.map_err(TransportError::from)
        })
        .await?;
    let conn = inner
        .with_committed_session(|session| {
            proof
                .finish(session.kernel()?)
                .map_err(TransportError::from)
        })
        .await?;
    Ok(PooledRealtimeConnection {
        epoch,
        peer_subject,
        conn,
        watch_task,
    })
}

async fn send_realtime_to_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    peer_ep: EndpointId,
    envelope: &crdt_doc::RealtimeEnvelope,
) -> Result<(), RuntimeError> {
    let current_epoch = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .sync_state
        .epoch();

    let mut shutdown_rx = inner.subscribe_shutdown();
    let deadline = sleep(REALTIME_SEND_TIMEOUT);
    futures_util::pin_mut!(deadline);

    // Try reusing a pooled realtime connection first when still open and current-epoch.
    let cached = {
        let mut guard = inner.realtime_conns.lock().await;
        match guard.remove(&peer_ep) {
            Some(pooled)
                if pooled.epoch == current_epoch
                    && pooled.peer_subject == peer_subject
                    && !pooled.conn.is_closed() =>
            {
                Some(pooled)
            }
            Some(stale) => {
                stale.close();
                None
            }
            None => None,
        }
    };

    if let Some(pooled) = cached {
        let send_res = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                pooled.close();
                return Err(RuntimeError::Shutdown);
            }
            () = &mut deadline => {
                pooled.close();
                return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
            }
            res = crdt_doc::send_realtime_envelope(&pooled.conn, envelope) => res,
        };
        if send_res.is_ok() {
            if !pooled.conn.is_closed() {
                let mut guard = inner.realtime_conns.lock().await;
                if let Some(prev) = guard.insert(peer_ep, pooled) {
                    prev.close();
                }
            } else {
                pooled.close();
            }
            return Ok(());
        }
        pooled.close();
    }

    let pooled = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = &mut deadline => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
        res = dial_realtime_connection(inner, current_epoch, peer_subject, peer_ep) => res?,
    };

    let send_res = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            pooled.close();
            return Err(RuntimeError::Shutdown);
        }
        () = &mut deadline => {
            pooled.close();
            return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut));
        }
        res = crdt_doc::send_realtime_envelope(&pooled.conn, envelope) => res,
    };

    match send_res {
        Ok(()) => {
            if !pooled.conn.is_closed() {
                let mut guard = inner.realtime_conns.lock().await;
                if let Some(prev) = guard.insert(peer_ep, pooled) {
                    prev.close();
                }
            } else {
                pooled.close();
            }
            Ok(())
        }
        Err(err) => {
            pooled.close();
            Err(err.into())
        }
    }
}

pub(super) async fn handle_incoming_realtime_crdt<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    remotes: &[TransportAddr],
    transport: TransportConnection,
    permit: OwnedSemaphorePermit,
) -> Result<(), TransportError> {
    let peer_ep = transport.peer_endpoint();
    let observed = transport.into_observed();
    let mut shutdown_rx = inner.subscribe_shutdown();
    let auth_res: Result<(device_session::DeviceConnection, Subject), TransportError> = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        () = sleep(HANDSHAKE_TIMEOUT) => return Err(TransportError::UnexpectedEnd),
        res = async {
            let (handshake, peer_subject) = inner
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
                        Ok(observed.begin_device_session_for_alpn(
                            session.kernel()?,
                            caller,
                            profile,
                            peer_subject,
                            crdt_doc::REALTIME_CRDT_ALPN,
                            entropy,
                        ))
                    })??;
                    Ok((handshake, peer_subject))
                })
                .await
                .map_err(runtime_to_transport)?;

            let hello = inner
                .committed_transport(None, async {
                    handshake.exchange_hello().await.map_err(TransportError::from)
                })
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
                .committed_transport(None, async {
                    proving.exchange_proof().await.map_err(TransportError::from)
                })
                .await?;
            let conn = inner
                .with_committed_session(|session| {
                    proof.finish(session.kernel()?).map_err(TransportError::from)
                })
                .await?;
            Ok((conn, peer_subject))
        } => res,
    };
    drop(permit);
    let (mut connection, peer_subject) = auth_res?;
    // Bound concurrent active realtime connections and allow at most one active
    // inbound realtime loop per peer endpoint (newer connection evicts older).
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    {
        let mut cancels = inner.realtime_incoming_cancels.lock().await;
        if let Some(prev) = cancels.insert(peer_ep, cancel_tx.clone()) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "previous inbound realtime loop may already have exited and dropped its watch receiver"
            )]
            let _ = prev.send(true);
        }
    }
    let Ok(active_permit) = Arc::clone(&inner.realtime_incoming_permits).try_acquire_owned() else {
        let mut cancels = inner.realtime_incoming_cancels.lock().await;
        if cancels
            .get(&peer_ep)
            .is_some_and(|cur| cur.same_channel(&cancel_tx))
        {
            cancels.remove(&peer_ep);
        }
        connection.close();
        return Err(TransportError::UnexpectedEnd);
    };

    inner.update_state_if_active(|state| {
        for addr in remotes {
            state.record_peer_hint(peer_ep, addr.clone());
        }
    });

    let idle_timeout = inner.realtime_idle_timeout();
    while !*shutdown_rx.borrow() && !inner.is_shutdown() && !*cancel_rx.borrow() {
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
            res = crdt_doc::recv_realtime_envelope(&connection) => res,
        };
        let Ok((target, envelope)) = recv else {
            break;
        };
        let require_write = envelope.kind == 0;
        let opened = inner
            .with_committed_state(|state| {
                let host = state.host_mut()?;
                let (commitment, secret) =
                    host.authorize_realtime_peer(peer_subject, target.domain, require_write)?;
                if commitment != envelope.phase_commitment {
                    return Err(RuntimeError::Rule(RuleError::NotAuthorized));
                }
                let payload = crdt_doc::open_realtime_payload(&envelope, &secret)?;
                Ok(payload)
            })
            .await;
        if let Ok(payload) = opened {
            inner.update_state_if_active(|state| match payload {
                crdt_doc::RealtimePlaintext::Delta { update } => {
                    state.emit(ProductEvent::RealtimeDeltaReceived {
                        target,
                        author: peer_subject,
                        update,
                    });
                }
                crdt_doc::RealtimePlaintext::Presence {
                    author,
                    cursor,
                    selection_end,
                    status,
                } => {
                    if author == peer_subject {
                        state.emit(ProductEvent::RealtimePresenceReceived {
                            target,
                            author,
                            cursor,
                            selection_end,
                            status,
                        });
                    }
                }
            });
        }
    }
    connection.close();
    drop(active_permit);
    {
        let mut cancels = inner.realtime_incoming_cancels.lock().await;
        if cancels
            .get(&peer_ep)
            .is_some_and(|cur| cur.same_channel(&cancel_tx))
        {
            cancels.remove(&peer_ep);
        }
    }
    Ok(())
}
