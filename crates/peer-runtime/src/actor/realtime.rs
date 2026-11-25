use futures_util::stream::{FuturesUnordered, StreamExt};
use n0_future::time::sleep;
use peer_transport::{RealtimeCrdtIncoming, TransportError, send_realtime_crdt_frame};
use peer_workflows::{IntentError, ProductError};
use protocol_crypto::{DeviceSigner, DeviceSigningPurpose, EntropySource};
use protocol_types::codec::WireValue;
use protocol_types::{EndpointId, ResourceRef};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{RuleError, Subject};
use tokio::sync::watch;

use super::RuntimeHandle;
use super::state::{RuntimeInner, RuntimeState, wait_for_shutdown, wait_for_watch_flag};
use super::types::{MAX_REALTIME_FANOUT_CONCURRENCY, REALTIME_SEND_TIMEOUT, RuntimeError};
use crate::cursor::ProductEvent;
use crate::gossip::{REALTIME_GOSSIP_MAX_PAYLOAD_BYTES, gossip_realtime_sign_body};
use crate::sync;

enum RealtimeBroadcastInput {
    Delta(Vec<u8>),
    Presence {
        cursor: u64,
        selection_end: u64,
        status: String,
    },
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub async fn broadcast_crdt_delta(
        &self,
        target: ResourceRef,
        update: Vec<u8>,
    ) -> Result<usize, RuntimeError> {
        Box::pin(self.broadcast_realtime_plaintext(
            target,
            RealtimeBroadcastInput::Delta(update),
            true,
        ))
        .await
    }

    pub async fn broadcast_crdt_presence(
        &self,
        target: ResourceRef,
        cursor: u64,
        selection_end: u64,
        status: String,
    ) -> Result<usize, RuntimeError> {
        Box::pin(self.broadcast_realtime_plaintext(
            target,
            RealtimeBroadcastInput::Presence {
                cursor,
                selection_end,
                status,
            },
            false,
        ))
        .await
    }

    async fn broadcast_realtime_plaintext(
        &self,
        target: ResourceRef,
        input: RealtimeBroadcastInput,
        require_write: bool,
    ) -> Result<usize, RuntimeError> {
        let (local_subject, envelope, signature, peers) = self
            .inner
            .with_committed_state(|state| {
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let (commitment, secret) =
                    host.prepare_realtime_broadcast_with_mode(target.domain, require_write)?;
                let local_subject = host.with_session_and_objects(|session, _, caller| {
                    Ok(session.kernel()?.caller_subject(caller)?)
                })?;
                let plaintext = match input {
                    RealtimeBroadcastInput::Delta(update) => {
                        crdt_doc::RealtimePlaintext::Delta { update }
                    }
                    RealtimeBroadcastInput::Presence {
                        cursor,
                        selection_end,
                        status,
                    } => crdt_doc::RealtimePlaintext::Presence {
                        author: local_subject,
                        cursor,
                        selection_end,
                        status,
                    },
                };
                let mut rand = [0_u8; 32];
                entropy.fill_256_bits(&mut rand).map_err(|_| {
                    RuntimeError::Product(ProductError::Crypto(
                        protocol_crypto::CryptoError::EntropyUnavailable,
                    ))
                })?;
                let mut nonce = [0_u8; 24];
                nonce.copy_from_slice(&rand[..24]);
                let envelope = crdt_doc::seal_realtime_payload(
                    target, commitment, &secret, nonce, &plaintext,
                )?;
                let sign_body = gossip_realtime_sign_body(target.domain, local_subject, &envelope);
                let signature = host.with_local_device_ref(|_, _, signer| {
                    signer
                        .sign_device(DeviceSigningPurpose::GossipRealtime, &sign_body)
                        .map_err(IntentError::from)
                })?;
                let peers = host.domain_peer_endpoints(target.domain)?;
                Ok((local_subject, envelope, signature, peers))
            })
            .await?;

        if envelope.ciphertext.len() <= REALTIME_GOSSIP_MAX_PAYLOAD_BYTES
            && envelope.to_canonical_bytes().len() <= REALTIME_GOSSIP_MAX_PAYLOAD_BYTES
        {
            let gossip_sent = self
                .inner
                .broadcast_domain_realtime_gossip(
                    target.domain,
                    local_subject,
                    envelope.clone(),
                    signature,
                )
                .await;
            if gossip_sent > 0 {
                return Ok(gossip_sent);
            }
        }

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

async fn send_realtime_to_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    peer_ep: EndpointId,
    envelope: &crdt_doc::RealtimeEnvelope,
) -> Result<(), RuntimeError> {
    let current_epoch = inner.current_epoch();
    let mut shutdown_rx = inner.subscribe_shutdown();
    let deadline = sleep(REALTIME_SEND_TIMEOUT);
    futures_util::pin_mut!(deadline);

    let link = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
        () = &mut deadline => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
        res = sync::peer::get_or_connect_peer_link(inner, current_epoch, peer_ep, peer_subject) => res?,
    };

    let encoded = envelope.to_canonical_bytes();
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
                res = send_realtime_crdt_frame(conn, envelope.target, &encoded) => res,
            }
        }
    };

    match send_res {
        Ok(()) => Ok(()),
        Err(err) => {
            sync::peer::evict_peer_link_if_same(inner, peer_ep, &link).await;
            Err(err.into())
        }
    }
}

pub(super) async fn handle_incoming_realtime_stream<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    peer_subject: Subject,
    mut cancel_rx: watch::Receiver<bool>,
    mut incoming: RealtimeCrdtIncoming<'_>,
) -> Result<(), TransportError> {
    let target = incoming.target();
    let mut shutdown_rx = inner.subscribe_shutdown();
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
            res = incoming.receive_frame(crdt_doc::MAX_REALTIME_FRAME_BYTES) => res,
        };
        let Ok(Some(bytes)) = recv else {
            break;
        };
        let Ok(envelope) = crdt_doc::decode_realtime_envelope_for_target(target, &bytes) else {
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
        } else {
            break;
        }
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort FIN on realtime stream teardown"
    )]
    let _ = incoming.finish();
    Ok(())
}
