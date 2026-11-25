use std::sync::Arc;
use std::time::Duration;

use n0_future::time::sleep;
use peer_transport::{BlindDepotIncoming, TransportError};
use protocol_types::EndpointId;
use protocol_types::blind_mailbox::{
    BlindMailboxRequestV1, BlindMailboxResponseV1, BlindRejectReason,
    MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES,
};
use replica_kernel::Subject;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use tokio::sync::watch;

use super::super::state::{RuntimeInner, wait_for_shutdown, wait_for_watch_flag};
use super::super::types::current_unix_ms;
use super::inbound::{InboundApplyError, process_blind_envelope};

const BLIND_DEPOT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn handle_incoming_blind_depot_stream<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    _peer_ep: EndpointId,
    peer_subject: Subject,
    mut cancel_rx: watch::Receiver<bool>,
    mut incoming: BlindDepotIncoming<'_>,
) -> Result<(), TransportError> {
    let mut shutdown_rx = inner.subscribe_shutdown();
    if *shutdown_rx.borrow() || inner.is_shutdown() || *cancel_rx.borrow() {
        return Ok(());
    }
    let req = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        _ = wait_for_watch_flag(&mut cancel_rx) => return Ok(()),
        () = sleep(BLIND_DEPOT_STREAM_IDLE_TIMEOUT) => return Ok(()),
        res = incoming.receive() => res?,
    };
    let Some(request) = req else {
        return Ok(());
    };
    let response = Box::pin(handle_blind_depot_request(inner, peer_subject, request)).await;
    tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => Ok(()),
        res = incoming.reply(&response) => res,
    }
}

async fn handle_blind_depot_request<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    peer_subject: Subject,
    request: BlindMailboxRequestV1,
) -> BlindMailboxResponseV1 {
    let now_ms = current_unix_ms();
    match request {
        BlindMailboxRequestV1::StoreEnvelope { envelope } => {
            if !inner.is_peer_domain_authorized(envelope.parent_domain, peer_subject) {
                return BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::UnauthorizedPeer,
                };
            }
            if envelope.ciphertext.is_empty()
                || envelope.ciphertext.len() > MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES
            {
                return BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::PayloadTooLarge,
                };
            }
            let parent_domain = envelope.parent_domain;
            let mut store = inner.blind_mailbox.lock().await;
            let res = store.store_envelope(envelope, Some(peer_subject.device), now_ms);
            let storage_class = store.storage_class();
            drop(store);
            match res {
                Ok(receipt) => {
                    inner.notify_depot_hint(
                        parent_domain,
                        inner.endpoint.id(),
                        receipt.boot_epoch,
                        receipt.seq,
                        storage_class,
                    );
                    BlindMailboxResponseV1::Stored {
                        id: receipt.id,
                        boot_epoch: receipt.boot_epoch,
                        seq: receipt.seq,
                        expires_at_ms: receipt.expires_at_ms,
                    }
                }
                Err(reason) => BlindMailboxResponseV1::Rejected { reason },
            }
        }
        BlindMailboxRequestV1::DeliverDirect { envelope } => {
            if !inner.is_peer_domain_authorized(envelope.parent_domain, peer_subject) {
                return BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::UnauthorizedPeer,
                };
            }
            if envelope.ciphertext.is_empty()
                || envelope.ciphertext.len() > MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES
            {
                return BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::PayloadTooLarge,
                };
            }
            let envelope_id = envelope.envelope_id;
            match Box::pin(process_blind_envelope(
                inner,
                &envelope,
                Some(peer_subject),
                None,
                true,
            ))
            .await
            {
                Ok(super::inbound::InboundApplyOutcome::NotForUs) => {
                    BlindMailboxResponseV1::Rejected {
                        reason: BlindRejectReason::InvalidEnvelope,
                    }
                }
                Ok(_) => BlindMailboxResponseV1::Delivered { envelope_id },
                Err(InboundApplyError::Reject(reason)) => {
                    BlindMailboxResponseV1::Rejected { reason }
                }
                Err(InboundApplyError::Transient(_)) => BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::InvalidEnvelope,
                },
            }
        }
        BlindMailboxRequestV1::ListPendingHeaders {
            parent_domain,
            after_seq,
            limit,
        } => {
            if !inner.is_peer_domain_authorized(parent_domain, peer_subject) {
                return BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::UnauthorizedPeer,
                };
            }
            let mut store = inner.blind_mailbox.lock().await;
            match store.list_pending_headers(parent_domain, after_seq, limit, now_ms) {
                Ok(page) => BlindMailboxResponseV1::PendingHeaders {
                    headers: page.headers,
                    boot_epoch: page.boot_epoch,
                    earliest_available_seq: page.earliest_available_seq,
                    next_seq: page.next_seq,
                    has_more: page.has_more,
                },
                Err(reason) => BlindMailboxResponseV1::Rejected { reason },
            }
        }
        BlindMailboxRequestV1::FetchEnvelope { envelope_id } => {
            let mut store = inner.blind_mailbox.lock().await;
            let Some(domain) = store.envelope_domain(&envelope_id) else {
                if !store.is_durable_custody() {
                    return BlindMailboxResponseV1::Rejected {
                        reason: BlindRejectReason::NotCustodian,
                    };
                }
                return BlindMailboxResponseV1::Envelope(None);
            };
            if !inner.is_peer_domain_authorized(domain, peer_subject) {
                return BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::UnauthorizedPeer,
                };
            }
            match store.get_envelope(envelope_id, now_ms) {
                Ok(env) => BlindMailboxResponseV1::Envelope(env),
                Err(reason) => BlindMailboxResponseV1::Rejected { reason },
            }
        }
    }
}
