use std::collections::BTreeSet;

use peer_workflows::{BlindDepotCursorV1, ProductError};
use protocol_types::blind_mailbox::{BlindBucketTag, BlindEnvelopeId};
use protocol_types::{AccessDomainId, DeviceId, DomainControlId, OperationId};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::super::state::{RuntimeInner, RuntimeState};
use super::super::types::{RuntimeError, current_unix_ms};
use crate::gossip::SyncHintKind;

pub(crate) async fn current_cursor<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    custodian_dev: DeviceId,
    parent_domain: AccessDomainId,
) -> Option<BlindDepotCursorV1> {
    inner
        .with_committed_state(move |state| {
            state.hydrate_blind_cursor_state();
            Ok(state
                .blind_cursor_state
                .cursors
                .get(&(custodian_dev, parent_domain))
                .copied())
        })
        .await
        .ok()
        .flatten()
}

pub(crate) fn commit_seen_and_optional_cursor_in_state<R, O>(
    state: &mut RuntimeState<R, O>,
    envelope_id: BlindEnvelopeId,
    expires_at_ms: u64,
    now_ms: u64,
    custodian: Option<(DeviceId, AccessDomainId, u64, u64)>,
) -> Result<(), RuntimeError>
where
    R: InstallationRepository,
    O: ObjectRepository,
{
    state.hydrate_blind_cursor_state();
    let _inserted = state
        .blind_cursor_state
        .mark_seen(envelope_id, expires_at_ms, now_ms);
    if let Some((custodian_dev, parent_domain, boot_epoch, seq)) = custodian {
        let _advanced = state.blind_cursor_state.advance_cursor(
            custodian_dev,
            parent_domain,
            boot_epoch,
            seq,
        )?;
    }
    let snapshot = state.blind_cursor_state.clone();
    let RuntimeState { host, entropy, .. } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    host.save_blind_depot_cursor_state(&snapshot, entropy)?;
    Ok(())
}

pub(crate) async fn advance_pulled_cursor_only<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    custodian_dev: DeviceId,
    parent_domain: AccessDomainId,
    boot_epoch: u64,
    seq: u64,
    expected_buckets: Option<BTreeSet<BlindBucketTag>>,
) -> Result<(), RuntimeError> {
    inner
        .with_durable_transition(move |state| {
            state.hydrate_blind_cursor_state();
            let now_ms = current_unix_ms();
            if let Some(expected_tags) = expected_buckets.as_ref()
                && let Ok(current) = state
                    .host_mut()?
                    .active_blind_bucket_lookup(parent_domain, now_ms)
                && current.keys().any(|tag| !expected_tags.contains(tag))
            {
                return Ok(());
            }
            let pruned = state.blind_cursor_state.prune_seen_envelopes(now_ms);
            let advanced = state.blind_cursor_state.advance_cursor(
                custodian_dev,
                parent_domain,
                boot_epoch,
                seq,
            )?;
            if advanced || pruned > 0 {
                let snapshot = state.blind_cursor_state.clone();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.save_blind_depot_cursor_state(&snapshot, entropy)?;
            }
            Ok(())
        })
        .await?
}

pub(crate) async fn reset_cursor_on_gap_and_trigger_rbsr<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    custodian_dev: DeviceId,
    parent_domain: AccessDomainId,
    new_boot_epoch: u64,
) -> Result<(), RuntimeError> {
    let local_ep = inner.endpoint.id();
    let domains_to_sync = inner
        .with_durable_transition(move |state| {
            state.hydrate_blind_cursor_state();
            let now_ms = current_unix_ms();
            let _pruned = state.blind_cursor_state.prune_seen_envelopes(now_ms);
            state.blind_cursor_state.cursors.insert(
                (custodian_dev, parent_domain),
                BlindDepotCursorV1 {
                    boot_epoch: new_boot_epoch,
                    last_seq: 0,
                },
            );
            let snapshot = state.blind_cursor_state.clone();
            let mut affected_domains = vec![parent_domain];
            let mut sync_peers = Vec::new();
            {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.save_blind_depot_cursor_state(&snapshot, entropy)?;
                if let Ok(links) = host.list_conversation_links(None) {
                    for link in links {
                        if link.parent_domain == parent_domain {
                            affected_domains.push(link.conversation_domain);
                        }
                    }
                }
                if let Ok(session) = host.host().session()
                    && let Ok(kernel) = session.kernel()
                    && let Ok(auth) = kernel.authority(parent_domain)
                    && let Ok(members) = auth.member_roles()
                {
                    for user in members.keys() {
                        if let Ok(id) = kernel.identity(*user)
                            && let Ok(devs) = id.active_devices()
                        {
                            for dev in devs {
                                let ep = dev.registration().endpoint;
                                if ep != local_ep {
                                    sync_peers.push(ep);
                                }
                            }
                        }
                    }
                }
            }
            for peer_ep in sync_peers {
                state.peer_backoff.remove(&peer_ep);
                state.peer_idle.remove(&peer_ep);
                let hints = state.peer_hints.entry(peer_ep).or_default();
                for &dom in &affected_domains {
                    let dom_hint = hints.domains.entry(dom).or_default();
                    dom_hint.control_dirty = true;
                    dom_hint.catalog_dirty = true;
                }
                state.sync_state.request_sync(peer_ep);
            }
            state.collect_sync_peers(local_ep);
            Ok(affected_domains)
        })
        .await??;

    for dom in domains_to_sync {
        inner.notify_domain_gossip(dom, SyncHintKind::DomainControlUpdated);
    }
    inner.notify_sync_work();
    Ok(())
}

pub(crate) async fn record_relayed_outbox<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    op: OperationId,
    predecessor: DomainControlId,
) -> Result<(), RuntimeError> {
    inner
        .with_durable_transition(move |state| {
            state.hydrate_blind_cursor_state();
            if state.blind_cursor_state.blind_relayed_outbox.get(&op) != Some(&predecessor) {
                state
                    .blind_cursor_state
                    .record_blind_relayed_outbox(op, predecessor)?;
                let snapshot = state.blind_cursor_state.clone();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.save_blind_depot_cursor_state(&snapshot, entropy)?;
            }
            Ok(())
        })
        .await?
}

pub(crate) fn retain_active_relayed_outbox<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    active: &BTreeSet<OperationId>,
) -> Result<(), ProductError> {
    state.hydrate_blind_cursor_state();
    let before = state.blind_cursor_state.blind_relayed_outbox.len();
    state
        .blind_cursor_state
        .blind_relayed_outbox
        .retain(|op, _| active.contains(op));
    if state.blind_cursor_state.blind_relayed_outbox.len() != before {
        let snapshot = state.blind_cursor_state.clone();
        let RuntimeState { host, entropy, .. } = state;
        if let Some(host) = host.as_mut() {
            host.save_blind_depot_cursor_state(&snapshot, entropy)?;
        }
    }
    Ok(())
}

/// Reset custodian `last_seq` cursors for `parent_domain` when a child conversation invite
/// or epoch rotation lands, while keeping `boot_epoch` and `seen_envelopes` intact.
pub(crate) fn reset_parent_domain_cursors_for_key_update_in_state<R, O>(
    state: &mut RuntimeState<R, O>,
    parent_domain: AccessDomainId,
) -> Result<bool, RuntimeError>
where
    R: InstallationRepository,
    O: ObjectRepository,
{
    state.hydrate_blind_cursor_state();
    let mut changed = false;
    for (&(_dev, dom), cursor) in &mut state.blind_cursor_state.cursors {
        if dom == parent_domain && cursor.last_seq != 0 {
            cursor.last_seq = 0;
            changed = true;
        }
    }
    if changed {
        let snapshot = state.blind_cursor_state.clone();
        let RuntimeState { host, entropy, .. } = state;
        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
        host.save_blind_depot_cursor_state(&snapshot, entropy)?;
    }
    Ok(changed)
}

pub(crate) async fn reset_parent_domain_cursors_for_key_update<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &super::super::state::RuntimeInner<R, O>,
    parent_domain: AccessDomainId,
) -> Result<bool, RuntimeError> {
    inner
        .with_durable_transition(move |state| {
            reset_parent_domain_cursors_for_key_update_in_state(state, parent_domain)
        })
        .await?
}
