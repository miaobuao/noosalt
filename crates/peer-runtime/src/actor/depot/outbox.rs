use std::collections::BTreeSet;
use std::sync::Arc;

use futures_util::stream::{FuturesUnordered, StreamExt};

use peer_workflows::{
    LocalBlindOutboxEntryV1, LocalBlindOutboxPayloadV1, LocalInviteDeliveryStateV1,
    MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS, ProductError, blind_outbox_invite_batch_entry_id,
};
use protocol_types::blind_mailbox::{
    BlindEnvelopeV1, BlindNamespaceV1, BlindPayloadV1, SYS_TOPIC_DOMAIN_DELTA_CAPSULE,
    SYS_TOPIC_MANAGEMENT_DECISION,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::conversation::{
    ConversationInvitePayloadV1, ConversationReceiptKindV1, ConversationReceiptPayloadV1,
    SYS_TOPIC_CONVERSATION_INVITE, SYS_TOPIC_CONVERSATION_RECEIPT, SYS_TOPIC_MANAGEMENT_PROPOSAL,
    SYS_TOPIC_WRITE_GRANT,
};
use protocol_types::{AccessDomainId, OperationId, UserId};
use replica_kernel::replication::ManagementSubmitRequest;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{SignedGrantV1, Subject};
use sha2::{Digest, Sha256};

use super::super::state::{RuntimeInner, RuntimeState};
use super::super::types::{RuntimeError, current_unix_ms};
use super::{
    BlindManagementProposalWireV1, BlindPublishResult, cursor_store,
    propagation::{MAX_CONCURRENT_BLIND_DIRECT_SENDS, default_ttl_ms, propagate_blind_envelope},
    routing::{CustodianCandidate, collect_domain_custodian_candidates},
};
use crate::cursor::ProductEvent;

const CONVERSATION_RECEIPT_BROADCAST_THRESHOLD: usize = 32;

fn outbox_flush_priority(payload: &LocalBlindOutboxPayloadV1) -> u8 {
    match payload {
        LocalBlindOutboxPayloadV1::PrivateInvite { .. } => 0,
        LocalBlindOutboxPayloadV1::WriteGrant { .. }
        | LocalBlindOutboxPayloadV1::ManagementProposal { .. }
        | LocalBlindOutboxPayloadV1::ManagementDecision { .. } => 1,
        LocalBlindOutboxPayloadV1::DomainDeltaCapsule { .. } => 2,
        LocalBlindOutboxPayloadV1::Receipt { .. } => 3,
    }
}

pub(crate) async fn flush_blind_outbox_best_effort<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
) -> bool {
    let Ok(_guard) = inner.blind_outbox_flush_lock.try_lock() else {
        return false;
    };
    Box::pin(flush_blind_outbox_inner(inner))
        .await
        .is_ok_and(|n| n > 0)
}

pub(crate) async fn flush_blind_outbox_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
) -> Result<usize, RuntimeError> {
    let mut entries = inner
        .with_committed_state_blocking(|state| {
            let host = state.host_mut()?;
            Ok(host.list_blind_outbox_entries()?)
        })
        .await?;
    entries.sort_by(|a, b| {
        outbox_flush_priority(&a.payload)
            .cmp(&outbox_flush_priority(&b.payload))
            .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
            .then_with(|| a.entry_id.cmp(&b.entry_id))
    });

    let mut flushed = 0_usize;
    let wire_now_ms = current_unix_ms();
    let expires_at_ms = wire_now_ms.saturating_add(default_ttl_ms());

    for entry in entries {
        let entry_id = entry.entry_id.clone();
        match entry.payload {
            LocalBlindOutboxPayloadV1::PrivateInvite {
                invite,
                pending_recipients,
            } => {
                if let Ok(outcome) = Box::pin(deliver_system_inline_to_recipients(
                    inner,
                    entry.parent_domain,
                    pending_recipients.clone(),
                    SYS_TOPIC_CONVERSATION_INVITE,
                    &invite.to_canonical_bytes(),
                    wire_now_ms,
                    expires_at_ms,
                ))
                .await
                {
                    let conv_domain = invite.conversation_domain;
                    let mut direct_users = Vec::new();
                    let mut custody_users = Vec::new();
                    let mut remaining = Vec::new();
                    for u in pending_recipients {
                        if outcome.delivered_users.contains(&u) {
                            direct_users.push(u);
                        } else if outcome.stored_custodians > 0 {
                            custody_users.push(u);
                        } else {
                            remaining.push(u);
                        }
                    }
                    let batch_status = if !remaining.is_empty() {
                        LocalInviteDeliveryStateV1::Pending
                    } else if !custody_users.is_empty() {
                        LocalInviteDeliveryStateV1::CustodianStored
                    } else {
                        LocalInviteDeliveryStateV1::Delivered
                    };
                    let remaining_entry = if remaining.is_empty() {
                        None
                    } else {
                        Some(LocalBlindOutboxEntryV1 {
                            entry_id: entry_id.clone(),
                            parent_domain: entry.parent_domain,
                            target_domain: conv_domain,
                            payload: LocalBlindOutboxPayloadV1::PrivateInvite {
                                invite,
                                pending_recipients: remaining,
                            },
                            created_at_ms: entry.created_at_ms,
                        })
                    };
                    inner
                        .with_durable_transition(move |state| {
                            let RuntimeState { host, entropy, .. } = state;
                            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                            host.complete_blind_outbox_invite_batch(
                                &entry_id,
                                conv_domain,
                                remaining_entry,
                                batch_status,
                                &direct_users,
                                &custody_users,
                                entropy,
                            )?;
                            Ok(())
                        })
                        .await??;
                    if batch_status != LocalInviteDeliveryStateV1::Pending {
                        flushed += 1;
                    }
                }
            }
            LocalBlindOutboxPayloadV1::Receipt {
                conversation_domain,
                kind,
                up_to_message_id,
                up_to_created_at_ms,
                pending_recipients: _,
            } => {
                if deliver_receipt_envelope(
                    inner,
                    entry.parent_domain,
                    conversation_domain,
                    kind,
                    up_to_message_id,
                    up_to_created_at_ms,
                    wire_now_ms,
                    expires_at_ms,
                )
                .await
                .is_ok_and(|covered| covered)
                    && remove_outbox_entry(inner, entry_id).await.is_ok()
                {
                    flushed += 1;
                }
            }
            LocalBlindOutboxPayloadV1::WriteGrant {
                grant,
                pending_recipients,
            } => {
                if let Ok(outcome) = Box::pin(deliver_system_inline_to_recipients(
                    inner,
                    entry.parent_domain,
                    pending_recipients,
                    SYS_TOPIC_WRITE_GRANT,
                    &grant.to_canonical_bytes(),
                    wire_now_ms,
                    expires_at_ms,
                ))
                .await
                    && outcome.all_recipients_covered
                    && remove_outbox_entry(inner, entry_id).await.is_ok()
                {
                    flushed += 1;
                }
            }
            LocalBlindOutboxPayloadV1::ManagementDecision {
                decision,
                recipient,
            } => {
                if let Ok(outcome) = Box::pin(deliver_system_inline_to_recipients(
                    inner,
                    entry.parent_domain,
                    vec![recipient.user],
                    SYS_TOPIC_MANAGEMENT_DECISION,
                    &decision.to_canonical_bytes(),
                    wire_now_ms,
                    expires_at_ms,
                ))
                .await
                    && outcome.all_recipients_covered
                    && remove_outbox_entry(inner, entry_id).await.is_ok()
                {
                    flushed += 1;
                }
            }
            LocalBlindOutboxPayloadV1::ManagementProposal {
                operation_id,
                request,
                recipient_host,
            } => {
                let wire = BlindManagementProposalWireV1 {
                    operation_id,
                    request: ManagementSubmitRequest::Domain {
                        request: Box::new(*request),
                        user_controls: Vec::new(),
                        grant_prior_history: false,
                    },
                };
                if let Ok(outcome) = Box::pin(deliver_system_inline_to_recipients(
                    inner,
                    entry.parent_domain,
                    vec![recipient_host.user],
                    SYS_TOPIC_MANAGEMENT_PROPOSAL,
                    &wire.to_canonical_bytes(),
                    wire_now_ms,
                    expires_at_ms,
                ))
                .await
                    && outcome.all_recipients_covered
                    && remove_outbox_entry(inner, entry_id).await.is_ok()
                {
                    flushed += 1;
                }
            }
            LocalBlindOutboxPayloadV1::DomainDeltaCapsule {
                capsule,
                pending_recipients,
            } => {
                if let Ok((_res, all_covered)) = Box::pin(deliver_capsule_to_audience(
                    inner,
                    entry.parent_domain,
                    entry.target_domain,
                    *capsule,
                    pending_recipients,
                    wire_now_ms,
                    expires_at_ms,
                ))
                .await
                    && all_covered
                    && remove_outbox_entry(inner, entry_id).await.is_ok()
                {
                    flushed += 1;
                }
            }
        }
    }

    Ok(flushed)
}

async fn remove_outbox_entry<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    entry_id: String,
) -> Result<(), RuntimeError> {
    inner
        .with_durable_transition(move |state| {
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let _ = host.remove_blind_outbox_entry(&entry_id, entropy)?;
            Ok(())
        })
        .await?
}

pub(crate) async fn deliver_private_invite_with_outbox<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    invite: ConversationInvitePayloadV1,
    recipient_users: Vec<UserId>,
    created_at_ms: u64,
) -> Result<BlindPublishResult, RuntimeError> {
    let recipients: Vec<UserId> = recipient_users
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if recipients.is_empty() {
        return Ok(BlindPublishResult {
            message_id: [0_u8; 32],
            delivered_direct: 0,
            stored_custodians: 0,
        });
    }
    let parent_domain = invite.parent_domain;
    let conv_domain = invite.conversation_domain;
    let invite_clone = invite.clone();
    let staged_batches = inner
        .with_committed_state_blocking(move |state| {
            let (local, authorized, _, _) =
                collect_domain_custodian_candidates(state, parent_domain, &recipients)?;
            let target_recipients: Vec<UserId> = authorized
                .into_iter()
                .filter(|u| *u != local.user)
                .collect();
            if target_recipients.is_empty() {
                return Ok(Vec::new());
            }
            let mut batch_entries = Vec::new();
            let mut batch_specs = Vec::new();
            for (batch_idx, chunk) in target_recipients
                .chunks(MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS)
                .enumerate()
            {
                let entry_id = blind_outbox_invite_batch_entry_id(conv_domain, batch_idx);
                batch_entries.push(LocalBlindOutboxEntryV1 {
                    entry_id: entry_id.clone(),
                    parent_domain,
                    target_domain: conv_domain,
                    payload: LocalBlindOutboxPayloadV1::PrivateInvite {
                        invite: Box::new(invite_clone.clone()),
                        pending_recipients: chunk.to_vec(),
                    },
                    created_at_ms,
                });
                batch_specs.push((entry_id, chunk.to_vec()));
            }
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            host.upsert_blind_outbox_entries(batch_entries, entropy)?;
            Ok(batch_specs)
        })
        .await?;

    let wire_now_ms = current_unix_ms();
    let expires_at_ms = wire_now_ms.saturating_add(default_ttl_ms());
    let payload = invite.to_canonical_bytes();

    let mut total_direct = 0_usize;
    let mut total_custodians = 0_usize;
    let mut last_id = [0_u8; 32];
    for (entry_id, chunk) in staged_batches {
        let outcome = Box::pin(deliver_system_inline_to_recipients(
            inner,
            parent_domain,
            chunk.clone(),
            SYS_TOPIC_CONVERSATION_INVITE,
            &payload,
            wire_now_ms,
            expires_at_ms,
        ))
        .await?;
        total_direct += outcome.delivered_users.len();
        total_custodians += outcome.stored_custodians;
        if outcome.last_envelope_id != [0_u8; 32] {
            last_id = outcome.last_envelope_id;
        }
        let mut direct_users = Vec::new();
        let mut custody_users = Vec::new();
        let mut remaining = Vec::new();
        for u in chunk {
            if outcome.delivered_users.contains(&u) {
                direct_users.push(u);
            } else if outcome.stored_custodians > 0 {
                custody_users.push(u);
            } else {
                remaining.push(u);
            }
        }
        let batch_status = if !remaining.is_empty() {
            LocalInviteDeliveryStateV1::Pending
        } else if !custody_users.is_empty() {
            LocalInviteDeliveryStateV1::CustodianStored
        } else {
            LocalInviteDeliveryStateV1::Delivered
        };
        let remaining_entry = if remaining.is_empty() {
            None
        } else {
            Some(LocalBlindOutboxEntryV1 {
                entry_id: entry_id.clone(),
                parent_domain,
                target_domain: conv_domain,
                payload: LocalBlindOutboxPayloadV1::PrivateInvite {
                    invite: Box::new(invite.clone()),
                    pending_recipients: remaining,
                },
                created_at_ms,
            })
        };
        inner
            .with_durable_transition(move |state| {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.complete_blind_outbox_invite_batch(
                    &entry_id,
                    conv_domain,
                    remaining_entry,
                    batch_status,
                    &direct_users,
                    &custody_users,
                    entropy,
                )?;
                Ok(())
            })
            .await??;
    }

    Ok(BlindPublishResult {
        message_id: last_id,
        delivered_direct: total_direct,
        stored_custodians: total_custodians,
    })
}

pub(crate) async fn deliver_write_resource_grant_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    grant: SignedGrantV1,
) -> Result<BlindPublishResult, RuntimeError> {
    grant.verify_signature()?;
    let Some(action) = grant.write_resource() else {
        return Err(RuntimeError::Product(ProductError::InvalidInput));
    };
    let wire_now_ms = current_unix_ms();
    let expires_at_ms = wire_now_ms.saturating_add(default_ttl_ms());
    let outcome = Box::pin(deliver_system_inline_to_recipients(
        inner,
        action.domain,
        vec![action.grantee],
        SYS_TOPIC_WRITE_GRANT,
        &grant.to_canonical_bytes(),
        wire_now_ms,
        expires_at_ms,
    ))
    .await?;
    Ok(BlindPublishResult {
        message_id: outcome.last_envelope_id,
        delivered_direct: outcome.delivered_users.len(),
        stored_custodians: outcome.stored_custodians,
    })
}

pub(crate) async fn publish_conversation_receipt_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    parent_space_domain: AccessDomainId,
    conversation_domain: AccessDomainId,
    kind: ConversationReceiptKindV1,
    up_to_message_id: String,
    up_to_created_at_ms: u64,
) -> Result<(BlindPublishResult, bool), RuntimeError> {
    if up_to_message_id.is_empty() {
        return Err(RuntimeError::Product(ProductError::InvalidInput));
    }
    let msg_id_for_state = up_to_message_id.clone();
    let advanced = inner
        .with_committed_state_blocking(move |state| {
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let local_user = host.status().subject.ok_or(RuntimeError::NoHost)?.user;
            Ok(host.record_conversation_receipt(
                conversation_domain,
                local_user,
                kind,
                &msg_id_for_state,
                up_to_created_at_ms,
                entropy,
            )?)
        })
        .await?;
    if !advanced {
        return Ok((
            BlindPublishResult {
                message_id: [0_u8; 32],
                delivered_direct: 0,
                stored_custodians: 0,
            },
            false,
        ));
    }
    let now_ms = current_unix_ms();
    let expires_at_ms = now_ms.saturating_add(default_ttl_ms());

    let prepared = inner
        .with_committed_state_blocking(move |state| {
            let local_user = state
                .host()?
                .status()
                .subject
                .ok_or(RuntimeError::NoHost)?
                .user;
            let members = state
                .host_mut()?
                .conversation_members(conversation_domain)?;
            if members.len() > CONVERSATION_RECEIPT_BROADCAST_THRESHOLD {
                return Ok(None);
            }
            let others: Vec<UserId> = members.into_iter().filter(|u| *u != local_user).collect();
            if others.is_empty() {
                return Ok(None);
            }
            let (local, audience, user_targets, all_custodians) =
                collect_domain_custodian_candidates(state, parent_space_domain, &others)?;
            let _ = local;
            let payload = BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::System,
                topic: SYS_TOPIC_CONVERSATION_RECEIPT.to_owned(),
                data: ConversationReceiptPayloadV1 {
                    parent_space_domain,
                    conversation_domain,
                    kind,
                    up_to_message_id,
                    up_to_created_at_ms,
                }
                .to_canonical_bytes(),
            };
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (envelope, routing_key) = host.seal_group_blind_envelope_for_conversation(
                parent_space_domain,
                conversation_domain,
                payload,
                now_ms,
                expires_at_ms.saturating_sub(now_ms),
                entropy,
            )?;
            Ok(Some((
                envelope,
                routing_key,
                audience,
                user_targets,
                all_custodians,
            )))
        })
        .await?;

    let Some((envelope, routing_key, audience, user_targets, all_custodians)) = prepared else {
        return Ok((
            BlindPublishResult {
                message_id: [0_u8; 32],
                delivered_direct: 0,
                stored_custodians: 0,
            },
            true,
        ));
    };
    let msg_id = *envelope.envelope_id.as_bytes();
    let outcome = propagate_blind_envelope(
        inner,
        parent_space_domain,
        conversation_domain,
        envelope,
        routing_key,
        &audience,
        &user_targets,
        &all_custodians,
    )
    .await;
    Ok((
        BlindPublishResult {
            message_id: msg_id,
            delivered_direct: outcome.delivered_users.len(),
            stored_custodians: outcome.stored_custodians,
        },
        true,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "delivers watermarked receipt envelope for outbox retry"
)]
async fn deliver_receipt_envelope<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    parent_space_domain: AccessDomainId,
    conversation_domain: AccessDomainId,
    kind: ConversationReceiptKindV1,
    up_to_message_id: String,
    up_to_created_at_ms: u64,
    wire_now_ms: u64,
    expires_at_ms: u64,
) -> Result<bool, RuntimeError> {
    let prepared = inner
        .with_committed_state_blocking(move |state| {
            let members = state
                .host_mut()?
                .conversation_members(conversation_domain)?;
            let local_user = state
                .host()?
                .status()
                .subject
                .ok_or(RuntimeError::NoHost)?
                .user;
            let others: Vec<UserId> = members.into_iter().filter(|u| *u != local_user).collect();
            if others.is_empty() {
                return Ok(None);
            }
            let (_, audience, user_targets, all_custodians) =
                collect_domain_custodian_candidates(state, parent_space_domain, &others)?;
            let payload = BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::System,
                topic: SYS_TOPIC_CONVERSATION_RECEIPT.to_owned(),
                data: ConversationReceiptPayloadV1 {
                    parent_space_domain,
                    conversation_domain,
                    kind,
                    up_to_message_id,
                    up_to_created_at_ms,
                }
                .to_canonical_bytes(),
            };
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (envelope, routing_key) = host.seal_group_blind_envelope_for_conversation(
                parent_space_domain,
                conversation_domain,
                payload,
                wire_now_ms,
                expires_at_ms.saturating_sub(wire_now_ms),
                entropy,
            )?;
            Ok(Some((
                envelope,
                routing_key,
                audience,
                user_targets,
                all_custodians,
            )))
        })
        .await?;
    let Some((envelope, routing_key, audience, user_targets, all_custodians)) = prepared else {
        return Ok(true);
    };
    let outcome = propagate_blind_envelope(
        inner,
        parent_space_domain,
        conversation_domain,
        envelope,
        routing_key,
        &audience,
        &user_targets,
        &all_custodians,
    )
    .await;
    Ok(outcome.all_recipients_covered)
}

pub(crate) async fn deliver_capsule_to_audience<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    parent_space_domain: AccessDomainId,
    target_domain: AccessDomainId,
    capsule: protocol_types::blind_mailbox::DomainDeltaCapsuleV1,
    recipient_users: Vec<UserId>,
    wire_now_ms: u64,
    expires_at_ms: u64,
) -> Result<(BlindPublishResult, bool), RuntimeError> {
    let raw_capsule = capsule.to_canonical_bytes();
    let msg_id: [u8; 32] = Sha256::digest(&raw_capsule).into();
    type PerRecipientCapsulePlan = (
        BlindEnvelopeV1,
        [u8; 32],
        UserId,
        Vec<(UserId, Vec<(Subject, protocol_types::EndpointId)>)>,
    );
    enum PreparedCapsule {
        Empty,
        Group {
            envelope: Box<BlindEnvelopeV1>,
            routing_key: [u8; 32],
            audience: Vec<UserId>,
            user_targets: Vec<(UserId, Vec<(Subject, protocol_types::EndpointId)>)>,
            all_custodians: Vec<CustodianCandidate>,
        },
        PerRecipient {
            plans: Vec<PerRecipientCapsulePlan>,
            all_custodians: Vec<CustodianCandidate>,
        },
    }

    let prepared = inner
        .with_committed_state_blocking(move |state| {
            let is_conversation = state
                .host_mut()?
                .conversation_link(target_domain)?
                .is_some();
            let resolved_recipients = if recipient_users.is_empty() {
                let local_user = state
                    .host()?
                    .status()
                    .subject
                    .ok_or(RuntimeError::NoHost)?
                    .user;
                if is_conversation {
                    state
                        .host_mut()?
                        .conversation_members(target_domain)?
                        .into_iter()
                        .filter(|u| *u != local_user)
                        .collect()
                } else {
                    let kernel = state.session()?.kernel()?;
                    let auth = kernel.authority(parent_space_domain)?;
                    auth.member_roles()?
                        .keys()
                        .copied()
                        .filter(|u| *u != local_user && auth.can_read_content(*u).is_ok())
                        .collect()
                }
            } else {
                recipient_users
            };
            if resolved_recipients.is_empty() {
                return Ok(PreparedCapsule::Empty);
            }

            let (_, audience, user_targets, all_custodians) = collect_domain_custodian_candidates(
                state,
                parent_space_domain,
                &resolved_recipients,
            )?;
            if user_targets.is_empty() {
                return Ok(PreparedCapsule::Empty);
            }
            let payload = BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::System,
                topic: SYS_TOPIC_DOMAIN_DELTA_CAPSULE.to_owned(),
                data: raw_capsule,
            };
            let ttl_ms = expires_at_ms.saturating_sub(wire_now_ms);
            if is_conversation {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let (envelope, routing_key) = host.seal_group_blind_envelope_for_conversation(
                    parent_space_domain,
                    target_domain,
                    payload,
                    wire_now_ms,
                    ttl_ms,
                    entropy,
                )?;
                Ok(PreparedCapsule::Group {
                    envelope: Box::new(envelope),
                    routing_key,
                    audience,
                    user_targets,
                    all_custodians,
                })
            } else {
                let mut plans = Vec::new();
                for (user, devs) in user_targets {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let (envelope, routing_key) = host.seal_blind_envelope_for_recipient(
                        parent_space_domain,
                        user,
                        payload.clone(),
                        wire_now_ms,
                        ttl_ms,
                        entropy,
                    )?;
                    plans.push((envelope, routing_key, user, vec![(user, devs)]));
                }
                Ok(PreparedCapsule::PerRecipient {
                    plans,
                    all_custodians,
                })
            }
        })
        .await?;

    match prepared {
        PreparedCapsule::Empty => Ok((
            BlindPublishResult {
                message_id: msg_id,
                delivered_direct: 0,
                stored_custodians: 0,
            },
            true,
        )),
        PreparedCapsule::Group {
            envelope,
            routing_key,
            audience,
            user_targets,
            all_custodians,
        } => {
            let outcome = propagate_blind_envelope(
                inner,
                parent_space_domain,
                target_domain,
                *envelope,
                routing_key,
                &audience,
                &user_targets,
                &all_custodians,
            )
            .await;
            Ok((
                BlindPublishResult {
                    message_id: msg_id,
                    delivered_direct: outcome.delivered_users.len(),
                    stored_custodians: outcome.stored_custodians,
                },
                outcome.all_recipients_covered,
            ))
        }
        PreparedCapsule::PerRecipient {
            plans,
            all_custodians,
        } => {
            let mut delivered = 0_usize;
            let mut stored = 0_usize;
            let mut all_covered = true;
            let mut pending = plans.into_iter();
            let mut in_flight = FuturesUnordered::new();
            let all_custodians_ref = &all_custodians;
            let spawn_one =
                |(envelope, routing_key, user, single_target): PerRecipientCapsulePlan| {
                    Box::pin(async move {
                        let single_target = single_target;
                        propagate_blind_envelope(
                            inner,
                            parent_space_domain,
                            parent_space_domain,
                            envelope,
                            routing_key,
                            &[user],
                            &single_target,
                            all_custodians_ref,
                        )
                        .await
                    })
                };

            for _ in 0..MAX_CONCURRENT_BLIND_DIRECT_SENDS {
                let Some(plan) = pending.next() else {
                    break;
                };
                in_flight.push(spawn_one(plan));
            }
            while let Some(outcome) = in_flight.next().await {
                delivered += outcome.delivered_users.len();
                stored += outcome.stored_custodians;
                all_covered &= outcome.all_recipients_covered;
                if let Some(plan) = pending.next() {
                    in_flight.push(spawn_one(plan));
                }
            }
            Ok((
                BlindPublishResult {
                    message_id: msg_id,
                    delivered_direct: delivered,
                    stored_custodians: stored,
                },
                all_covered,
            ))
        }
    }
}

pub(crate) struct SystemInlineDeliveryResult {
    pub(crate) last_envelope_id: [u8; 32],
    pub(crate) delivered_users: BTreeSet<UserId>,
    pub(crate) stored_custodians: usize,
    pub(crate) all_recipients_covered: bool,
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared helper for recipient-keyed inline blind envelopes (invites, grants, decisions, app signals)"
)]
pub(crate) async fn deliver_inline_to_recipients<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    parent_domain: AccessDomainId,
    recipient_users: Vec<UserId>,
    namespace: BlindNamespaceV1,
    topic: &str,
    data: &[u8],
    wire_now_ms: u64,
    expires_at_ms: u64,
) -> Result<SystemInlineDeliveryResult, RuntimeError> {
    let topic_owned = topic.to_owned();
    let data_vec = data.to_vec();
    let (plans, all_custodians) = inner
        .with_committed_state_blocking(move |state| {
            let (_, _, user_targets, all_custodians) =
                collect_domain_custodian_candidates(state, parent_domain, &recipient_users)?;
            let ttl_ms = expires_at_ms.saturating_sub(wire_now_ms);
            let payload = BlindPayloadV1::Inline {
                namespace,
                topic: topic_owned,
                data: data_vec,
            };
            let mut plans = Vec::new();
            for (user, devs) in user_targets {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let (envelope, routing_key) = host.seal_blind_envelope_for_recipient(
                    parent_domain,
                    user,
                    payload.clone(),
                    wire_now_ms,
                    ttl_ms,
                    entropy,
                )?;
                plans.push((envelope, routing_key, user, vec![(user, devs)]));
            }
            Ok((plans, all_custodians))
        })
        .await?;

    let mut result = SystemInlineDeliveryResult {
        last_envelope_id: [0_u8; 32],
        delivered_users: BTreeSet::new(),
        stored_custodians: 0,
        all_recipients_covered: true,
    };
    for (envelope, routing_key, user, target) in plans {
        result.last_envelope_id = *envelope.envelope_id.as_bytes();
        let outcome = propagate_blind_envelope(
            inner,
            parent_domain,
            parent_domain,
            envelope,
            routing_key,
            &[user],
            &target,
            &all_custodians,
        )
        .await;
        result.delivered_users.extend(outcome.delivered_users);
        result.stored_custodians += outcome.stored_custodians;
        if !outcome.all_recipients_covered {
            result.all_recipients_covered = false;
        }
    }
    Ok(result)
}

async fn deliver_system_inline_to_recipients<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    parent_domain: AccessDomainId,
    recipient_users: Vec<UserId>,
    topic: &str,
    data: &[u8],
    wire_now_ms: u64,
    expires_at_ms: u64,
) -> Result<SystemInlineDeliveryResult, RuntimeError> {
    deliver_inline_to_recipients(
        inner,
        parent_domain,
        recipient_users,
        BlindNamespaceV1::System,
        topic,
        data,
        wire_now_ms,
        expires_at_ms,
    )
    .await
}

pub(crate) async fn relay_pending_outbox_via_blind_mailbox_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
) -> Result<usize, RuntimeError> {
    let _guard = inner.blind_outbox_flush_lock.lock().await;
    let ops = inner
        .with_durable_transition(|state| {
            let ops = state.host_mut()?.pending_outbox_operations(None)?;
            let active: BTreeSet<OperationId> = ops.iter().copied().collect();
            cursor_store::retain_active_relayed_outbox(state, &active)?;
            Ok(ops)
        })
        .await??;

    if ops.is_empty() {
        return Ok(0);
    }

    let mut relayed = 0_usize;
    let wire_now_ms = current_unix_ms();
    let expires_at_ms = wire_now_ms.saturating_add(default_ttl_ms());

    for op in ops {
        let prepared = inner
            .with_durable_transition(move |state| {
                state.hydrate_blind_cursor_state();
                let Some(local_subject) = state.host.as_ref().and_then(|h| h.status().subject)
                else {
                    return Ok(None);
                };
                let (domain, host_subject) = {
                    let host = state.host_mut()?;
                    let status = host.outbox_status(op)?;
                    if status.phase != peer_workflows::OutboxPhase::Prepared {
                        return Ok(None);
                    }
                    let ControlScope::Domain(domain) = status.scope else {
                        return Ok(None);
                    };
                    let kernel = host.host().session()?.kernel()?;
                    let Ok(manager) = kernel.authority(domain).and_then(|auth| auth.manager())
                    else {
                        return Ok(None);
                    };
                    (domain, manager.host)
                };
                if host_subject.user == local_subject.user {
                    return Ok(None);
                }

                let (prep_res, changed_phase) = {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let previous = host.outbox_status(op)?.phase;
                    let res = host.with_session_and_objects(|session, _, caller| {
                        Ok(session.prepare_outbox_submission(caller, op, entropy))
                    })?;
                    let is_err = res.is_err();
                    let phase = host.outbox_status(op).ok().map(|s| s.phase);
                    (res, phase.filter(|p| *p != previous || is_err))
                };
                if let Some(phase) = changed_phase {
                    state.emit(ProductEvent::OutboxUpdated {
                        operation: op,
                        phase,
                    });
                }
                let Ok(Some(req @ ManagementSubmitRequest::Domain { .. })) = prep_res else {
                    return Ok(None);
                };
                let ManagementSubmitRequest::Domain { ref request, .. } = req else {
                    return Ok(None);
                };
                let predecessor = request.body.predecessor;
                if state.blind_cursor_state.blind_relayed_outbox.get(&op) == Some(&predecessor) {
                    return Ok(None);
                }
                let payload = BlindManagementProposalWireV1 {
                    operation_id: op,
                    request: req,
                }
                .to_canonical_bytes();
                Ok(Some((domain, predecessor, host_subject.user, payload)))
            })
            .await??;

        let Some((domain, predecessor, host_user, payload)) = prepared else {
            continue;
        };
        if let Ok(res) = Box::pin(deliver_system_inline_to_recipients(
            inner,
            domain,
            vec![host_user],
            SYS_TOPIC_MANAGEMENT_PROPOSAL,
            &payload,
            wire_now_ms,
            expires_at_ms,
        ))
        .await
            && (!res.delivered_users.is_empty() || res.stored_custodians > 0)
        {
            cursor_store::record_relayed_outbox(inner, op, predecessor).await?;
            relayed += 1;
        }
    }

    Ok(relayed)
}
