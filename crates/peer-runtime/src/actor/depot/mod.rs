pub mod cursor_store;
pub(crate) mod inbound;
pub(crate) mod outbox;
pub mod propagation;
pub mod routing;
pub(crate) mod server;

use std::collections::BTreeSet;

use peer_workflows::{
    ControlEvidence, ControlEvidenceKey, LocalBlindOutboxEntryV1, LocalBlindOutboxPayloadV1,
    LocalConversationLinkV1, LocalInviteDeliveryStateV1, ProductError,
};
use protocol_types::blind_mailbox::{
    BlindNamespaceV1, DomainDeltaCapsuleV1, MAX_BLIND_ENVELOPE_PAYLOAD_BYTES, MAX_CAPSULE_FACTS,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::conversation::{
    ConversationInvitePayloadV1, ConversationKind, ConversationReceiptKindV1,
};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, FactId, OperationId, ResourceId, ResourceKind,
    ResourceRef, SpaceId, UserId,
};
use replica_kernel::SignedGrantV1;
use replica_kernel::replication::ManagementSubmitRequest;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use sha2::{Digest, Sha256};

use super::RuntimeHandle;
use super::state::RuntimeState;
use super::types::{RuntimeError, current_unix_ms, current_unix_secs};
use crate::blind_mailbox::BlindMailboxStats;
use crate::gossip::SyncHintKind;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlindDeliveryMode {
    Ephemeral,
    Reliable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindPublishResult {
    pub message_id: [u8; 32],
    pub delivered_direct: usize,
    pub stored_custodians: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BlindManagementProposalWireV1 {
    pub(crate) operation_id: OperationId,
    pub(crate) request: ManagementSubmitRequest,
}

impl WireValue for BlindManagementProposalWireV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.operation_id.encode(encoder);
        self.request.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            operation_id: OperationId::decode(decoder)?,
            request: ManagementSubmitRequest::decode(decoder)?,
        })
    }
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub async fn blind_mailbox_stats(&self) -> BlindMailboxStats {
        let store = self.inner.blind_mailbox.lock().await;
        store.stats()
    }

    pub async fn has_pending_blind_invite_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<bool, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.has_pending_blind_invite(conversation_domain)?)
            })
            .await
    }

    pub async fn blind_invite_delivery_status_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<Option<LocalInviteDeliveryStateV1>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.blind_invite_delivery_status(conversation_domain)?)
            })
            .await
    }

    pub async fn blind_invite_delivery_details_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<
        (
            Option<LocalInviteDeliveryStateV1>,
            std::collections::BTreeSet<UserId>,
        ),
        RuntimeError,
    > {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.blind_invite_delivery_details(conversation_domain)?)
            })
            .await
    }

    pub async fn has_pending_blind_outbox_committed(
        &self,
        target_domain: AccessDomainId,
    ) -> Result<bool, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let entries = state.host_mut()?.list_blind_outbox_entries()?;
                Ok(entries
                    .into_iter()
                    .any(|entry| entry.target_domain == target_domain))
            })
            .await
    }

    pub async fn pull_blind_mailbox_now(&self) -> Result<usize, RuntimeError> {
        Box::pin(inbound::pull_blind_mailbox_now_inner(&self.inner)).await
    }

    pub async fn flush_blind_outbox_now(&self) -> Result<usize, RuntimeError> {
        let _guard = self.inner.blind_outbox_flush_lock.lock().await;
        Box::pin(outbox::flush_blind_outbox_inner(&self.inner)).await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors peer-workflows Host::create_private_conversation_payload explicit inputs"
    )]
    pub async fn create_private_conversation_payload_committed(
        &self,
        operation: OperationId,
        parent_space: SpaceId,
        kind: ConversationKind,
        title: Option<String>,
        other_participants: Vec<UserId>,
        conversation_domain: AccessDomainId,
        root_directory: ResourceId,
        messages_log: ResourceId,
        attachments_directory: ResourceId,
        entrypoints: Vec<(EndpointId, Vec<String>)>,
    ) -> Result<(LocalConversationLinkV1, ConversationInvitePayloadV1), RuntimeError> {
        let local_ep = self.endpoint_id();
        let created_at_ms = current_unix_secs().saturating_mul(1000);
        let (link, payload) = self
            .inner
            .with_committed_state_blocking(move |state| {
                let profile = state.protocol_profile;
                state.invalidate_authoritative_peers();
                let (link, payload) = {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    host.create_private_conversation_payload(
                        operation,
                        parent_space,
                        kind,
                        title,
                        other_participants,
                        conversation_domain,
                        root_directory,
                        messages_log,
                        attachments_directory,
                        profile,
                        entrypoints,
                        created_at_ms,
                        entropy,
                    )?
                };
                state
                    .domain_anchors
                    .entry(link.conversation_domain)
                    .or_insert(link.conversation_genesis);
                state.collect_sync_peers(local_ep);
                Ok((link, payload))
            })
            .await?;

        self.inner.reconcile_gossip_topics();
        self.inner
            .notify_domain_gossip(link.conversation_domain, SyncHintKind::DomainControlUpdated);
        self.inner.notify_sync_work();
        Ok((link, payload))
    }

    pub async fn publish_blind_message(
        &self,
        parent_domain: AccessDomainId,
        recipient_users: Vec<UserId>,
        namespace: BlindNamespaceV1,
        topic: String,
        payload: Vec<u8>,
        mode: BlindDeliveryMode,
    ) -> Result<BlindPublishResult, RuntimeError> {
        if topic.is_empty() || recipient_users.is_empty() {
            return Err(RuntimeError::Product(ProductError::InvalidInput));
        }
        match mode {
            BlindDeliveryMode::Ephemeral => {
                let BlindNamespaceV1::App(app_id) = namespace else {
                    return Err(RuntimeError::Product(ProductError::InvalidInput));
                };
                let delivered_direct = self
                    .send_member_channel_message(
                        parent_domain,
                        recipient_users,
                        app_id,
                        topic,
                        payload.clone(),
                    )
                    .await?;
                let message_id: [u8; 32] = Sha256::digest(&payload).into();
                Ok(BlindPublishResult {
                    message_id,
                    delivered_direct,
                    stored_custodians: 0,
                })
            }
            BlindDeliveryMode::Reliable => {
                if payload.len() > MAX_BLIND_ENVELOPE_PAYLOAD_BYTES {
                    return Err(RuntimeError::Product(ProductError::InvalidInput));
                }
                let wire_now_ms = current_unix_ms();
                let expires_at_ms = wire_now_ms.saturating_add(propagation::default_ttl_ms());
                let res = Box::pin(outbox::deliver_inline_to_recipients(
                    &self.inner,
                    parent_domain,
                    recipient_users,
                    namespace,
                    &topic,
                    &payload,
                    wire_now_ms,
                    expires_at_ms,
                ))
                .await?;
                Ok(BlindPublishResult {
                    message_id: res.last_envelope_id,
                    delivered_direct: res.delivered_users.len(),
                    stored_custodians: res.stored_custodians,
                })
            }
        }
    }

    pub async fn send_private_conversation_invite_reliable(
        &self,
        invite: ConversationInvitePayloadV1,
        recipient_users: Vec<UserId>,
    ) -> Result<BlindPublishResult, RuntimeError> {
        if recipient_users.is_empty() {
            return Err(RuntimeError::Product(ProductError::InvalidInput));
        }
        let _outbox_guard = self.inner.blind_outbox_flush_lock.lock().await;
        let created_at_ms = current_unix_ms();
        Box::pin(outbox::deliver_private_invite_with_outbox(
            &self.inner,
            invite,
            recipient_users,
            created_at_ms,
        ))
        .await
    }

    pub async fn send_conversation_receipt_reliable(
        &self,
        parent_space_domain: AccessDomainId,
        conversation_domain: AccessDomainId,
        kind: ConversationReceiptKindV1,
        up_to_message_id: String,
        up_to_created_at_ms: u64,
    ) -> Result<(BlindPublishResult, bool), RuntimeError> {
        Box::pin(outbox::publish_conversation_receipt_inner(
            &self.inner,
            parent_space_domain,
            conversation_domain,
            kind,
            up_to_message_id,
            up_to_created_at_ms,
        ))
        .await
    }

    pub async fn deliver_write_resource_grant_reliable(
        &self,
        grant: SignedGrantV1,
    ) -> Result<BlindPublishResult, RuntimeError> {
        Box::pin(outbox::deliver_write_resource_grant_inner(
            &self.inner,
            grant,
        ))
        .await
    }

    pub async fn relay_pending_outbox_via_blind_mailbox(&self) -> Result<usize, RuntimeError> {
        Box::pin(outbox::relay_pending_outbox_via_blind_mailbox_inner(
            &self.inner,
        ))
        .await
    }

    /// Package `fact_ids` (plus causal controls and bounded inline cipher objects) into a
    /// `DomainDeltaCapsuleV1`, persist an outbox retry record, and propagate over Direct/Mesh + BlindDepot.
    pub async fn push_domain_delta_capsule(
        &self,
        parent_space_domain: AccessDomainId,
        target_domain: AccessDomainId,
        fact_ids: Vec<FactId>,
        recipient_users: Vec<UserId>,
    ) -> Result<BlindPublishResult, RuntimeError> {
        let _outbox_guard = self.inner.blind_outbox_flush_lock.lock().await;
        let wire_now_ms = current_unix_ms();
        let expires_at_ms = wire_now_ms.saturating_add(propagation::default_ttl_ms());

        let (capsule, resolved_recipients, entry_id): (
            DomainDeltaCapsuleV1,
            Vec<UserId>,
            Option<String>,
        ) = self
            .inner
            .with_committed_state_blocking(move |state| {
                let is_conversation = state
                    .host_mut()?
                    .conversation_link(target_domain)?
                    .is_some();
                let capsule = {
                    let host = state.host_mut()?;
                    let mut expanded_facts = fact_ids.clone();
                    let mut seen: BTreeSet<FactId> = expanded_facts.iter().copied().collect();
                    host.with_session_and_objects(|session, _, caller| {
                        let domain_resources = session
                            .kernel()?
                            .domain_resources(caller, target_domain)
                            .unwrap_or_default();
                        for res_id in domain_resources {
                            let rref = ResourceRef {
                                domain: target_domain,
                                resource: res_id,
                            };
                            let Ok(proofs) = session.cached_resource_seal_proofs(rref) else {
                                continue;
                            };
                            let kernel = session.kernel()?;
                            let Ok(read) = kernel.open_read(caller, target_domain, res_id, &proofs)
                            else {
                                continue;
                            };
                            if kernel.resource_kind(&read).ok().flatten()
                                == Some(ResourceKind::AppendLog)
                                && let Ok(history) = kernel.log_history(&read)
                                && history.facts().iter().any(|id| seen.contains(id))
                                && let Some(genesis) = history.genesis()
                                && seen.insert(genesis)
                            {
                                expanded_facts.push(genesis);
                            }
                        }
                        if is_conversation {
                            let seeds: Vec<ControlEvidenceKey> = session
                                .kernel()?
                                .authority(target_domain)
                                .map(|auth| {
                                    auth.heads()
                                        .as_slice()
                                        .iter()
                                        .map(|&id| ControlEvidenceKey::Domain(target_domain, id))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let empty_commitment =
                                HistorySealIndex::empty(target_domain).commitment();
                            let mut extra_seal = Vec::new();
                            let mut extra_seen = BTreeSet::new();
                            if let Ok(Some(controls)) =
                                session.local_control_evidence_closure(seeds)
                            {
                                for evidence in controls {
                                    if let ControlEvidence::DomainControl(record) = evidence
                                        && record.request.body.scope
                                            == ControlScope::Domain(target_domain)
                                        && record.request.body.action.seal != empty_commitment
                                    {
                                        let ctrl_id =
                                            DomainControlId::from_object_id(record.object_id());
                                        if let Ok(Some(seal_idx)) =
                                            session.local_history_seal_index(target_domain, ctrl_id)
                                        {
                                            for id in seal_idx.facts() {
                                                if !seen.contains(&id) && extra_seen.insert(id) {
                                                    extra_seal.push(id);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Ok(seal_idx) =
                                session.kernel()?.current_seal_index(caller, target_domain)
                            {
                                for id in seal_idx.facts() {
                                    if !seen.contains(&id) && extra_seen.insert(id) {
                                        extra_seal.push(id);
                                    }
                                }
                            }
                            if expanded_facts.len() + extra_seal.len() <= MAX_CAPSULE_FACTS {
                                for id in extra_seal {
                                    if seen.insert(id) {
                                        expanded_facts.push(id);
                                    }
                                }
                            }
                        }
                        Ok::<(), ProductError>(())
                    })?;
                    host.build_domain_delta_capsule(
                        parent_space_domain,
                        target_domain,
                        &expanded_facts,
                        MAX_BLIND_ENVELOPE_PAYLOAD_BYTES,
                    )?
                };
                let local_user = state
                    .host()?
                    .status()
                    .subject
                    .ok_or(RuntimeError::NoHost)?
                    .user;
                let recipients: Vec<UserId> = if recipient_users.is_empty() {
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
                        .into_iter()
                        .filter(|u| *u != local_user)
                        .collect()
                };
                if recipients.is_empty() {
                    return Ok((capsule, Vec::new(), None));
                }
                let hash: [u8; 32] = Sha256::digest(capsule.to_canonical_bytes()).into();
                let entry_id = format!(
                    "capsule:{:02x}{:02x}{:02x}{:02x}:{:02x}{:02x}{:02x}{:02x}:{wire_now_ms}",
                    hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
                );
                let outbox_entry = LocalBlindOutboxEntryV1 {
                    entry_id: entry_id.clone(),
                    parent_domain: parent_space_domain,
                    target_domain,
                    payload: LocalBlindOutboxPayloadV1::DomainDeltaCapsule {
                        capsule: Box::new(capsule.clone()),
                        pending_recipients: recipients.clone(),
                    },
                    created_at_ms: wire_now_ms,
                };
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.upsert_blind_outbox_entry(outbox_entry, entropy)?;
                Ok((capsule, recipients, Some(entry_id)))
            })
            .await?;

        let (res, all_covered) = Box::pin(outbox::deliver_capsule_to_audience(
            &self.inner,
            parent_space_domain,
            target_domain,
            capsule,
            resolved_recipients,
            wire_now_ms,
            expires_at_ms,
        ))
        .await?;

        if let Some(eid) = entry_id
            && all_covered
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of delivered capsule outbox entry; future flush retries if remove fails"
            )]
            let _ = self
                .inner
                .with_durable_transition(move |state| {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let _ = host.remove_blind_outbox_entry(&eid, entropy)?;
                    Ok(())
                })
                .await;
        }

        Ok(res)
    }

    pub async fn push_append_log_capsule(
        &self,
        parent_space_domain: AccessDomainId,
        target: ResourceRef,
        fact_ids: Vec<FactId>,
        recipient_users: Vec<UserId>,
    ) -> Result<BlindPublishResult, RuntimeError> {
        Box::pin(self.push_domain_delta_capsule(
            parent_space_domain,
            target.domain,
            fact_ids,
            recipient_users,
        ))
        .await
    }
}
