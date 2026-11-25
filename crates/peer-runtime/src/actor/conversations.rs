use peer_workflows::{
    ConversationParentAccess, LocalConversationLinkV1, LocalConversationReceiptStateV1,
};
use protocol_types::conversation::{ConversationKind, SealedConversationInviteV1};
use protocol_types::{AccessDomainId, EndpointId, OperationId, ResourceId, SpaceId, UserId};
use replica_kernel::Subject;
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::RuntimeHandle;
use super::state::{RuntimeInner, RuntimeState};
use super::types::{RuntimeError, current_unix_secs};
use crate::cursor::ProductEvent;
use crate::gossip::SyncHintKind;
use crate::sync::parse_transport_addr;

type ConversationControlFingerprint = (
    Option<protocol_types::DomainControlId>,
    Option<u64>,
    Option<u64>,
);

fn conversation_control_fingerprint<R: InstallationRepository, O: ObjectRepository>(
    host: &mut peer_workflows::Host<R, O>,
    conversation_domain: AccessDomainId,
) -> ConversationControlFingerprint {
    host.with_session_and_objects(|session, _, caller| {
        let Ok(kernel) = session.kernel() else {
            return Ok((None, None, None));
        };
        let Ok(auth) = kernel.authority(conversation_domain) else {
            return Ok((None, None, None));
        };
        let control = auth.current_control().ok();
        let phase = auth.current_phase().ok();
        let key_phase = kernel
            .open_phase_secret_handle(caller, conversation_domain)
            .ok()
            .and_then(|h| {
                kernel
                    .phase_secret_binding(&h)
                    .ok()
                    .map(|b| b.context.phase)
            });
        Ok((control, phase, key_phase))
    })
    .unwrap_or((None, None, None))
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors peer-workflows Host::create_private_conversation explicit inputs"
    )]
    pub async fn create_private_conversation_committed(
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
    ) -> Result<(LocalConversationLinkV1, SealedConversationInviteV1), RuntimeError> {
        let local_ep = self.endpoint_id();
        let created_at_ms = current_unix_secs().saturating_mul(1000);
        let (link, sealed) = self
            .inner
            .with_committed_state_blocking(move |state| {
                let profile = state.protocol_profile;
                state.invalidate_authoritative_peers();
                let (link, sealed) = {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    host.create_private_conversation(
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
                Ok((link, sealed))
            })
            .await?;

        self.inner.reconcile_gossip_topics();
        self.inner
            .notify_domain_gossip(link.conversation_domain, SyncHintKind::DomainControlUpdated);
        self.inner.notify_sync_work();
        Ok((link, sealed))
    }

    pub async fn try_accept_sealed_conversation_invite_committed(
        &self,
        parent_space: SpaceId,
        invite_author: Subject,
        sealed: SealedConversationInviteV1,
    ) -> Result<Option<LocalConversationLinkV1>, RuntimeError> {
        let local_ep = self.endpoint_id();
        let now_ms = current_unix_secs().saturating_mul(1000);
        let accepted = self
            .inner
            .with_committed_state_blocking(move |state| {
                state.invalidate_authoritative_peers();
                let maybe = {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    host.try_accept_sealed_conversation_invite(
                        parent_space,
                        invite_author,
                        &sealed,
                        now_ms,
                        entropy,
                    )?
                };
                let Some((link, entrypoints)) = maybe else {
                    return Ok(None);
                };
                state
                    .domain_anchors
                    .entry(link.conversation_domain)
                    .or_insert(link.conversation_genesis);
                for (ep, raw_addrs) in entrypoints {
                    for raw in raw_addrs {
                        if let Some(addr) = parse_transport_addr(&raw) {
                            state.insert_peer_addr(ep, addr);
                        }
                    }
                }
                state.collect_sync_peers(local_ep);
                Ok(Some(link))
            })
            .await?;

        if accepted.is_some() {
            self.inner.reconcile_gossip_topics();
            self.inner.notify_sync_work();
        }
        Ok(accepted)
    }

    pub async fn list_conversation_links_committed(
        &self,
        parent_space: Option<SpaceId>,
    ) -> Result<Vec<LocalConversationLinkV1>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.list_conversation_links(parent_space)?)
            })
            .await
    }

    pub async fn conversation_link_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<Option<LocalConversationLinkV1>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.conversation_link(conversation_domain)?)
            })
            .await
    }

    pub async fn conversation_members_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<Vec<UserId>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.conversation_members(conversation_domain)?)
            })
            .await
    }

    pub async fn list_conversation_receipts_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<LocalConversationReceiptStateV1, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.list_conversation_receipts(conversation_domain)?)
            })
            .await
    }

    pub async fn check_conversation_parent_access_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<ConversationParentAccess, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let host = state.host_mut()?;
                Ok(host.check_conversation_parent_access(conversation_domain)?)
            })
            .await
    }

    pub async fn revoke_removed_parent_members_committed(
        &self,
        conversation_domain: AccessDomainId,
    ) -> Result<Vec<UserId>, RuntimeError> {
        let (res, mutated) = self
            .inner
            .with_committed_state_blocking(move |state| {
                let profile = state.protocol_profile;
                let (res, mutated, link_space) = {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let before = conversation_control_fingerprint(host, conversation_domain);
                    let res =
                        host.revoke_removed_parent_members(conversation_domain, profile, entropy);
                    let after = conversation_control_fingerprint(host, conversation_domain);
                    let mutated =
                        after != before || res.as_ref().is_ok_and(|removed| !removed.is_empty());
                    let link_space = if mutated {
                        host.conversation_link(conversation_domain)
                            .ok()
                            .flatten()
                            .map(|l| (l.parent_space, l.parent_domain))
                    } else {
                        None
                    };
                    (res, mutated, link_space)
                };
                if mutated {
                    state.invalidate_authoritative_peers();
                    state.emit(ProductEvent::DomainConverged {
                        domain: conversation_domain,
                        deferred_seals: Vec::new(),
                    });
                    if let Some((space, domain)) = link_space {
                        state.emit(ProductEvent::SpaceChanged { space, domain });
                    }
                }
                Ok((res, mutated))
            })
            .await?;
        if mutated {
            self.inner.evict_unauthorized_peers(conversation_domain);
            self.inner.reconcile_gossip_topics();
            self.inner
                .notify_domain_gossip(conversation_domain, SyncHintKind::DomainControlUpdated);
            self.inner.notify_sync_work();
        }
        Ok(res?)
    }

    pub async fn set_domain_member_committed(
        &self,
        rotation_operation: OperationId,
        domain: AccessDomainId,
        user: UserId,
        role: Option<Role>,
    ) -> Result<(), RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let profile = state.protocol_profile;
                let change_nonce = state.next_nonce()?;
                let rotate_nonce = state.next_nonce()?;
                state.invalidate_authoritative_peers();
                let RuntimeState {
                    host,
                    entropy,
                    events,
                    ..
                } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let _summary = host.set_domain_member(
                    rotation_operation,
                    domain,
                    profile,
                    user,
                    role,
                    change_nonce,
                    rotate_nonce,
                    entropy,
                )?;
                events.append(ProductEvent::DomainConverged {
                    domain,
                    deferred_seals: Vec::new(),
                });
                Ok(())
            })
            .await?;
        self.inner.evict_unauthorized_peers(domain);
        Box::pin(
            self.inner
                .reconcile_private_conversations_for_parent(domain),
        )
        .await;
        self.inner.reconcile_gossip_topics();
        self.inner
            .notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
        self.inner.notify_sync_work();
        Ok(())
    }
}

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeInner<R, O>
{
    /// When either a parent collaborative Space OR a child private conversation domain
    /// converges an authoritative control/seal change, proactively remove departed parent
    /// members and rotate phase secrets for any affected private conversation managed by
    /// this device. Checking both `parent_domain == domain` and `conversation_domain == domain`
    /// ensures a previously `WaitingSeal` private domain retries reconciliation automatically
    /// as soon as its own seal converges.
    pub(crate) async fn reconcile_private_conversations_for_parent(&self, domain: AccessDomainId) {
        self.reconcile_private_conversations_inner(Some(domain))
            .await;
    }

    /// Reconcile all locally managed private conversations against their parent Space
    /// authorities (retries any reconciliation deferred across restarts or `WaitingSeal`).
    pub(crate) async fn reconcile_all_private_conversations(&self) {
        self.reconcile_private_conversations_inner(None).await;
    }

    async fn reconcile_private_conversations_inner(&self, filter_domain: Option<AccessDomainId>) {
        let rotated: Vec<AccessDomainId> = self
            .with_committed_state(move |state| {
                let profile = state.protocol_profile;
                let RuntimeState {
                    host,
                    entropy,
                    events,
                    ..
                } = state;
                let Some(host) = host.as_mut() else {
                    return Ok(Vec::new());
                };
                let Ok(links) = host.list_conversation_links(None) else {
                    return Ok(Vec::new());
                };
                let mut rotated_domains = Vec::new();
                for link in links {
                    if let Some(domain) = filter_domain
                        && link.parent_domain != domain
                        && link.conversation_domain != domain
                    {
                        continue;
                    }
                    let before = conversation_control_fingerprint(host, link.conversation_domain);
                    let res = host.revoke_removed_parent_members(
                        link.conversation_domain,
                        profile,
                        entropy,
                    );
                    let after = conversation_control_fingerprint(host, link.conversation_domain);
                    if after != before || res.as_ref().is_ok_and(|removed| !removed.is_empty()) {
                        rotated_domains.push(link.conversation_domain);
                        events.append(ProductEvent::DomainConverged {
                            domain: link.conversation_domain,
                            deferred_seals: Vec::new(),
                        });
                        events.append(ProductEvent::SpaceChanged {
                            space: link.parent_space,
                            domain: link.parent_domain,
                        });
                    }
                }
                if !rotated_domains.is_empty() {
                    state.invalidate_authoritative_peers();
                }
                Ok(rotated_domains)
            })
            .await
            .unwrap_or_default();

        if rotated.is_empty() {
            return;
        }
        for &conv_domain in &rotated {
            self.notify_domain_gossip(conv_domain, SyncHintKind::DomainControlUpdated);
        }
        self.reconcile_gossip_topics();
        self.notify_sync_work();
        for conv_domain in rotated {
            self.evict_unauthorized_peers(conv_domain);
        }
    }
}
