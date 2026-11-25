use std::collections::{BTreeMap, BTreeSet};

use futures_util::future::Future;
use n0_future::task::{AbortOnDropHandle, spawn};
use peer_transport::{PublicReadClient, TransportError};
#[cfg(not(target_arch = "wasm32"))]
use peer_workflows::PublicReadMirrorManifestV1;
use peer_workflows::product::{DomainSummary, SpaceSummary};
use peer_workflows::{
    IntentError, OutboxExecution, PublicReadMirrorBundleV1, WriteResourceGrantSummary,
};
use protocol_types::replication::{
    PublicReadAnchorV1, PublicReadRequest, ReplicaDomainControlRequest, ReplicaDomainSealRequest,
    ReplicaDomainUserControlRequest,
};
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, DomainVisibility, EntryName, FactId, GroupId,
    InvitationId, OperationId, ProtocolProfileId, ResourceId, ResourceKind, ResourceRef, SpaceId,
    UserId,
};
use replica_kernel::authority::DomainProposal;
use replica_kernel::files::SignedResourceFact;
use replica_kernel::objects::FileBodyClosureValidation;
use replica_kernel::replication::{
    PublicReadResponse, ReplicaDomainControlResponse, ReplicaDomainSealResponse,
    ReplicaDomainUserControlResponse,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{ControlEvidence, ControlEvidenceKey, ControlRecord, SignedGrantV1};

use super::RuntimeHandle;
use super::state::{RuntimeInner, RuntimeState};
use super::types::RuntimeError;
use crate::cursor::ProductEvent;
use crate::gossip::SyncHintKind;

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub fn create_space_with_visibility(
        &self,
        operation: OperationId,
        space: SpaceId,
        name: EntryName,
        visibility: DomainVisibility,
    ) -> Result<SpaceSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.create_space_with_visibility(
                operation, space, profile, name, visibility, entropy,
            )?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(summary.default_domain),
                space: Some(summary.space),
                resource: Some(summary.space.root_ref()),
            });
            events.append(ProductEvent::SpaceChanged {
                space: summary.space,
                domain: summary.default_domain,
            });
            Ok(summary)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner.notify_domain_gossip(
            out.default_domain,
            SyncHintKind::SpaceInitialized(out.space),
        );
        Ok(out)
    }

    pub fn create_domain_with_visibility(
        &self,
        operation: OperationId,
        domain: AccessDomainId,
        visibility: DomainVisibility,
    ) -> Result<DomainSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host
                .create_domain_with_visibility(operation, domain, profile, visibility, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(summary.domain),
                space: None,
                resource: None,
            });
            events.append(ProductEvent::DomainConverged {
                domain: summary.domain,
                deferred_seals: Vec::new(),
            });
            Ok(summary)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner
            .notify_domain_gossip(out.domain, SyncHintKind::DomainControlUpdated);
        Ok(out)
    }

    pub fn set_domain_group_member(
        &self,
        operation: OperationId,
        domain: AccessDomainId,
        group: GroupId,
        user: UserId,
        active: bool,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let outcome = host
                .set_domain_group_member(operation, domain, group, user, active, nonce, entropy)?;
            match &outcome {
                OutboxExecution::Executed(_) => {
                    events.append(ProductEvent::DomainConverged {
                        domain,
                        deferred_seals: Vec::new(),
                    });
                    events.append(ProductEvent::OperationUpdated {
                        operation,
                        domain: Some(domain),
                        space: None,
                        resource: None,
                    });
                }
                OutboxExecution::Queued(status) => {
                    events.append(ProductEvent::OutboxUpdated {
                        operation: status.id,
                        phase: status.phase.clone(),
                    });
                }
            }
            state.collect_sync_peers(local_ep);
            Ok(outcome)
        })?;
        self.inner.reconcile_gossip_topics();
        if matches!(out, OutboxExecution::Executed(_)) {
            self.inner
                .notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
        }
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn domain_groups(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeMap<GroupId, BTreeSet<UserId>>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.domain_groups(domain)?))
    }

    pub fn domain_revoked_write_grants(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeSet<InvitationId>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.domain_revoked_write_grants(domain)?)
        })
    }

    pub fn issue_write_resource_grant(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        grantee: UserId,
        grant_id: InvitationId,
        profile: ProtocolProfileId,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<SignedGrantV1, RuntimeError> {
        self.inner.with_state(|state| {
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.issue_write_resource_grant(
                domain,
                resource,
                grantee,
                grant_id,
                profile,
                expires_at_unix_secs,
                entropy,
            )?)
        })
    }

    pub fn import_write_resource_grant(
        &self,
        grant: SignedGrantV1,
    ) -> Result<WriteResourceGrantSummary, RuntimeError> {
        self.inner.with_state(|state| {
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.import_write_resource_grant(grant, entropy)?)
        })
    }

    pub fn list_write_resource_grants(
        &self,
        domain: AccessDomainId,
        now_unix_secs: u64,
    ) -> Result<Vec<WriteResourceGrantSummary>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state
                .host_mut()?
                .list_write_resource_grants(domain, now_unix_secs)?)
        })
    }

    pub fn revoke_write_resource_grant(
        &self,
        operation: OperationId,
        domain: AccessDomainId,
        grant: InvitationId,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let outcome =
                host.revoke_write_resource_grant(operation, domain, grant, nonce, entropy)?;
            match &outcome {
                OutboxExecution::Executed(_) => {
                    events.append(ProductEvent::DomainConverged {
                        domain,
                        deferred_seals: Vec::new(),
                    });
                    events.append(ProductEvent::OperationUpdated {
                        operation,
                        domain: Some(domain),
                        space: None,
                        resource: None,
                    });
                }
                OutboxExecution::Queued(status) => {
                    events.append(ProductEvent::OutboxUpdated {
                        operation: status.id,
                        phase: status.phase.clone(),
                    });
                }
            }
            state.collect_sync_peers(local_ep);
            Ok(outcome)
        })?;
        self.inner.reconcile_gossip_topics();
        if matches!(out, OutboxExecution::Executed(_)) {
            self.inner
                .notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
        }
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn public_read_anchor(
        &self,
        domain: AccessDomainId,
    ) -> Result<PublicReadAnchorV1, RuntimeError> {
        let publisher = self.endpoint_id();
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.public_read_anchor(domain, publisher)?)
        })
    }

    pub fn export_public_read_mirror(
        &self,
        domain: AccessDomainId,
    ) -> Result<PublicReadMirrorBundleV1, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.export_public_read_mirror(domain)?)
        })
    }

    pub fn import_public_read_mirror(
        &self,
        anchor: &PublicReadAnchorV1,
        bundle: &PublicReadMirrorBundleV1,
    ) -> Result<DomainSummary, RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                domain_anchors,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.import_public_read_mirror(anchor, bundle, entropy)?;
            domain_anchors.insert(anchor.domain, anchor.domain_genesis);
            events.append(ProductEvent::DomainConverged {
                domain: anchor.domain,
                deferred_seals: Vec::new(),
            });
            if let Some(space) = anchor.space {
                events.append(ProductEvent::SpaceChanged {
                    space,
                    domain: anchor.domain,
                });
            }
            Ok(summary)
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn export_public_read_mirror_dir(
        &self,
        domain: AccessDomainId,
        dir: &std::path::Path,
    ) -> Result<PublicReadMirrorManifestV1, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state
                .host_mut()?
                .export_public_read_mirror_dir(domain, dir)?)
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn import_public_read_mirror_dir(
        &self,
        anchor: &PublicReadAnchorV1,
        dir: &std::path::Path,
    ) -> Result<DomainSummary, RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                domain_anchors,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.import_public_read_mirror_dir(anchor, dir, entropy)?;
            domain_anchors.insert(anchor.domain, anchor.domain_genesis);
            events.append(ProductEvent::DomainConverged {
                domain: anchor.domain,
                deferred_seals: Vec::new(),
            });
            if let Some(space) = anchor.space {
                events.append(ProductEvent::SpaceChanged {
                    space,
                    domain: anchor.domain,
                });
            }
            Ok(summary)
        })
    }

    pub async fn pull_public_read_domain(
        &self,
        peer: iroh::EndpointAddr,
        anchor: PublicReadAnchorV1,
    ) -> Result<DomainSummary, RuntimeError> {
        let max_frame = self
            .inner
            .with_committed_state(|state| Ok(state.max_frame_bytes))
            .await?;

        let (transport, watcher) = self.inner.endpoint.connect_public_read(peer).await?;
        let watch_task = AbortOnDropHandle::new(spawn(watcher));
        let mut client = transport.into_public_read_client(max_frame)?;

        let result = pull_public_read_inner(&self.inner, &mut client, &anchor).await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort FIN before dropping public-read client and returning pull result"
        )]
        let _ = client.finish();
        drop(watch_task);
        result
    }
}

async fn run_public_read_exchange<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    T,
>(
    inner: &RuntimeInner<R, O>,
    fut: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, RuntimeError> {
    Ok(inner.committed_transport(None, fut).await?)
}

async fn pull_public_read_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    client: &mut PublicReadClient,
    anchor: &PublicReadAnchorV1,
) -> Result<DomainSummary, RuntimeError> {
    let head = match run_public_read_exchange(
        inner,
        client.exchange(&PublicReadRequest::DomainControl {
            domain: anchor.domain,
            request: ReplicaDomainControlRequest::Head,
        }),
    )
    .await?
    {
        PublicReadResponse::DomainControl(ReplicaDomainControlResponse::Head(head)) => head,
        PublicReadResponse::Unavailable
        | PublicReadResponse::DomainControl(ReplicaDomainControlResponse::Unavailable) => {
            return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
        }
        _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
    };

    let (user_controls, domain_controls) =
        fetch_public_read_control_closure(inner, client, anchor.domain, head).await?;

    let mut seal_indexes = BTreeMap::new();
    let mut seal_facts = BTreeMap::new();
    for ev in &domain_controls {
        let ControlEvidence::DomainControl(_) = ev else {
            continue;
        };
        let Some(ControlEvidenceKey::Domain(_, ctrl_id)) = ev.key() else {
            continue;
        };
        let index = match run_public_read_exchange(
            inner,
            client.exchange(&PublicReadRequest::DomainSeal {
                domain: anchor.domain,
                request: ReplicaDomainSealRequest::Index(ctrl_id),
            }),
        )
        .await?
        {
            PublicReadResponse::DomainSeal(ReplicaDomainSealResponse::Index(index)) => *index,
            PublicReadResponse::Unavailable
            | PublicReadResponse::DomainSeal(ReplicaDomainSealResponse::Unavailable) => continue,
            _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
        };
        if index.domain() != anchor.domain {
            return Err(RuntimeError::Transport(TransportError::UnexpectedReply));
        }
        for fact_id in index.facts() {
            let fact = match run_public_read_exchange(
                inner,
                client.exchange(&PublicReadRequest::DomainSeal {
                    domain: anchor.domain,
                    request: ReplicaDomainSealRequest::Fact {
                        control: ctrl_id,
                        fact: fact_id,
                    },
                }),
            )
            .await?
            {
                PublicReadResponse::DomainSeal(ReplicaDomainSealResponse::Fact(fact)) => *fact,
                PublicReadResponse::Unavailable
                | PublicReadResponse::DomainSeal(ReplicaDomainSealResponse::Unavailable) => {
                    return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                }
                _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
            };
            seal_facts.insert(fact.id(), fact);
        }
        seal_indexes.insert(ctrl_id, index);
    }

    inner
        .with_durable_transition(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            host.with_session_and_objects(|session, _, caller| {
                session.apply_public_read_user_controls(&user_controls, entropy)?;
                session.apply_public_read_domain_controls(
                    caller,
                    anchor,
                    &domain_controls,
                    &seal_indexes,
                    &seal_facts,
                    entropy,
                )?;
                let kernel = session.kernel()?;
                let authority = kernel.check_public_read_domain(anchor.domain)?;
                if authority.domain_index_binding().genesis != anchor.domain_genesis {
                    return Err(peer_workflows::ProductError::Intent(
                        peer_workflows::IntentError::InvalidOperation,
                    ));
                }
                session.cache_public_read_materials(caller, anchor.domain, entropy)?;
                Ok(())
            })?;
            Ok(())
        })
        .await??;

    let catalog = fetch_public_read_catalog(inner, client, anchor.domain).await?;
    for entry in catalog {
        let target = ResourceRef {
            domain: anchor.domain,
            resource: entry.resource,
        };
        match run_public_read_exchange(
            inner,
            client.exchange(&PublicReadRequest::ResourceSealProofs { target }),
        )
        .await?
        {
            PublicReadResponse::ResourceSealProofs(proofs) if !proofs.is_empty() => {
                inner
                    .with_durable_transition(|state| {
                        let RuntimeState { host, entropy, .. } = state;
                        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                        host.with_session_and_objects(|session, _, _| {
                            session.cache_resource_seal_proofs(anchor.domain, &proofs, entropy)?;
                            Ok(())
                        })?;
                        Ok(())
                    })
                    .await??;
            }
            PublicReadResponse::ResourceSealProofs(_) | PublicReadResponse::Unavailable => {}
            _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
        }

        let fact_ids: CanonicalSet<FactId> = match run_public_read_exchange(
            inner,
            client.exchange(&PublicReadRequest::ResourceInventory {
                target,
                kind: entry.kind,
            }),
        )
        .await?
        {
            PublicReadResponse::ResourceInventory(ids) => ids,
            PublicReadResponse::Unavailable => continue,
            _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
        };

        let mut pending: Vec<FactId> = fact_ids.as_slice().to_vec();
        let mut seen = BTreeSet::new();
        let mut fetched: BTreeMap<FactId, SignedResourceFact> = BTreeMap::new();
        while let Some(fid) = pending.pop() {
            if !seen.insert(fid) {
                continue;
            }
            let has_fact = inner
                .with_committed_state(|state| {
                    Ok(state.session()?.kernel()?.has_resource_fact(
                        anchor.domain,
                        entry.resource,
                        fid,
                    )?)
                })
                .await?;
            if has_fact {
                continue;
            }
            let fact = match run_public_read_exchange(
                inner,
                client.exchange(&PublicReadRequest::ResourceFact { target, fact: fid }),
            )
            .await?
            {
                PublicReadResponse::ResourceFact(fact) => *fact,
                PublicReadResponse::Unavailable => {
                    return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                }
                _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
            };
            let context = &fact.encrypted.header.context;
            if fact.id() != fid
                || context.domain != anchor.domain
                || context.resource != entry.resource
            {
                return Err(RuntimeError::Transport(TransportError::UnexpectedReply));
            }
            inner
                .with_committed_state(|state| {
                    state.session()?.verify_public_read_fact(&fact)?;
                    Ok(())
                })
                .await?;
            for &parent in context.parents.as_slice() {
                if !seen.contains(&parent) {
                    pending.push(parent);
                }
            }
            fetched.insert(fid, fact);
        }

        let mut ordered_facts = Vec::with_capacity(fetched.len());
        if !fetched.is_empty() {
            let roots: Vec<FactId> = fetched.keys().copied().collect();
            let mut visiting = BTreeSet::new();
            let mut visited = BTreeSet::new();
            let mut stack: Vec<(FactId, bool)> = Vec::new();

            for root in roots {
                if visited.contains(&root) {
                    continue;
                }
                stack.push((root, false));
                while let Some((fid, expanded)) = stack.pop() {
                    if visited.contains(&fid) {
                        continue;
                    }
                    if expanded {
                        visiting.remove(&fid);
                        visited.insert(fid);
                        if let Some(fact) = fetched.remove(&fid) {
                            ordered_facts.push(fact);
                        }
                        continue;
                    }
                    if !visiting.insert(fid) {
                        return Err(RuntimeError::Transport(TransportError::UnexpectedReply));
                    }
                    stack.push((fid, true));
                    if let Some(fact) = fetched.get(&fid) {
                        for &parent in fact
                            .encrypted
                            .header
                            .context
                            .parents
                            .as_slice()
                            .iter()
                            .rev()
                        {
                            if visited.contains(&parent) {
                                continue;
                            }
                            if visiting.contains(&parent) {
                                return Err(RuntimeError::Transport(
                                    TransportError::UnexpectedReply,
                                ));
                            }
                            if fetched.contains_key(&parent) {
                                stack.push((parent, false));
                            }
                        }
                    }
                }
            }
        }

        if !ordered_facts.is_empty() {
            inner
                .with_durable_transition(|state| {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    host.with_session_and_objects(|session, _, _| {
                        for fact in &ordered_facts {
                            session.retain_public_read_fact(fact, entropy)?;
                        }
                        Ok(())
                    })?;
                    Ok(())
                })
                .await??;
        }

        if entry.kind == ResourceKind::File {
            for &fid in fact_ids.as_slice() {
                pull_public_read_file_body(inner, client, target, fid).await?;
            }
        }
    }

    inner
        .with_durable_transition(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                events,
                domain_anchors,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.domain_summary(anchor.domain)?;
            domain_anchors.insert(anchor.domain, anchor.domain_genesis);
            events.append(ProductEvent::DomainConverged {
                domain: anchor.domain,
                deferred_seals: Vec::new(),
            });
            if let Some(space) = anchor.space {
                events.append(ProductEvent::SpaceChanged {
                    space,
                    domain: anchor.domain,
                });
            }
            Ok(summary)
        })
        .await?
}

async fn fetch_public_read_control_closure<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    client: &mut PublicReadClient,
    domain: AccessDomainId,
    head: DomainControlId,
) -> Result<(Vec<ControlEvidence>, Vec<ControlEvidence>), RuntimeError> {
    #[derive(Clone, Copy)]
    enum Stage {
        Open,
        Expanded,
    }

    let mut stack = vec![(ControlEvidenceKey::Domain(domain, head), Stage::Open)];
    let mut visited = BTreeSet::new();
    let mut evidence_by_key = BTreeMap::new();
    let mut queried_user_heads = BTreeSet::new();
    let mut in_order = BTreeSet::new();
    let mut user_order = Vec::new();
    let mut domain_order = Vec::new();

    while let Some((key, stage)) = stack.pop() {
        match stage {
            Stage::Expanded => {
                if in_order.insert(key) {
                    match key {
                        ControlEvidenceKey::User(_, _) => user_order.push(key),
                        ControlEvidenceKey::Domain(_, _) => domain_order.push(key),
                    }
                }
            }
            Stage::Open => {
                if !visited.insert(key) {
                    continue;
                }
                let ev = match key {
                    ControlEvidenceKey::Domain(d, id) => {
                        match run_public_read_exchange(
                            inner,
                            client.exchange(&PublicReadRequest::DomainControl {
                                domain: d,
                                request: ReplicaDomainControlRequest::Original(id),
                            }),
                        )
                        .await?
                        {
                            PublicReadResponse::DomainControl(
                                ReplicaDomainControlResponse::Genesis(g),
                            ) => ControlEvidence::DomainGenesis(g),
                            PublicReadResponse::DomainControl(
                                ReplicaDomainControlResponse::Control(c),
                            ) => ControlEvidence::DomainControl(c),
                            PublicReadResponse::DomainControl(
                                ReplicaDomainControlResponse::Recovery(r),
                            ) => ControlEvidence::DomainRecovery(r),
                            PublicReadResponse::Unavailable
                            | PublicReadResponse::DomainControl(
                                ReplicaDomainControlResponse::Unavailable,
                            ) => {
                                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                            }
                            _ => {
                                return Err(RuntimeError::Transport(
                                    TransportError::UnexpectedReply,
                                ));
                            }
                        }
                    }
                    ControlEvidenceKey::User(user, id) => {
                        if queried_user_heads.insert(user) {
                            match run_public_read_exchange(
                                inner,
                                client.exchange(&PublicReadRequest::DomainUserControl {
                                    domain,
                                    user,
                                    request: ReplicaDomainUserControlRequest::Heads,
                                }),
                            )
                            .await?
                            {
                                PublicReadResponse::DomainUserControl(
                                    ReplicaDomainUserControlResponse::Heads(heads),
                                ) => {
                                    for &h in heads.as_slice() {
                                        let hkey = ControlEvidenceKey::User(user, h);
                                        if hkey != key && !visited.contains(&hkey) {
                                            stack.push((hkey, Stage::Open));
                                        }
                                    }
                                }
                                PublicReadResponse::Unavailable
                                | PublicReadResponse::DomainUserControl(
                                    ReplicaDomainUserControlResponse::Unavailable,
                                ) => {}
                                _ => {
                                    return Err(RuntimeError::Transport(
                                        TransportError::UnexpectedReply,
                                    ));
                                }
                            }
                        }
                        match run_public_read_exchange(
                            inner,
                            client.exchange(&PublicReadRequest::DomainUserControl {
                                domain,
                                user,
                                request: ReplicaDomainUserControlRequest::Original(id),
                            }),
                        )
                        .await?
                        {
                            PublicReadResponse::DomainUserControl(
                                ReplicaDomainUserControlResponse::Genesis(g),
                            ) => ControlEvidence::UserGenesis(g),
                            PublicReadResponse::DomainUserControl(
                                ReplicaDomainUserControlResponse::Control(c),
                            ) => ControlEvidence::UserControl(c),
                            PublicReadResponse::DomainUserControl(
                                ReplicaDomainUserControlResponse::Recovery(r),
                            ) => ControlEvidence::UserRecovery(r),
                            PublicReadResponse::Unavailable
                            | PublicReadResponse::DomainUserControl(
                                ReplicaDomainUserControlResponse::Unavailable,
                            ) => {
                                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                            }
                            _ => {
                                return Err(RuntimeError::Transport(
                                    TransportError::UnexpectedReply,
                                ));
                            }
                        }
                    }
                };
                if ev.key() != Some(key) {
                    return Err(RuntimeError::Transport(TransportError::UnexpectedReply));
                }
                let deps = ev
                    .dependencies()
                    .ok_or(RuntimeError::Transport(TransportError::UnexpectedReply))?;
                evidence_by_key.insert(key, ev);
                stack.push((key, Stage::Expanded));
                for dep in deps {
                    if !visited.contains(&dep) {
                        stack.push((dep, Stage::Open));
                    }
                }
            }
        }
    }

    let user_controls = user_order
        .into_iter()
        .filter_map(|k| evidence_by_key.remove(&k))
        .collect();
    let domain_controls = domain_order
        .into_iter()
        .filter_map(|k| evidence_by_key.remove(&k))
        .collect();
    Ok((user_controls, domain_controls))
}

async fn fetch_public_read_catalog<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    client: &mut PublicReadClient,
    domain: AccessDomainId,
) -> Result<Vec<replica_kernel::replication::DisclosedResourceEntry>, RuntimeError> {
    let mut after = None;
    let mut entries = Vec::new();
    loop {
        let page = match run_public_read_exchange(
            inner,
            client.exchange(&PublicReadRequest::DomainCatalog { domain, after }),
        )
        .await?
        {
            PublicReadResponse::DomainCatalog(page) => page,
            PublicReadResponse::Unavailable => return Ok(entries),
            _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
        };
        let has_more = page.has_more;
        if has_more && page.resources.is_empty() {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        }
        if let (Some(prev), Some(first), Some(last)) =
            (after, page.resources.first(), page.resources.last())
            && (first.resource <= prev || last.resource <= prev)
        {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        }
        after = page.resources.last().map(|entry| entry.resource);
        entries.extend(page.resources);
        if !has_more {
            break;
        }
    }
    Ok(entries)
}

async fn pull_public_read_file_body<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    client: &mut PublicReadClient,
    target: ResourceRef,
    version: FactId,
) -> Result<(), RuntimeError> {
    let (root, index) = inner
        .with_committed_state(|state| {
            let host = state.host_mut()?;
            host.with_session_and_objects(|session, _, _| {
                let proofs = session.cached_resource_seal_proofs(target)?;
                let kernel = session.kernel()?;
                let content = kernel.public_read_file_content(target, version, &proofs)?;
                let index = kernel.public_read_domain_index_key(target.domain)?;
                Ok((content.clone().into_root(), index))
            })
            .map_err(RuntimeError::Product)
        })
        .await?;
    let mut validator = FileBodyClosureValidation::new(root, &index).map_err(IntentError::from)?;

    while let Some(binding) = validator.next_object() {
        let existing = inner
            .with_committed_state(|state| {
                let host = state.host_mut()?;
                host.with_session_and_objects(|_, objects, _| {
                    objects.recover()?;
                    Ok(objects.read(binding.object_id)?)
                })
                .map_err(RuntimeError::Product)
            })
            .await?;
        if let Some(obj) = existing {
            validator.supply(&obj).map_err(IntentError::from)?;
            continue;
        }
        let obj = match run_public_read_exchange(
            inner,
            client.exchange(&PublicReadRequest::BodyObject {
                target,
                version,
                object: binding.object_id,
            }),
        )
        .await?
        {
            PublicReadResponse::BodyObject(obj) => *obj,
            PublicReadResponse::Unavailable => {
                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
            }
            _ => return Err(RuntimeError::Transport(TransportError::UnexpectedReply)),
        };
        validator.supply(&obj).map_err(IntentError::from)?;
        inner
            .with_durable_transition(|state| {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.with_session_and_objects(|session, objects, _| {
                    session.cache_public_read_body_object(objects, &obj, entropy)?;
                    Ok(())
                })?;
                Ok(())
            })
            .await??;
    }
    let _ = validator.finish().map_err(IntentError::from)?;
    Ok(())
}
