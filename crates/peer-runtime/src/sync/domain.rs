use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use peer_transport::{
    DeviceConnection, DomainConvergenceProgress, DomainSealFetchProgress, DomainSyncClient,
    DomainUserControlFetchProgress, KeyShardFetchProgress, TransportError,
};
use peer_workflows::{DomainBodyIntake, ProductError};
use protocol_crypto::DomainIndexKey;
use protocol_types::replication::{
    DomainSyncItem, DomainSyncKey, DomainSyncRangeResolution, DomainSyncRequest, DomainSyncResponse,
};
use protocol_types::{
    AccessDomainId, DomainControlId, FactId, ResourceId, ResourceKind, ResourceRef,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::peer::{evict_peer_link_if_same, get_or_connect_peer_link};
use super::resources::{
    ensure_resource_seal_proofs, is_control_stale_err, maybe_handle_directory_meta_event,
    needs_resource_seal_proofs,
};
use super::{DomainSyncPhase, DomainSyncProgress};
use crate::actor::{
    DomainAreaSubscription, RuntimeError, RuntimeInner, RuntimeState, SyncPolicy,
    flush_web_namespace, product_to_transport, wait_for_watch_flag,
    with_web_object_prefetch_unflushed,
};
use crate::cursor::ProductEvent;
use crate::gossip::DomainSyncHint;

const BODY_BATCH_MAX_BYTES: u32 = 2 * 1024 * 1024;
const BODY_BATCH_MAX_OBJECTS: u32 = 256;
const BODY_BATCH_MAX_CURSORS: usize = 128;

pub(super) fn collect_known_anchors<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
) -> Result<Vec<(AccessDomainId, DomainControlId)>, RuntimeError> {
    inner.with_state(|state| {
        let mut combined = state.domain_anchors.clone();
        if let Some(host) = state.host.as_mut()
            && let Ok(anchors) = host.known_domain_anchors()
        {
            for (d, g) in anchors {
                combined.entry(d).or_insert(g);
            }
        }
        state
            .domain_anchors
            .extend(combined.iter().map(|(d, g)| (*d, *g)));
        Ok(combined.into_iter().collect())
    })
}

pub(super) enum ResourceSyncOutcome {
    Done(bool),
    NeedFullDomain,
}

pub(super) async fn sync_domain_with_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    domain: AccessDomainId,
    genesis: DomainControlId,
    hint: Option<&DomainSyncHint>,
) -> Result<bool, RuntimeError> {
    let res = Box::pin(sync_domain_with_peer_inner(
        inner, epoch, conn, domain, genesis, hint,
    ))
    .await;
    inner.clear_domain_sync_progress(domain);
    res
}

async fn sync_domain_with_peer_inner<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    domain: AccessDomainId,
    genesis: DomainControlId,
    hint: Option<&DomainSyncHint>,
) -> Result<bool, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let Some((before_state, is_pending_join)) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let snap = state
            .session()
            .ok()
            .and_then(|s| s.kernel().ok())
            .and_then(|k| k.authority(domain).ok())
            .map(|auth| (auth.qualified_control().ok(), auth.generation()));
        let pending_join = state.pending_invitation_domains.contains(&domain);
        Ok(Some((snap, pending_join)))
    })?
    else {
        return Ok(false);
    };
    if is_pending_join {
        inner.update_domain_sync_progress(
            DomainSyncProgress {
                domain,
                phase: DomainSyncPhase::Connecting,
                meta_done: 0,
                meta_total: 0,
                files_done: 0,
                files_total: 0,
                bytes_done: 0,
                bytes_total: 0,
            },
            true,
        );
    }
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes;
    let Some(mut work) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let session = state.session()?;
        Ok(Some(conn.begin_domain_convergence(
            session,
            domain,
            Some(genesis),
            max_frame,
        )?))
    })?
    else {
        return Ok(false);
    };
    let mut deferred_seals = Vec::new();

    loop {
        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        let Some(step_res) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let sync_policy = state.sync_policy;
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut captured = None;
            let res = host.with_session_and_objects(|session, _, caller| {
                let step = match work.advance(session, caller, entropy) {
                    Ok(step) => step,
                    Err(err) => {
                        captured = Some(err);
                        return Err(ProductError::InvalidInput);
                    }
                };
                if sync_policy == SyncPolicy::SparseResourceSeals
                    && matches!(step, DomainConvergenceProgress::OpeningSeal(_))
                    && session
                        .kernel()?
                        .authority(domain)?
                        .can_read_content(caller.subject().user)
                        .is_ok()
                    && let Ok(deferred) = work.defer_seal()
                {
                    return Ok(DomainConvergenceProgress::SealDeferred(deferred));
                }
                if let DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(_)) =
                    step
                    && session
                        .kernel()?
                        .authority(domain)?
                        .can_read_content(caller.subject().user)
                        .is_ok()
                    && let Ok(deferred) = work.defer_seal()
                {
                    return Ok(DomainConvergenceProgress::SealDeferred(deferred));
                }
                Ok(step)
            });
            match res {
                Ok(step) => Ok(Some(step)),
                Err(err) => Err(RuntimeError::Transport(
                    captured.unwrap_or_else(|| product_to_transport(err)),
                )),
            }
        })?
        else {
            return Ok(false);
        };

        match step_res {
            DomainConvergenceProgress::OpeningDomainControl
            | DomainConvergenceProgress::OpeningUserControl { .. }
            | DomainConvergenceProgress::OpeningKeyShards
            | DomainConvergenceProgress::OpeningSeal(_)
            | DomainConvergenceProgress::DomainControl(
                peer_transport::DomainControlFetchProgress::NeedUserControl { .. }
                | peer_transport::DomainControlFetchProgress::NeedsNetwork(_),
            )
            | DomainConvergenceProgress::UserControl {
                progress: DomainUserControlFetchProgress::NeedsNetwork(_),
                ..
            }
            | DomainConvergenceProgress::KeyShard(KeyShardFetchProgress::NeedsNetwork(_))
            | DomainConvergenceProgress::Seal(DomainSealFetchProgress::NeedsNetwork(_)) => {
                work = inner
                    .epoch_transport(epoch, Box::pin(work.exchange()))
                    .await?;
            }
            DomainConvergenceProgress::SealDeferred(ctrl) => {
                deferred_seals.push(ctrl);
            }
            DomainConvergenceProgress::Complete => break,
            DomainConvergenceProgress::DomainControl(
                peer_transport::DomainControlFetchProgress::Unavailable(_),
            )
            | DomainConvergenceProgress::UserControl {
                progress: DomainUserControlFetchProgress::Unavailable(_),
                ..
            }
            | DomainConvergenceProgress::KeyShard(KeyShardFetchProgress::Unavailable(_))
            | DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(_)) => {
                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
            }
            DomainConvergenceProgress::DomainControl(_)
            | DomainConvergenceProgress::UserControl { .. }
            | DomainConvergenceProgress::KeyShard(_)
            | DomainConvergenceProgress::FirstMaterialPass(_)
            | DomainConvergenceProgress::Seal(_)
            | DomainConvergenceProgress::SecondMaterialPass(_) => {}
        }
    }

    flush_web_namespace(inner).await?;
    let Some((can_read_local, after_state, known_space_root)) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let host = state.host()?;
        let caller = host.caller()?;
        let kernel = host.host().session()?.kernel()?;
        let auth = kernel.authority(domain)?;
        let can_read = auth.can_read_content(caller.subject().user).is_ok();
        let snap = Some((auth.qualified_control().ok(), auth.generation()));
        let from_kernel = kernel
            .space_root(caller, domain)
            .ok()
            .flatten()
            .map(|r| r.resource);
        let root_res = from_kernel.or_else(|| state.pending_space_roots.get(&domain).copied());
        Ok(Some((can_read, snap, root_res)))
    })?
    else {
        return Ok(false);
    };
    if !can_read_local {
        return Ok(false);
    }
    inner.with_state(|state| {
        if state.sync_state.is_current_epoch(epoch)
            && !state.pending_space_roots.contains_key(&domain)
        {
            state.pending_invitation_domains.remove(&domain);
        }
        Ok(())
    })?;

    let mut domain_changed = before_state != after_state;
    if domain_changed && inner.is_current_epoch(epoch) {
        let conv_parent = inner.with_state(|state| {
            let parent = state
                .host_mut()
                .ok()
                .and_then(|h| h.conversation_link(domain).ok().flatten())
                .map(|l| l.parent_domain);
            if state.sync_state.is_current_epoch(epoch) {
                state.emit(ProductEvent::DomainConverged {
                    domain,
                    deferred_seals: deferred_seals.clone(),
                });
            }
            Ok(parent)
        })?;
        if let Some(parent_domain) = conv_parent {
            let _ = crate::actor::depot::cursor_store::reset_parent_domain_cursors_for_key_update(
                inner,
                parent_domain,
            )
            .await?;
        }
        Box::pin(inner.reconcile_private_conversations_for_parent(domain)).await;
        inner.reconcile_gossip_topics();
        inner.evict_unauthorized_peers(domain);
    }

    let report_meta = is_pending_join || domain_changed || hint.is_some();
    let (res_changed, _) = Box::pin(sync_domain_via_rbsr(
        inner,
        epoch,
        conn,
        domain,
        max_frame,
        known_space_root,
        false,
        true,
        report_meta,
    ))
    .await?;
    domain_changed |= res_changed;
    Ok(domain_changed && inner.is_current_epoch(epoch))
}

pub(super) async fn sync_domain_resources_only<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    domain: AccessDomainId,
    _resources: &BTreeMap<ResourceId, ResourceKind>,
) -> Result<ResourceSyncOutcome, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Ok(ResourceSyncOutcome::Done(false));
    }
    let Some((can_read_local, max_frame, known_space_root)) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let max_frame = state.max_frame_bytes;
        let host = state.host()?;
        let caller = host.caller()?;
        let kernel = host.host().session()?.kernel()?;
        let can_read = kernel
            .authority(domain)
            .and_then(|auth| auth.can_read_content(caller.subject().user))
            .is_ok();
        let from_kernel = kernel
            .space_root(caller, domain)
            .ok()
            .flatten()
            .map(|r| r.resource);
        let root_res = from_kernel.or_else(|| state.pending_space_roots.get(&domain).copied());
        Ok(Some((can_read, max_frame, root_res)))
    })?
    else {
        return Ok(ResourceSyncOutcome::Done(false));
    };
    if !can_read_local {
        return Ok(ResourceSyncOutcome::NeedFullDomain);
    }

    let res = Box::pin(sync_domain_via_rbsr(
        inner,
        epoch,
        conn,
        domain,
        max_frame,
        known_space_root,
        true,
        false,
        true,
    ))
    .await;
    match res {
        Ok((_, true)) => Ok(ResourceSyncOutcome::NeedFullDomain),
        Ok((changed, false)) => {
            inner.clear_domain_sync_progress(domain);
            Ok(ResourceSyncOutcome::Done(
                changed && inner.is_current_epoch(epoch),
            ))
        }
        Err(err) => {
            inner.clear_domain_sync_progress(domain);
            Err(err)
        }
    }
}

async fn exchange_domain_sync<
    'c,
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    client: DomainSyncClient<'c>,
    request: &DomainSyncRequest,
) -> Result<Option<(DomainSyncClient<'c>, DomainSyncResponse)>, RuntimeError> {
    let Some(fut) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(client.exchange(kernel, request)))
        })
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(inner.epoch_transport(epoch, fut).await?))
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
async fn sync_domain_via_rbsr<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    domain: AccessDomainId,
    max_frame: usize,
    known_space_root: Option<ResourceId>,
    detect_stale_control: bool,
    soft_open_failure: bool,
    report_meta: bool,
) -> Result<(bool, bool), RuntimeError> {
    let Ok(Some(opening)) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_domain_sync(kernel, domain, max_frame)?))
        })
        .await
    else {
        return Ok((false, false));
    };
    let mut client = match inner.epoch_transport(epoch, opening.open()).await {
        Ok(client) => client,
        Err(err) => {
            if !inner.is_current_epoch(epoch) {
                return Ok((false, false));
            }
            if soft_open_failure {
                return Ok((false, false));
            }
            let r_err = RuntimeError::Transport(err);
            if detect_stale_control && is_control_stale_err(&r_err) {
                return Ok((false, true));
            }
            return Err(r_err);
        }
    };

    // Stage 1: RBSR Reconcile (reuses cached Arc<DomainSyncIndex> when unchanged)
    let Some((local_index, has_seal_boundaries)) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let (local_user, version, has_seals) = {
            let session = state.session()?;
            let kernel = session.kernel()?;
            let auth = kernel.authority(domain)?;
            let head = auth.qualified_control()?;
            let has_seals = !auth.seal_boundary_plan(head)?.controls().is_empty();
            let local_user = state.host()?.caller()?.subject().user;
            let version = state.domain_sync_index_version(domain)?;
            (local_user, version, has_seals)
        };
        let idx = if let Some(cached) = state.get_cached_sync_index(domain, local_user, version) {
            cached
        } else {
            let built = Arc::new(state.session()?.build_local_domain_sync_index(
                client.session(),
                client.observation(),
                domain,
            )?);
            state.put_cached_sync_index(domain, local_user, version, Arc::clone(&built));
            built
        };
        Ok(Some((idx, has_seals)))
    })?
    else {
        return Ok((false, false));
    };

    let mut work_stack: Vec<(protocol_types::replication::DomainSyncRangeClaim, u8)> = local_index
        .initial_claims()
        .into_iter()
        .rev()
        .map(|claim| (claim, 0_u8))
        .collect();
    let mut missing_items: Vec<DomainSyncItem> = Vec::new();
    let mut seen_missing = BTreeSet::new();
    while !work_stack.is_empty() && inner.is_current_epoch(epoch) {
        let mut batch: Vec<(protocol_types::replication::DomainSyncRangeClaim, u8)> =
            Vec::with_capacity(DomainSyncRequest::MAX_RANGES_PER_REQUEST);
        while batch.len() < DomainSyncRequest::MAX_RANGES_PER_REQUEST {
            let Some(entry) = work_stack.pop() else {
                break;
            };
            batch.push(entry);
        }
        let req_ranges: Vec<_> = batch.iter().map(|(claim, _)| *claim).collect();
        let req = DomainSyncRequest::Reconcile { ranges: req_ranges };
        let (next_client, resp) = match exchange_domain_sync(inner, epoch, client, &req).await {
            Ok(Some(pair)) => pair,
            Ok(None) => return Ok((false, false)),
            Err(err) => {
                if detect_stale_control && is_control_stale_err(&err) {
                    return Ok((false, true));
                }
                return Err(err);
            }
        };
        client = next_client;
        let DomainSyncResponse::Reconcile { resolutions } = resp else {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        };
        if resolutions.len() != batch.len() {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        }
        for ((req_claim, depth), resolution) in batch.into_iter().zip(resolutions.iter()) {
            if let DomainSyncRangeResolution::Match { start, end } = resolution {
                let items = local_index.items();
                let lo = start.map_or(0, |s| items.partition_point(|item| item.key < s));
                let hi = end.map_or(items.len(), |e| items.partition_point(|item| item.key < e));
                if lo < hi {
                    let matched_res: Vec<ResourceId> =
                        items[lo..hi].iter().map(|item| item.key.resource).collect();
                    inner.with_state(|state| {
                        if state.sync_state.is_current_epoch(epoch) {
                            let peer_user = state
                                .session()?
                                .kernel()?
                                .check_device_session(client.session(), client.observation())?
                                .user;
                            for res in matched_res {
                                state.record_replicated_resource(domain, res, peer_user);
                            }
                        }
                        Ok(())
                    })?;
                }
            }
            let mut child_claims = Vec::new();
            local_index
                .apply_resolution_for(
                    &req_claim,
                    resolution,
                    &mut child_claims,
                    &mut missing_items,
                    &mut seen_missing,
                )
                .map_err(|_| RuntimeError::Transport(TransportError::WrongProtocol))?;
            if !child_claims.is_empty() {
                if depth >= protocol_types::replication::DomainSyncIndex::MAX_RECONCILE_DEPTH {
                    return Err(RuntimeError::Transport(TransportError::WrongProtocol));
                }
                let next_depth = depth + 1;
                for sub in child_claims.into_iter().rev() {
                    work_stack.push((sub, next_depth));
                }
            }
        }
    }

    // Order missing items: space root dirs -> other dirs -> files.
    missing_items.sort_by_key(|item| {
        let tier = match item.kind {
            ResourceKind::Directory if known_space_root == Some(item.key.resource) => 0_u8,
            ResourceKind::Directory => 1_u8,
            ResourceKind::File | ResourceKind::AppendLog => 2_u8,
        };
        (tier, item.key)
    });

    // Stage 2: Batched FetchFacts + receive_replica_candidates_batch
    let mut kind_by_resource: BTreeMap<ResourceId, ResourceKind> = BTreeMap::new();
    let mut fetch_queue: VecDeque<DomainSyncKey> = VecDeque::with_capacity(missing_items.len());
    let mut scheduled_keys: BTreeSet<DomainSyncKey> = BTreeSet::new();
    for item in &missing_items {
        kind_by_resource.insert(item.key.resource, item.kind);
        if scheduled_keys.insert(item.key) {
            fetch_queue.push_back(item.key);
        }
    }

    let meta_total = missing_items.len() as u64;
    let mut meta_done = 0_u64;
    if report_meta && meta_total > 0 {
        inner.update_domain_sync_progress(
            DomainSyncProgress {
                domain,
                phase: DomainSyncPhase::SyncingMetadata,
                meta_done,
                meta_total,
                files_done: 0,
                files_total: 0,
                bytes_done: 0,
                bytes_total: 0,
            },
            true,
        );
    }

    let mut changed = false;
    let mut deferred_facts = Vec::new();
    let mut retained_dirs = BTreeSet::new();
    let mut retained_files = BTreeSet::new();
    let mut retained_logs = BTreeSet::new();

    while !fetch_queue.is_empty() && inner.is_current_epoch(epoch) && !conn.is_closed() {
        let mut batch_keys = Vec::with_capacity(DomainSyncRequest::MAX_FACT_KEYS_PER_REQUEST);
        while batch_keys.len() < DomainSyncRequest::MAX_FACT_KEYS_PER_REQUEST {
            let Some(key) = fetch_queue.pop_front() else {
                break;
            };
            batch_keys.push(key);
        }
        let req = DomainSyncRequest::FetchFacts {
            keys: batch_keys.clone(),
        };
        let (next_client, resp) = match exchange_domain_sync(inner, epoch, client, &req).await {
            Ok(Some(pair)) => pair,
            Ok(None) => return Ok((changed, false)),
            Err(err) => {
                if detect_stale_control && is_control_stale_err(&err) {
                    return Ok((changed, true));
                }
                return Err(err);
            }
        };
        client = next_client;
        let DomainSyncResponse::Facts {
            mut facts,
            has_more,
        } = resp
        else {
            return Err(RuntimeError::Transport(TransportError::WrongProtocol));
        };
        let requested_keys: BTreeSet<DomainSyncKey> = batch_keys.iter().copied().collect();
        let mut returned_keys: BTreeSet<DomainSyncKey> = BTreeSet::new();
        for fact in &facts {
            let ctx = &fact.encrypted.header.context;
            if ctx.domain != domain {
                return Err(RuntimeError::Transport(TransportError::WrongProtocol));
            }
            let key = DomainSyncKey {
                resource: ctx.resource,
                fact: fact.id(),
            };
            if !requested_keys.contains(&key) || !returned_keys.insert(key) {
                return Err(RuntimeError::Transport(TransportError::WrongProtocol));
            }
        }
        if has_more {
            if returned_keys.is_empty() {
                return Err(RuntimeError::Transport(TransportError::WrongProtocol));
            }
            for key in batch_keys.into_iter().rev() {
                if !returned_keys.contains(&key) {
                    fetch_queue.push_front(key);
                }
            }
        }
        if !deferred_facts.is_empty() {
            facts.append(&mut deferred_facts);
        }
        if facts.is_empty() {
            continue;
        }

        let Some(outcome_res) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut batch_out = None;
            let res = host.with_session_and_objects(|session, _, _| {
                batch_out = Some(session.receive_replica_candidates_batch(
                    client.session(),
                    client.observation(),
                    domain,
                    facts,
                    entropy,
                )?);
                Ok(())
            });
            Ok(Some((res, batch_out)))
        })?
        else {
            return Ok((changed, false));
        };

        let outcome = match outcome_res {
            (Ok(()), Some(outcome)) => outcome,
            (Err(err), _) => {
                let r_err = RuntimeError::Product(err);
                if detect_stale_control && is_control_stale_err(&r_err) {
                    return Ok((changed, true));
                }
                return Err(r_err);
            }
            (Ok(()), None) => unreachable!(),
        };

        if !outcome.retained.is_empty() {
            changed = true;
            meta_done = meta_done.saturating_add(outcome.retained.len() as u64);
            for key in &outcome.retained {
                match kind_by_resource.get(&key.resource).copied() {
                    Some(ResourceKind::Directory) => {
                        retained_dirs.insert(key.resource);
                    }
                    Some(ResourceKind::File) | None => {
                        retained_files.insert(key.resource);
                    }
                    Some(ResourceKind::AppendLog) => {
                        retained_logs.insert(key.resource);
                    }
                }
            }
        }
        if report_meta && meta_total > 0 {
            inner.update_domain_sync_progress(
                DomainSyncProgress {
                    domain,
                    phase: DomainSyncPhase::SyncingMetadata,
                    meta_done: meta_done.min(meta_total),
                    meta_total,
                    files_done: 0,
                    files_total: 0,
                    bytes_done: 0,
                    bytes_total: 0,
                },
                fetch_queue.is_empty() && outcome.deferred.is_empty(),
            );
        }

        deferred_facts = outcome.deferred;
        for dep in outcome.missing_dependencies.into_iter().rev() {
            if scheduled_keys.insert(dep) {
                fetch_queue.push_front(dep);
            }
        }
        tokio::task::yield_now().await;
    }

    if !inner.is_current_epoch(epoch) {
        return Ok((changed, false));
    }

    // Ensure resource seal proofs for newly synced / un-cached resources when the
    // domain has seal boundaries before reading history or fetching file bodies.
    if has_seal_boundaries {
        let mut resources_needing_check = BTreeSet::new();
        for item in &missing_items {
            resources_needing_check.insert(item.key.resource);
        }
        resources_needing_check.extend(retained_dirs.iter().copied());
        resources_needing_check.extend(retained_files.iter().copied());
        resources_needing_check.extend(retained_logs.iter().copied());
        for resource in resources_needing_check {
            if !inner.is_current_epoch(epoch) {
                return Ok((changed, false));
            }
            let target = ResourceRef { domain, resource };
            if needs_resource_seal_proofs(inner, epoch, target)? {
                match ensure_resource_seal_proofs(inner, epoch, conn, target, max_frame).await {
                    Ok(()) => {}
                    Err(err) if detect_stale_control && is_control_stale_err(&err) => {
                        return Ok((changed, true));
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    // Emit directory/space events before body downloads so workspaces populate eagerly.
    let mut deferred_dir_events = Vec::new();
    for resource in &retained_dirs {
        let target = ResourceRef {
            domain,
            resource: *resource,
        };
        let is_space_root = inner
            .with_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(false);
                }
                let host = state.host()?;
                let caller = host.caller()?;
                let kernel = host.host().session()?.kernel()?;
                Ok(kernel.space_root(caller, domain).ok().flatten() == Some(target))
            })
            .unwrap_or(false);
        if is_space_root {
            maybe_handle_directory_meta_event(inner, epoch, domain, target, true).await?;
        } else {
            deferred_dir_events.push(target);
        }
    }
    if !deferred_dir_events.is_empty() || !retained_files.is_empty() || !retained_logs.is_empty() {
        flush_web_namespace(inner).await?;
        inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(());
            }
            for target in deferred_dir_events {
                state.emit(ProductEvent::ResourceUpdated {
                    target,
                    version: None,
                });
            }
            for &resource in &retained_files {
                state.emit(ProductEvent::ResourceUpdated {
                    target: ResourceRef { domain, resource },
                    version: None,
                });
            }
            for &resource in &retained_logs {
                state.emit(ProductEvent::ResourceUpdated {
                    target: ResourceRef { domain, resource },
                    version: None,
                });
            }
            Ok(())
        })?;
    }

    // Stage 3: Area-aware body completeness check + batched FetchBodies
    let mut all_file_resources = BTreeSet::new();
    for item in local_index.items() {
        if item.kind == ResourceKind::File {
            all_file_resources.insert(item.key.resource);
        }
    }
    all_file_resources.extend(retained_files.iter().copied());
    for (resource, kind) in &kind_by_resource {
        if *kind == ResourceKind::File {
            all_file_resources.insert(*resource);
        }
    }

    let Some(pending_bodies) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let area = state.effective_domain_area(domain);
        if matches!(area, DomainAreaSubscription::MetadataOnly) {
            return Ok(Some(Vec::new()));
        }
        let subscribed_files = {
            let host = state.host.as_mut().ok_or(RuntimeError::NoHost)?;
            RuntimeState::resolve_area_files(host, domain, &area)
        };
        let mut pending: Vec<(ResourceId, FactId, u64)> = Vec::new();
        let RuntimeState {
            host,
            verified_complete_bodies,
            ..
        } = state;
        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
        host.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let retention = session.retention()?;
            for &resource in &all_file_resources {
                if let Some(allowed) = &subscribed_files
                    && !allowed.contains(&resource)
                {
                    continue;
                }
                let target = ResourceRef { domain, resource };
                let proofs = session.cached_resource_seal_proofs(target)?;
                let Ok(read_handle) = kernel.open_read(caller, domain, resource, &proofs) else {
                    continue;
                };
                let Ok(history) = kernel.file_history(&read_handle) else {
                    continue;
                };
                let Some(current) = history.current() else {
                    continue;
                };
                let cache_key = (domain, resource, current);
                if verified_complete_bodies.contains(&cache_key) {
                    continue;
                }
                let Ok(file_handle) = kernel.open_file_read(
                    caller,
                    replica_kernel::FileReadRequest {
                        target,
                        version: current,
                        proofs: &proofs,
                    },
                ) else {
                    continue;
                };
                let Ok(fv) = kernel.read_file_version(&file_handle) else {
                    continue;
                };
                let root_id = fv.content.root_id();
                if retention.has_complete_closure(root_id) {
                    verified_complete_bodies.insert(cache_key);
                    continue;
                }
                pending.push((resource, current, fv.content.length()));
            }
            Ok(())
        })?;
        Ok(Some(pending))
    })?
    else {
        return Ok((changed, false));
    };

    if !pending_bodies.is_empty() && inner.is_current_epoch(epoch) && !conn.is_closed() {
        let files_total = pending_bodies.len() as u64;
        let bytes_total: u64 = pending_bodies
            .iter()
            .fold(0_u64, |acc, (_, _, len)| acc.saturating_add(*len));
        let len_by_key: BTreeMap<(ResourceId, FactId), u64> = pending_bodies
            .iter()
            .map(|&(res, fact, len)| ((res, fact), len))
            .collect();
        let mut files_done = 0_u64;
        let mut bytes_done = 0_u64;
        inner.update_domain_sync_progress(
            DomainSyncProgress {
                domain,
                phase: DomainSyncPhase::SyncingBodies,
                meta_done: meta_total,
                meta_total,
                files_done,
                files_total,
                bytes_done,
                bytes_total,
            },
            true,
        );

        let Some(index): Option<DomainIndexKey> = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(state.host_mut()?.load_domain_index_key(domain)?))
        })?
        else {
            return Ok((changed, false));
        };

        let mut remaining_targets: Vec<(ResourceId, FactId)> = pending_bodies
            .iter()
            .map(|&(res, fact, _)| (res, fact))
            .collect();
        let mut completed_versions: Vec<DomainSyncKey> = Vec::new();
        let mut any_body_published = false;

        let Some(mut body_intake): Option<DomainBodyIntake<'_>> = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(state.session()?.begin_domain_body_intake(domain)))
        })?
        else {
            return Ok((changed, false));
        };

        let mut client = Some(client);

        let body_loop_res: Result<bool, RuntimeError> = async {
            while !remaining_targets.is_empty()
                && inner.is_current_epoch(epoch)
                && !conn.is_closed()
            {
                let client_ref = client
                    .as_ref()
                    .ok_or(RuntimeError::Transport(TransportError::Finished))?;
                let (cursors, already_complete) =
                    with_web_object_prefetch_unflushed(inner, |state| {
                        if !state.sync_state.is_current_epoch(epoch) {
                            return Err(RuntimeError::Rule(
                                replica_kernel::RuleError::StaleGeneration,
                            ));
                        }
                        let RuntimeState {
                            host,
                            verified_complete_bodies,
                            ..
                        } = state;
                        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                        let (cursors, already_complete) =
                            host.with_session_and_objects(|session, objects, _| {
                                Ok(session.prepare_domain_body_cursors(
                                    objects,
                                    client_ref.session(),
                                    client_ref.observation(),
                                    &index,
                                    domain,
                                    &remaining_targets,
                                    BODY_BATCH_MAX_CURSORS,
                                    &mut body_intake,
                                )?)
                            })?;
                        for key in &already_complete {
                            verified_complete_bodies.insert((domain, key.resource, key.fact));
                        }
                        Ok((cursors, already_complete))
                    })
                    .await?;

                if !already_complete.is_empty() {
                    let done_set: BTreeSet<(ResourceId, FactId)> = already_complete
                        .iter()
                        .map(|k| (k.resource, k.fact))
                        .collect();
                    remaining_targets.retain(|pair| !done_set.contains(pair));
                    for k in &already_complete {
                        files_done = files_done.saturating_add(1);
                        bytes_done = bytes_done.saturating_add(
                            len_by_key.get(&(k.resource, k.fact)).copied().unwrap_or(0),
                        );
                    }
                    inner.update_domain_sync_progress(
                        DomainSyncProgress {
                            domain,
                            phase: DomainSyncPhase::SyncingBodies,
                            meta_done: meta_total,
                            meta_total,
                            files_done: files_done.min(files_total),
                            files_total,
                            bytes_done,
                            bytes_total,
                        },
                        remaining_targets.is_empty(),
                    );
                }

                if cursors.is_empty() {
                    break;
                }

                let req = DomainSyncRequest::FetchBodies {
                    cursors,
                    max_bytes: BODY_BATCH_MAX_BYTES,
                    max_objects: BODY_BATCH_MAX_OBJECTS,
                };
                let active_client = client
                    .take()
                    .ok_or(RuntimeError::Transport(TransportError::Finished))?;
                let Some((next_client, resp)) =
                    exchange_domain_sync(inner, epoch, active_client, &req).await?
                else {
                    break;
                };
                client = Some(next_client);
                let DomainSyncResponse::Bodies {
                    chunks,
                    completed: completed_by_peer,
                    unavailable,
                    truncated: _,
                } = resp
                else {
                    return Err(RuntimeError::Transport(TransportError::WrongProtocol));
                };

                let client_ref = client
                    .as_ref()
                    .ok_or(RuntimeError::Transport(TransportError::Finished))?;
                let outcome = inner.with_state(|state| {
                    if !state.sync_state.is_current_epoch(epoch) {
                        return Err(RuntimeError::Rule(
                            replica_kernel::RuleError::StaleGeneration,
                        ));
                    }
                    state.invalidate_authoritative_peers();
                    let RuntimeState {
                        host,
                        entropy,
                        verified_complete_bodies,
                        ..
                    } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let outcome = host.with_session_and_objects(|session, objects, _| {
                        let res = session.receive_domain_body_chunks(
                            objects,
                            client_ref.observation(),
                            &mut body_intake,
                            chunks,
                            &completed_by_peer,
                            entropy,
                        )?;
                        if !unavailable.is_empty() {
                            session.drop_domain_body_slots(&mut body_intake, &unavailable)?;
                        }
                        if !res.progressed
                            && res.completed.is_empty()
                            && !res.incomplete_claimed.is_empty()
                        {
                            session.drop_domain_body_slots(
                                &mut body_intake,
                                &res.incomplete_claimed,
                            )?;
                        }
                        Ok(res)
                    })?;
                    for key in &outcome.completed {
                        verified_complete_bodies.insert((domain, key.resource, key.fact));
                    }
                    Ok(outcome)
                })?;

                if outcome.objects_published > 0 || !outcome.completed.is_empty() {
                    changed = true;
                    any_body_published = true;
                }
                if !outcome.completed.is_empty() || !unavailable.is_empty() {
                    let mut remove_set: BTreeSet<(ResourceId, FactId)> = BTreeSet::new();
                    for k in &outcome.completed {
                        remove_set.insert((k.resource, k.fact));
                        completed_versions.push(*k);
                        files_done = files_done.saturating_add(1);
                        bytes_done = bytes_done.saturating_add(
                            len_by_key.get(&(k.resource, k.fact)).copied().unwrap_or(0),
                        );
                    }
                    for k in &unavailable {
                        remove_set.insert((k.resource, k.fact));
                        files_done = files_done.saturating_add(1);
                    }
                    remaining_targets.retain(|pair| !remove_set.contains(pair));
                }
                if !outcome.progressed
                    && outcome.completed.is_empty()
                    && !outcome.incomplete_claimed.is_empty()
                {
                    let drop_claimed: BTreeSet<(ResourceId, FactId)> = outcome
                        .incomplete_claimed
                        .iter()
                        .map(|k| (k.resource, k.fact))
                        .collect();
                    remaining_targets.retain(|pair| !drop_claimed.contains(pair));
                }

                inner.update_domain_sync_progress(
                    DomainSyncProgress {
                        domain,
                        phase: DomainSyncPhase::SyncingBodies,
                        meta_done: meta_total,
                        meta_total,
                        files_done: files_done.min(files_total),
                        files_total,
                        bytes_done,
                        bytes_total,
                    },
                    remaining_targets.is_empty(),
                );

                if !outcome.progressed && outcome.completed.is_empty() && unavailable.is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            Ok(false)
        }
        .await;

        inner.update_state_if_active(|state| {
            if let Ok(host) = state.host_mut() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort release of body intake lease after body pull loop ends"
                )]
                let _ = host.with_session_and_objects(|session, _, _| {
                    session.cancel_domain_body_intake(body_intake)?;
                    Ok(())
                });
            }
        });

        match body_loop_res {
            Ok(_) => {}
            Err(RuntimeError::Rule(replica_kernel::RuleError::StaleGeneration)) => {
                finish_client_best_effort(client);
                return Ok((changed, false));
            }
            Err(err) if detect_stale_control && is_control_stale_err(&err) => {
                finish_client_best_effort(client);
                return Ok((changed, true));
            }
            Err(err) => return Err(err),
        }

        if any_body_published && inner.is_current_epoch(epoch) {
            flush_web_namespace(inner).await?;
            inner.with_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(());
                }
                for key in &completed_versions {
                    state.emit(ProductEvent::ResourceUpdated {
                        target: ResourceRef {
                            domain,
                            resource: key.resource,
                        },
                        version: Some(key.fact),
                    });
                }
                if state.gc_policy.auto_collect_superseded {
                    let any_superseded = state.host.as_mut().is_some_and(|host| {
                        let mut superseded = false;
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "opportunistic check for superseded versions; GC runs again on future syncs"
                        )]
                        let _ = host.with_session_and_objects(|session, _, caller| {
                            let kernel = session.kernel()?;
                            for key in &completed_versions {
                                let target = ResourceRef {
                                    domain,
                                    resource: key.resource,
                                };
                                let proofs = session.cached_resource_seal_proofs(target)?;
                                if let Ok(handle) =
                                    kernel.open_read(caller, domain, key.resource, &proofs)
                                    && let Ok(fact) = kernel.read_fact(&handle, key.fact)
                                    && !fact.body().parents.as_slice().is_empty()
                                {
                                    superseded = true;
                                    break;
                                }
                            }
                            Ok(())
                        });
                        superseded
                    });
                    if any_superseded && let Ok(keep) = state.resolve_gc_keep_roots() {
                        let RuntimeState { host, entropy, .. } = state;
                        if let Some(host) = host.as_mut() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "opportunistic auto-GC of superseded file versions; non-fatal if deferred"
                            )]
                            let _ = host.collect_garbage(&keep, entropy);
                        }
                    }
                }
                Ok(())
            })?;
        }
        finish_client_best_effort(client);
    } else {
        finish_client_best_effort(Some(client));
    }

    Ok((changed && inner.is_current_epoch(epoch), false))
}

/// Transparently fetch a single file version's missing body closure on demand
/// from any reachable domain peer over the multiplexed `DomainSync` stream.
/// Returns `Ok(true)` once the body closure is locally complete.
pub(crate) async fn fetch_specific_file_body<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &Arc<RuntimeInner<R, O>>,
    target: ResourceRef,
    version: FactId,
) -> Result<bool, RuntimeError> {
    let domain = target.domain;
    let local_ep = inner.endpoint.id();
    let Some((epoch, max_frame, index, candidates)) = inner.with_state(|state| {
        let epoch = state.sync_state.epoch();
        let max_frame = state.max_frame_bytes;
        let host = state.host_mut()?;
        let mut already_complete = false;
        let mut peers = Vec::new();
        host.with_session_and_objects(|session, _, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let kernel = session.kernel()?;
            let file_handle = kernel.open_file_read(
                caller,
                replica_kernel::FileReadRequest {
                    target,
                    version,
                    proofs: &proofs,
                },
            )?;
            let root_id = kernel.read_file_version(&file_handle)?.content.root_id();
            if session.retention()?.has_complete_closure(root_id) {
                already_complete = true;
                return Ok(());
            }
            let auth = kernel.authority(domain)?;
            let members = auth.members()?;
            for user in members {
                if let Ok(identity) = kernel.identity(user)
                    && let Ok(devices) = identity.active_devices()
                {
                    for dev in devices {
                        let ep = dev.registration().endpoint;
                        if ep != local_ep {
                            peers.push((dev.reference().subject, ep));
                        }
                    }
                }
            }
            Ok(())
        })?;
        if already_complete {
            return Ok(None);
        }
        let index = host.load_domain_index_key(domain)?;
        Ok(Some((epoch, max_frame, index, peers)))
    })?
    else {
        return Ok(true);
    };

    if candidates.is_empty() {
        return Ok(false);
    }

    // Prioritize peers with an already-pooled live DeviceConnection.
    let pooled_eps: BTreeSet<_> = {
        let conns = inner.lock_peer_conns();
        conns.keys().copied().collect()
    };
    let mut ordered = candidates;
    ordered.sort_by_key(|(_, ep)| (!pooled_eps.contains(ep), *ep));

    for (peer_subject, peer_ep) in ordered {
        for attempt in 0_u8..2 {
            if !inner.is_current_epoch(epoch) || inner.is_shutdown() {
                return Ok(false);
            }
            let Ok(link) = get_or_connect_peer_link(inner, epoch, peer_ep, peer_subject).await
            else {
                if attempt == 0 && inner.is_current_epoch(epoch) && !inner.is_shutdown() {
                    continue;
                }
                break;
            };

            let mut cancel_rx = link.subscribe_cancel();
            let fetch_res = tokio::select! {
                biased;
                _ = wait_for_watch_flag(&mut cancel_rx) => {
                    Err(RuntimeError::Transport(TransportError::UnexpectedEnd))
                }
                conn_guard = link.read_conn() => {
                    if let Some(conn) = conn_guard.as_ref() {
                        tokio::select! {
                            biased;
                            _ = wait_for_watch_flag(&mut cancel_rx) => {
                                Err(RuntimeError::Transport(TransportError::UnexpectedEnd))
                            }
                            res = fetch_single_body_on_connection(
                                inner, epoch, conn, target, version, &index, max_frame,
                            ) => res,
                        }
                    } else {
                        Err(RuntimeError::Transport(TransportError::UnexpectedEnd))
                    }
                }
            };

            if fetch_res.is_err() || link.is_closed() || !inner.is_current_epoch(epoch) {
                evict_peer_link_if_same(inner, peer_ep, &link).await;
            }
            match fetch_res {
                Ok(true) => {
                    flush_web_namespace(inner).await?;
                    return Ok(true);
                }
                Ok(false) => break,
                Err(_) if attempt == 0 && inner.is_current_epoch(epoch) && !inner.is_shutdown() => {
                    continue;
                }
                Err(_) => break,
            }
        }
    }
    Ok(false)
}

async fn fetch_single_body_on_connection<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    target: ResourceRef,
    version: FactId,
    index: &DomainIndexKey,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    let domain = target.domain;
    let Ok(Some(opening)) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_domain_sync(kernel, domain, max_frame)?))
        })
        .await
    else {
        return Ok(false);
    };
    let mut client = Some(inner.epoch_transport(epoch, opening.open()).await?);
    let Some(mut body_intake) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(state.session()?.begin_domain_body_intake(domain)))
    })?
    else {
        finish_client_best_effort(client);
        return Ok(false);
    };

    let targets = vec![(target.resource, version)];
    let mut complete = false;
    let loop_res: Result<(), RuntimeError> = async {
        while !complete && inner.is_current_epoch(epoch) && !conn.is_closed() {
            let client_ref = client
                .as_ref()
                .ok_or(RuntimeError::Transport(TransportError::Finished))?;
            let (cursors, already_complete) = with_web_object_prefetch_unflushed(inner, |state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Err(RuntimeError::Rule(
                        replica_kernel::RuleError::StaleGeneration,
                    ));
                }
                let RuntimeState {
                    host,
                    verified_complete_bodies,
                    ..
                } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let (cursors, done) = host.with_session_and_objects(|session, objects, _| {
                    Ok(session.prepare_domain_body_cursors(
                        objects,
                        client_ref.session(),
                        client_ref.observation(),
                        index,
                        domain,
                        &targets,
                        1,
                        &mut body_intake,
                    )?)
                })?;
                for key in &done {
                    verified_complete_bodies.insert((domain, key.resource, key.fact));
                }
                Ok((cursors, done))
            })
            .await?;
            if !already_complete.is_empty() {
                complete = true;
                break;
            }
            if cursors.is_empty() {
                break;
            }
            let req = DomainSyncRequest::FetchBodies {
                cursors,
                max_bytes: BODY_BATCH_MAX_BYTES,
                max_objects: BODY_BATCH_MAX_OBJECTS,
            };
            let active = client
                .take()
                .ok_or(RuntimeError::Transport(TransportError::Finished))?;
            let Some((next_client, resp)) =
                exchange_domain_sync(inner, epoch, active, &req).await?
            else {
                break;
            };
            client = Some(next_client);
            let DomainSyncResponse::Bodies {
                chunks,
                completed: completed_by_peer,
                unavailable,
                ..
            } = resp
            else {
                return Err(RuntimeError::Transport(TransportError::WrongProtocol));
            };
            if !unavailable.is_empty() {
                break;
            }
            let client_ref = client
                .as_ref()
                .ok_or(RuntimeError::Transport(TransportError::Finished))?;
            let outcome = inner.with_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Err(RuntimeError::Rule(
                        replica_kernel::RuleError::StaleGeneration,
                    ));
                }
                let RuntimeState {
                    host,
                    entropy,
                    verified_complete_bodies,
                    ..
                } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let outcome = host.with_session_and_objects(|session, objects, _| {
                    Ok(session.receive_domain_body_chunks(
                        objects,
                        client_ref.observation(),
                        &mut body_intake,
                        chunks,
                        &completed_by_peer,
                        entropy,
                    )?)
                })?;
                for key in &outcome.completed {
                    verified_complete_bodies.insert((domain, key.resource, key.fact));
                }
                Ok(outcome)
            })?;
            if !outcome.completed.is_empty() {
                complete = true;
                break;
            }
            if !outcome.progressed {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }
    .await;

    inner.update_state_if_active(|state| {
        if let Ok(host) = state.host_mut() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort release of body intake lease after on-demand fetch ends"
            )]
            let _ = host.with_session_and_objects(|session, _, _| {
                session.cancel_domain_body_intake(body_intake)?;
                Ok(())
            });
        }
    });
    finish_client_best_effort(client);
    loop_res?;
    Ok(complete)
}

fn finish_client_best_effort(client: Option<DomainSyncClient<'_>>) {
    if let Some(client) = client {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort replication stream FIN during loop exit or early bailout"
        )]
        let _ = client.finish();
    }
}
