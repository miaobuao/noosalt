use std::collections::{BTreeMap, BTreeSet};

use futures_util::stream::{FuturesUnordered, StreamExt};
use peer_transport::{
    DeviceConnection, DomainConvergenceProgress, DomainSealFetchProgress,
    DomainUserControlFetchProgress, KeyShardFetchProgress, TransportError,
};
use peer_workflows::ProductError;
use protocol_types::{AccessDomainId, DomainControlId, ResourceId, ResourceKind, ResourceRef};
use replica_kernel::replication::ReplicaDomainCatalogResponse;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::resources::{
    is_control_stale_err, is_local_body_complete, maybe_handle_directory_meta_event,
    run_metadata_batch, sync_file_body, sync_single_entry_metadata,
};
use super::{BoxedLocalFuture, DomainSyncPhase, DomainSyncProgress, MAX_CONCURRENT_BODY_STREAMS};
use crate::actor::{
    RuntimeError, RuntimeInner, RuntimeState, SyncPolicy, flush_web_namespace, product_to_transport,
};
use crate::cursor::ProductEvent;
use crate::gossip::DomainSyncHint;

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
    let res = sync_domain_with_peer_inner(inner, epoch, conn, domain, genesis, hint).await;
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
                work = inner.epoch_transport(epoch, work.exchange()).await?;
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
        inner.with_state(|state| {
            if state.sync_state.is_current_epoch(epoch) {
                state.emit(ProductEvent::DomainConverged {
                    domain,
                    deferred_seals: deferred_seals.clone(),
                });
            }
            Ok(())
        })?;
        inner.reconcile_gossip_topics();
    }

    // Check if this peer can also serve DomainCatalog for `domain`.
    let catalog_frame = max_frame.min(ReplicaDomainCatalogResponse::MAX_ENCODED_LEN);
    let Ok(Some(opening)) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_domain_catalog(
                kernel,
                domain,
                catalog_frame,
            )?))
        })
        .await
    else {
        return Ok(domain_changed && inner.is_current_epoch(epoch));
    };
    let Ok(client) = inner.epoch_transport(epoch, opening.open()).await else {
        return Ok(domain_changed && inner.is_current_epoch(epoch));
    };
    let mut client = Some(client);
    let mut after = None;
    let mut entries = Vec::new();
    loop {
        if !inner.is_current_epoch(epoch) {
            return Ok(false);
        }
        let active_client = client
            .take()
            .expect("catalog client present for page request");
        let Some(fut) = inner
            .with_committed_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                let kernel = state.session()?.kernel()?;
                Ok(Some(active_client.page(kernel, after)))
            })
            .await?
        else {
            return Ok(false);
        };
        let (next_client, page) = match inner.epoch_transport(epoch, fut).await {
            Ok(pair) => pair,
            Err(err) => {
                if !inner.is_current_epoch(epoch) {
                    return Ok(false);
                }
                if entries.is_empty() {
                    return Err(err.into());
                }
                break;
            }
        };
        client = Some(next_client);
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
    if let Some(client) = client {
        let _ = client.finish();
    }

    let items: Vec<(ResourceId, ResourceKind)> =
        entries.into_iter().map(|e| (e.resource, e.kind)).collect();
    let report_meta = is_pending_join || domain_changed || hint.is_some();
    let (res_changed, _) = sync_domain_entries_tiered(
        inner,
        epoch,
        conn,
        domain,
        &items,
        known_space_root,
        max_frame,
        false,
        report_meta,
    )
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
    resources: &BTreeMap<ResourceId, ResourceKind>,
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

    let items: Vec<(ResourceId, ResourceKind)> = resources.iter().map(|(r, k)| (*r, *k)).collect();
    let res = sync_domain_entries_tiered(
        inner,
        epoch,
        conn,
        domain,
        &items,
        known_space_root,
        max_frame,
        true,
        true,
    )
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

#[allow(clippy::too_many_arguments)]
async fn sync_domain_entries_tiered<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    domain: AccessDomainId,
    items: &[(ResourceId, ResourceKind)],
    known_space_root: Option<ResourceId>,
    max_frame: usize,
    detect_stale_control: bool,
    report_meta: bool,
) -> Result<(bool, bool), RuntimeError> {
    let mut tier1_roots = Vec::new();
    let mut tier2_dirs = Vec::new();
    let mut tier2_files = Vec::new();
    let mut seen = BTreeSet::new();
    for &(resource, kind) in items {
        if !seen.insert(resource) {
            continue;
        }
        match kind {
            ResourceKind::Directory if known_space_root == Some(resource) => {
                tier1_roots.push((resource, kind));
            }
            ResourceKind::Directory => {
                tier2_dirs.push((resource, kind));
            }
            ResourceKind::File => {
                tier2_files.push((resource, kind));
            }
        }
    }

    let meta_total = (tier1_roots.len() + tier2_dirs.len() + tier2_files.len()) as u64;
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
    let mut emitted_space_roots = BTreeSet::new();

    // Tier 1: Space root directory FIRST so Space appears immediately in list_spaces().
    for (resource, kind) in tier1_roots {
        if !inner.is_current_epoch(epoch) || conn.is_closed() {
            return Ok((false, false));
        }
        let target = ResourceRef { domain, resource };
        match sync_single_entry_metadata(inner, epoch, conn, target, kind, max_frame).await {
            Ok(retained_meta) => {
                if retained_meta {
                    changed = true;
                }
                if maybe_handle_directory_meta_event(inner, epoch, domain, target, retained_meta)
                    .await?
                {
                    emitted_space_roots.insert(resource);
                }
            }
            Err(err @ RuntimeError::Repository(_)) => return Err(err),
            Err(err) if detect_stale_control && is_control_stale_err(&err) => {
                return Ok((changed, true));
            }
            Err(_) => {}
        }
        meta_done = meta_done.saturating_add(1);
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
                false,
            );
        }
    }

    // Tier 2a: Remaining directory metadata concurrently before files.
    let (dir_results, need_full_dirs) = run_metadata_batch(
        inner,
        epoch,
        conn,
        domain,
        &tier2_dirs,
        max_frame,
        detect_stale_control,
        report_meta.then_some((meta_total, &mut meta_done)),
    )
    .await?;
    if need_full_dirs {
        return Ok((changed, true));
    }

    let mut deferred_dir_events = Vec::new();
    for (target, retained_meta) in dir_results {
        if retained_meta {
            changed = true;
        }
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
            if !emitted_space_roots.contains(&target.resource)
                && maybe_handle_directory_meta_event(inner, epoch, domain, target, retained_meta)
                    .await?
            {
                emitted_space_roots.insert(target.resource);
            }
        } else if retained_meta {
            deferred_dir_events.push(target);
        }
    }

    // Tier 2b: File metadata concurrently so file listings and sizes populate before bodies finish.
    let (file_results, need_full_files) = run_metadata_batch(
        inner,
        epoch,
        conn,
        domain,
        &tier2_files,
        max_frame,
        detect_stale_control,
        report_meta.then_some((meta_total, &mut meta_done)),
    )
    .await?;
    if need_full_files {
        return Ok((changed, true));
    }

    let mut retained_files = BTreeSet::new();
    for (target, retained_meta) in file_results {
        if retained_meta {
            changed = true;
            retained_files.insert(target.resource);
        }
    }

    if !deferred_dir_events.is_empty() || !retained_files.is_empty() {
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
            Ok(())
        })?;
    }

    // Tier 3: Concurrent encrypted file body downloads for missing versions.
    let mut pending_bodies = Vec::new();
    for (resource, _) in &tier2_files {
        if !inner.is_current_epoch(epoch) || conn.is_closed() {
            break;
        }
        let target = ResourceRef {
            domain,
            resource: *resource,
        };
        let file_info = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let host = state.host_mut()?;
            let Ok(history) = host.list_file_history(target) else {
                return Ok(None);
            };
            let Some(version) = history.current else {
                return Ok(None);
            };
            let total_length = history
                .versions
                .iter()
                .find(|v| v.version == version)
                .map(|v| v.total_length)
                .unwrap_or(0);
            Ok(Some((version, total_length)))
        })?;
        if let Some((version, total_length)) = file_info {
            let complete = is_local_body_complete(inner, epoch, target, version).await?;
            if !inner.is_current_epoch(epoch) {
                return Ok((false, false));
            }
            if !complete {
                pending_bodies.push((target, version, total_length));
            }
        }
    }

    if !pending_bodies.is_empty() {
        let files_total = pending_bodies.len() as u64;
        let bytes_total: u64 = pending_bodies
            .iter()
            .fold(0_u64, |acc, (_, _, len)| acc.saturating_add(*len));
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
        let mut iter = pending_bodies.into_iter();
        let mut body_tasks: FuturesUnordered<
            BoxedLocalFuture<'_, (u64, Result<bool, RuntimeError>)>,
        > = FuturesUnordered::new();
        while body_tasks.len() < MAX_CONCURRENT_BODY_STREAMS {
            let Some((target, version, len)) = iter.next() else {
                break;
            };
            body_tasks.push(Box::pin(async move {
                let res = sync_file_body(inner, epoch, conn, target, version, max_frame).await;
                (len, res)
            }));
        }
        while let Some((len, res)) = body_tasks.next().await {
            match res {
                Ok(true) => changed = true,
                Ok(false) => {}
                Err(err @ RuntimeError::Repository(_)) => return Err(err),
                Err(_) => {}
            }
            files_done = files_done.saturating_add(1);
            bytes_done = bytes_done.saturating_add(len);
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
                files_done == files_total,
            );
            if inner.is_current_epoch(epoch)
                && !conn.is_closed()
                && let Some((target, version, len)) = iter.next()
            {
                body_tasks.push(Box::pin(async move {
                    let res = sync_file_body(inner, epoch, conn, target, version, max_frame).await;
                    (len, res)
                }));
            }
        }
    }

    Ok((changed && inner.is_current_epoch(epoch), false))
}
