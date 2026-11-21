use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use n0_future::time::sleep;
use peer_transport::{
    BodyFetchProgress, DeviceConnection, MetadataFetchProgress, ResourceSealFetchProgress,
    TransportError,
};
use peer_workflows::ProductError;
use protocol_types::replication::{ReplicaBodyScope, ReplicaBodySelection, ReplicaMetadataScope};
use protocol_types::{AccessDomainId, FileVersionId, ResourceId, ResourceKind, ResourceRef};
use replica_kernel::RuleError;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::{BoxedLocalFuture, DomainSyncPhase, DomainSyncProgress, MAX_CONCURRENT_META_STREAMS};
use crate::actor::{
    RuntimeError, RuntimeInner, RuntimeState, flush_web_namespace,
    with_web_object_prefetch_unflushed,
};
use crate::cursor::ProductEvent;

pub(super) fn is_control_stale_err(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Rule(
            RuleError::NotAuthorized
                | RuleError::MissingControl(_)
                | RuleError::WaitingSeal
                | RuleError::WaitingKeys
        ) | RuntimeError::Transport(TransportError::Rule(
            RuleError::NotAuthorized
                | RuleError::MissingControl(_)
                | RuleError::WaitingSeal
                | RuleError::WaitingKeys
        ))
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_metadata_batch<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    domain: AccessDomainId,
    entries: &[(ResourceId, ResourceKind)],
    max_frame: usize,
    detect_stale_control: bool,
    mut meta_progress: Option<(u64, &mut u64)>,
) -> Result<(Vec<(ResourceRef, bool)>, bool), RuntimeError> {
    if entries.is_empty() {
        return Ok((Vec::new(), false));
    }
    let mut results = Vec::with_capacity(entries.len());
    let mut iter = entries.iter().copied();
    let mut tasks: FuturesUnordered<
        BoxedLocalFuture<'_, (ResourceRef, Result<bool, RuntimeError>)>,
    > = FuturesUnordered::new();

    while tasks.len() < MAX_CONCURRENT_META_STREAMS {
        let Some((resource, kind)) = iter.next() else {
            break;
        };
        let target = ResourceRef { domain, resource };
        tasks.push(Box::pin(async move {
            let res = sync_single_entry_metadata(inner, epoch, conn, target, kind, max_frame).await;
            (target, res)
        }));
    }

    while let Some((target, res)) = tasks.next().await {
        match res {
            Ok(retained) => results.push((target, retained)),
            Err(err @ RuntimeError::Repository(_)) => return Err(err),
            Err(err) if detect_stale_control && is_control_stale_err(&err) => {
                return Ok((results, true));
            }
            Err(_) => results.push((target, false)),
        }
        if let Some((meta_total, meta_done)) = meta_progress.as_mut() {
            **meta_done = meta_done.saturating_add(1);
            if *meta_total > 0 {
                inner.update_domain_sync_progress(
                    DomainSyncProgress {
                        domain,
                        phase: DomainSyncPhase::SyncingMetadata,
                        meta_done: **meta_done,
                        meta_total: *meta_total,
                        files_done: 0,
                        files_total: 0,
                        bytes_done: 0,
                        bytes_total: 0,
                    },
                    **meta_done == *meta_total,
                );
            }
        }
        if inner.is_current_epoch(epoch)
            && !conn.is_closed()
            && let Some((resource, kind)) = iter.next()
        {
            let target = ResourceRef { domain, resource };
            tasks.push(Box::pin(async move {
                let res =
                    sync_single_entry_metadata(inner, epoch, conn, target, kind, max_frame).await;
                (target, res)
            }));
        }
    }
    Ok((results, false))
}

pub(super) async fn sync_single_entry_metadata<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    target: ResourceRef,
    kind: ResourceKind,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    if !inner.is_current_epoch(epoch) || conn.is_closed() {
        return Ok(false);
    }
    if needs_resource_seal_proofs(inner, epoch, target)? {
        ensure_resource_seal_proofs(inner, epoch, conn, target, max_frame).await?;
    }
    sync_inventory_metadata(
        inner,
        epoch,
        conn,
        ReplicaMetadataScope::Inventory { target, kind },
        max_frame,
    )
    .await
}

pub(super) async fn maybe_handle_directory_meta_event<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    domain: AccessDomainId,
    target: ResourceRef,
    retained_meta: bool,
) -> Result<bool, RuntimeError> {
    let space_found = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let host = state.host_mut()?;
        let mut found = None;
        host.with_session_and_objects(|session, _, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let kernel = session.kernel()?;
            if kernel.space_root(caller, domain).ok().flatten() == Some(target) {
                let handle = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                if let Some(hdr) = kernel.directory_view(&handle)?.space() {
                    found = Some(hdr.space());
                }
            }
            Ok(())
        })?;
        Ok(found)
    })?;

    if space_found.is_some() || retained_meta {
        flush_web_namespace(inner).await?;
    }

    let mut emitted_space = false;
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(());
        }
        if retained_meta {
            state.emit(ProductEvent::ResourceUpdated {
                target,
                version: None,
            });
        }
        if let Some(space) = space_found {
            state.pending_space_roots.remove(&domain);
            state.pending_invitation_domains.remove(&domain);
            if retained_meta {
                state.emit(ProductEvent::SpaceChanged { space, domain });
                emitted_space = true;
            }
        }
        Ok(())
    })?;
    if emitted_space {
        inner.reconcile_gossip_topics();
    }
    Ok(space_found.is_some())
}

fn needs_resource_seal_proofs<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    target: ResourceRef,
) -> Result<bool, RuntimeError> {
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let session = state.session()?;
        let kernel = session.kernel()?;
        let authority = kernel.authority(target.domain)?;
        let head = authority.qualified_control()?;
        let plan = authority.seal_boundary_plan(head)?;
        if plan.controls().is_empty() {
            return Ok(false);
        }
        Ok(session.cached_resource_seal_proofs(target)?.is_empty())
    })
}

async fn ensure_resource_seal_proofs<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    target: ResourceRef,
    max_frame: usize,
) -> Result<(), RuntimeError> {
    let Some(mut fetch) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        let through = kernel.authority(target.domain)?.qualified_control()?;
        Ok(Some(conn.begin_resource_seal_fetch(
            kernel, target, through, max_frame,
        )?))
    })?
    else {
        return Ok(());
    };
    loop {
        let Some(progress) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let session = state.session()?;
            Ok(Some(fetch.advance(session)?))
        })?
        else {
            return Ok(());
        };
        match progress {
            ResourceSealFetchProgress::NeedsNetwork(_) => {
                fetch = inner.epoch_transport(epoch, fetch.exchange()).await?;
            }
            ResourceSealFetchProgress::Authenticated(_) => {}
            ResourceSealFetchProgress::Complete => break,
        }
    }
    let Some(proofs) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(fetch.finish(state.session()?)?))
    })?
    else {
        return Ok(());
    };

    let Some(missing) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        Ok(Some(kernel.missing_resource_seal_chain_facts(
            target.domain,
            target.resource,
            &proofs,
        )?))
    })?
    else {
        return Ok(());
    };
    if !missing.as_slice().is_empty() {
        let Some(opening) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_metadata(
                kernel,
                ReplicaMetadataScope::Facts { target },
                max_frame,
            )?))
        })?
        else {
            return Ok(());
        };
        let client = inner.epoch_transport(epoch, opening.open()).await?;
        let Some(mut facts_fetch) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(client.begin_fetch(state.session()?, &missing)?))
        })?
        else {
            return Ok(());
        };
        loop {
            let Some(progress) = inner.with_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, _, _| {
                    out = Some(facts_fetch.advance(session, entropy));
                    Ok(())
                })?;
                Ok(Some(out.unwrap()?))
            })?
            else {
                return Ok(());
            };
            match progress {
                MetadataFetchProgress::NeedsNetwork(_) => {
                    facts_fetch = inner.epoch_transport(epoch, facts_fetch.exchange()).await?;
                }
                MetadataFetchProgress::Unavailable(_) => {
                    return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                }
                MetadataFetchProgress::Complete => break,
                MetadataFetchProgress::Compared
                | MetadataFetchProgress::WaitingDependencies(_)
                | MetadataFetchProgress::Retained(_) => {}
            }
        }
        inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(());
            }
            let session = state.session()?;
            Ok(facts_fetch.finish(session)?)
        })?;
    }

    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(());
        }
        state.invalidate_authoritative_peers();
        let RuntimeState { host, entropy, .. } = state;
        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
        host.with_session_and_objects(|session, _, _| {
            Ok(session.cache_resource_seal_proofs(target.domain, &proofs, entropy)?)
        })?;
        Ok(())
    })
}

async fn sync_inventory_metadata<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    scope: ReplicaMetadataScope,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    let target = scope.target();
    let Some(opening) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        Ok(Some(conn.begin_metadata(kernel, scope, max_frame)?))
    })?
    else {
        return Ok(false);
    };
    let client = inner.epoch_transport(epoch, opening.open()).await?;
    let Some(mut fetch) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let session = state.session()?;
        let proofs = session.cached_resource_seal_proofs(target)?;
        Ok(Some(client.begin_reconcile(session, &proofs)?))
    })?
    else {
        return Ok(false);
    };

    let mut retained_any = false;
    loop {
        let Some(progress) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut out = None;
            host.with_session_and_objects(|session, _, _| {
                out = Some(fetch.advance(session, entropy));
                Ok(())
            })?;
            Ok(Some(out.unwrap()?))
        })?
        else {
            return Ok(false);
        };
        match progress {
            MetadataFetchProgress::NeedsNetwork(_) => {
                fetch = inner.epoch_transport(epoch, fetch.exchange()).await?;
            }
            MetadataFetchProgress::Retained(_) => {
                retained_any = true;
            }
            MetadataFetchProgress::Unavailable(_) => {
                return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
            }
            MetadataFetchProgress::Complete => break,
            MetadataFetchProgress::Compared | MetadataFetchProgress::WaitingDependencies(_) => {}
        }
    }

    let applied = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let host = state.host_mut()?;
        host.with_session_and_objects(|session, _, _| {
            fetch.finish(session).map_err(|err| match err {
                TransportError::Rule(r) => ProductError::Rule(r),
                TransportError::Service(i) => ProductError::Intent(i),
                _ => ProductError::InvalidInput,
            })?;
            Ok(())
        })?;
        Ok(true)
    })?;
    if !applied {
        return Ok(false);
    }
    Ok(retained_any && inner.is_current_epoch(epoch))
}

pub(super) async fn is_local_body_complete<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    target: ResourceRef,
    version: FileVersionId,
) -> Result<bool, RuntimeError> {
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let cache_key = (target.domain, target.resource, version.fact_id());
    if inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .verified_complete_bodies
        .contains(&cache_key)
    {
        return Ok(true);
    }
    let Ok(Some(index)) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(
            state.host_mut()?.load_domain_index_key(target.domain)?,
        ))
    }) else {
        return Ok(false);
    };
    let Ok(Some(mut check)) = with_web_object_prefetch_unflushed(inner, |state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(
            state
                .host_mut()?
                .begin_file_protection_check(target, version, &index)?,
        ))
    })
    .await
    else {
        return Ok(false);
    };
    loop {
        if !inner.is_current_epoch(epoch) {
            let _ = inner.with_state(|state| {
                if let Ok(host) = state.host_mut() {
                    let _ = host.cancel_file_protection_check(check);
                }
                Ok(())
            });
            return Ok(false);
        }
        match with_web_object_prefetch_unflushed(inner, |state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            Ok(state.host_mut()?.step_file_body_check(&mut check)?)
        })
        .await
        {
            Ok(Some(_)) => {
                #[cfg(not(target_arch = "wasm32"))]
                tokio::task::yield_now().await;
            }
            Ok(None) => {
                let recorded = inner
                    .with_state(|state| {
                        let current = state.sync_state.is_current_epoch(epoch);
                        if let Ok(host) = state.host_mut() {
                            let _ = host.cancel_file_protection_check(check);
                        }
                        if current {
                            state.verified_complete_bodies.insert(cache_key);
                        }
                        Ok(current)
                    })
                    .unwrap_or(false);
                return Ok(recorded);
            }
            Err(_) => {
                let _ = inner.with_state(|state| {
                    if let Ok(host) = state.host_mut() {
                        let _ = host.cancel_file_protection_check(check);
                    }
                    Ok(())
                });
                return Ok(false);
            }
        }
    }
}

pub(super) async fn sync_file_body<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    target: ResourceRef,
    version: FileVersionId,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    let Some(index) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(
            state.host_mut()?.load_domain_index_key(target.domain)?,
        ))
    })?
    else {
        return Ok(false);
    };
    let scope = ReplicaBodyScope {
        target,
        version: version.fact_id(),
        selection: ReplicaBodySelection::Full,
    };
    let Some(opening) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        Ok(Some(conn.begin_body(kernel, scope, max_frame)?))
    })?
    else {
        return Ok(false);
    };
    let client = inner.epoch_transport(epoch, opening.open()).await?;
    let Some(mut fetch) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let host = state.host_mut()?;
        let mut out = None;
        host.with_session_and_objects(|session, objects, _| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            out = Some(client.begin_fetch(session, objects, &index, &proofs));
            Ok(())
        })?;
        Ok(Some(out.unwrap()?))
    })?
    else {
        return Ok(false);
    };

    loop {
        let progress = match with_web_object_prefetch_unflushed(inner, |state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Err(RuntimeError::Rule(RuleError::StaleGeneration));
            }
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut out = None;
            host.with_session_and_objects(|session, objects, _| {
                out = Some(fetch.advance(session, objects, entropy));
                Ok(())
            })?;
            Ok(out.unwrap()?)
        })
        .await
        {
            Ok(progress) => progress,
            Err(RuntimeError::Rule(RuleError::StaleGeneration)) => return Ok(false),
            Err(err) => return Err(err),
        };
        match progress {
            BodyFetchProgress::NeedsNetwork => {
                fetch = inner.epoch_transport(epoch, fetch.exchange()).await?;
            }
            BodyFetchProgress::Complete => break,
            BodyFetchProgress::Retained(_)
            | BodyFetchProgress::Staged(_)
            | BodyFetchProgress::Discarded(_) => {}
            BodyFetchProgress::WaitingForShared => {
                sleep(Duration::from_millis(2)).await;
            }
        }
    }

    let finished = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let host = state.host_mut()?;
        host.with_session_and_objects(|session, objects, _| {
            fetch.finish(session, objects).map_err(|err| match err {
                TransportError::Rule(r) => ProductError::Rule(r),
                TransportError::Service(i) => ProductError::Intent(i),
                _ => ProductError::InvalidInput,
            })?;
            Ok(())
        })?;
        Ok(true)
    })?;
    if !finished {
        return Ok(false);
    }
    flush_web_namespace(inner).await?;
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        state.emit(ProductEvent::ResourceUpdated {
            target,
            version: Some(version.fact_id()),
        });
        Ok(true)
    })
}
