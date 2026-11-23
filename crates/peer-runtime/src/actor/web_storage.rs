#[cfg(target_arch = "wasm32")]
use std::collections::BTreeSet;
#[cfg(target_arch = "wasm32")]
use std::sync::Arc;

#[cfg(target_arch = "wasm32")]
use peer_workflows::{IntentError, ProductError};
#[cfg(target_arch = "wasm32")]
use protocol_types::{FactId, FileVersionId, ObjectId, ResourceRef};
#[cfg(target_arch = "wasm32")]
use replica_kernel::repository::RepositoryError;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

#[cfg(target_arch = "wasm32")]
use super::state::wait_for_shutdown;
use super::state::{RuntimeInner, RuntimeState};
use super::types::RuntimeError;

#[cfg(target_arch = "wasm32")]
pub(super) async fn watch_storage_failure<R, O>(
    inner: Arc<RuntimeInner<R, O>>,
    namespace: String,
    generation: local_repository::wasm::NamespaceGeneration,
) where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let mut shutdown_rx = inner.subscribe_shutdown();
    let result = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return,
        result = local_repository::wasm::wait_for_namespace_failure(&namespace, generation) => result,
    };
    if let Err(error) = result {
        inner.record_storage_fault(error).await;
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn with_web_object_prefetch<R, O, T, F>(
    inner: &RuntimeInner<R, O>,
    op: F,
) -> Result<T, RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    F: FnMut(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
{
    with_web_object_prefetch_mode(inner, true, op).await
}

pub(crate) async fn with_web_object_prefetch_unflushed<R, O, T, F>(
    inner: &RuntimeInner<R, O>,
    op: F,
) -> Result<T, RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    F: FnMut(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
{
    with_web_object_prefetch_mode(inner, false, op).await
}

#[cfg(target_arch = "wasm32")]
pub(super) struct PinnedObjectsGuard {
    namespace: String,
    pinned: Vec<ObjectId>,
}

#[cfg(target_arch = "wasm32")]
impl PinnedObjectsGuard {
    fn new(namespace: String) -> Self {
        Self {
            namespace,
            pinned: Vec::new(),
        }
    }

    fn extend(&mut self, ids: &[ObjectId]) {
        self.pinned.extend(ids.iter().copied());
    }
}

#[cfg(target_arch = "wasm32")]
impl Drop for PinnedObjectsGuard {
    fn drop(&mut self) {
        if !self.pinned.is_empty() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate errors while releasing temporary web-storage object pins"
            )]
            let _ = local_repository::wasm::unpin_objects(&self.namespace, &self.pinned);
        }
    }
}

#[cfg_attr(
    not(any(target_arch = "wasm32", test)),
    allow(
        dead_code,
        reason = "used by wasm32 web-storage prefetch and unit tests"
    )
)]
#[derive(Default)]
pub(super) struct PrefetchProgressGuard {
    last_misses: Vec<[u8; 32]>,
}

#[cfg_attr(
    not(any(target_arch = "wasm32", test)),
    allow(
        dead_code,
        reason = "used by wasm32 web-storage prefetch and unit tests"
    )
)]
impl PrefetchProgressGuard {
    pub(super) fn check_and_record(
        &mut self,
        mut misses: Vec<[u8; 32]>,
        made_progress: bool,
    ) -> bool {
        misses.sort_unstable();
        misses.dedup();
        if made_progress {
            self.last_misses = misses;
            return true;
        }
        if !self.last_misses.is_empty() && misses == self.last_misses {
            return false;
        }
        self.last_misses = misses;
        true
    }
}

#[cfg(target_arch = "wasm32")]
enum StreamReadStep {
    Done,
    NeedPrefetch {
        checkpoint: peer_workflows::FileReadCheckpoint,
        misses: Vec<ObjectId>,
        made_progress: bool,
        original_err: IntentError,
    },
}

/// Stream a file range chunk-by-chunk on `wasm32` using `FileReadCheckpoint`,
/// prefetching only the current needed manifest/chunk object without restarting
/// from chunk 0 (`O(C)`) and without pinning the whole file in RAM.
#[cfg(target_arch = "wasm32")]
pub(super) async fn read_file_range_streaming<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    target: ResourceRef,
    version: FileVersionId,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>, RuntimeError> {
    let expected_len = usize::try_from(range.end.saturating_sub(range.start))
        .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
    let index = inner
        .with_committed_state(|state| Ok(state.host_mut()?.load_domain_index_key(target.domain)?))
        .await?;
    let ns = inner.storage_namespace();
    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut checkpoint: Option<peer_workflows::FileReadCheckpoint> = None;
    let mut progress_guard = PrefetchProgressGuard::default();

    loop {
        inner.with_committed_state(|_| Ok(())).await?;
        if let Some(ns) = ns.as_deref() {
            local_repository::wasm::clear_cache_misses(ns);
        }
        let step = inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let mut step_out: Option<Result<StreamReadStep, RuntimeError>> = None;
            host.with_session_and_objects(|session, objects, caller| {
                let proofs = session.cached_resource_seal_proofs(target)?;
                let mut stream = match checkpoint.take() {
                    Some(cp) => session.resume_file_range(objects, caller, cp, &proofs, &index)?,
                    None => session.open_file_range(
                        objects,
                        caller,
                        replica_kernel::FileReadRequest {
                            target,
                            version: version.fact_id(),
                            proofs: &proofs,
                        },
                        &index,
                        range.clone(),
                    )?,
                };
                let mut made_progress = false;
                loop {
                    match session.read_file_range(objects, caller, &mut stream) {
                        Ok(peer_workflows::FileReadStep::Progress(_)) => {
                            made_progress = true;
                        }
                        Ok(peer_workflows::FileReadStep::Fragment(fragment)) => {
                            out.extend_from_slice(fragment.as_bytes());
                            made_progress = true;
                        }
                        Ok(peer_workflows::FileReadStep::Complete) => {
                            session.finish_file_range(objects, caller, stream)?;
                            step_out = Some(Ok(StreamReadStep::Done));
                            return Ok(());
                        }
                        Err(err) => {
                            let misses = ns
                                .as_deref()
                                .map(local_repository::wasm::take_cache_misses)
                                .unwrap_or_default();
                            if !misses.is_empty() {
                                let cp =
                                    session.suspend_file_range(objects, caller, stream, entropy)?;
                                step_out = Some(Ok(StreamReadStep::NeedPrefetch {
                                    checkpoint: cp,
                                    misses,
                                    made_progress,
                                    original_err: err,
                                }));
                                return Ok(());
                            }
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "rollback cleanup while returning the primary file-range read error"
                            )]
                            let _ = session.cancel_file_range(stream);
                            step_out = Some(Err(RuntimeError::Intent(err)));
                            return Ok(());
                        }
                    }
                }
            })?;
            step_out.unwrap_or(Ok(StreamReadStep::Done))
        })?;

        match step {
            StreamReadStep::Done => return Ok(out),
            StreamReadStep::NeedPrefetch {
                checkpoint: next_cp,
                mut misses,
                made_progress,
                original_err,
            } => {
                let Some(ns) = ns.as_deref() else {
                    return Err(RuntimeError::Intent(original_err));
                };
                misses.sort_unstable();
                misses.dedup();
                let miss_keys: Vec<[u8; 32]> = misses.iter().map(|id| *id.as_bytes()).collect();
                if !progress_guard.check_and_record(miss_keys, made_progress) {
                    return Err(RuntimeError::Repository(RepositoryError::Unavailable));
                }
                let fetched = local_repository::wasm::prefetch_objects(ns, &misses).await?;
                if fetched == 0 {
                    return Err(RuntimeError::Intent(original_err));
                }
                checkpoint = Some(next_cp);
            }
        }
    }
}

async fn with_web_object_prefetch_mode<R, O, T, F>(
    inner: &RuntimeInner<R, O>,
    require_committed: bool,
    mut op: F,
) -> Result<T, RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
    F: FnMut(&mut RuntimeState<R, O>) -> Result<T, RuntimeError>,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = require_committed;
        inner.with_state(|state| op(state))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let ns = inner.storage_namespace();
        let mut pin_guard = ns.clone().map(PinnedObjectsGuard::new);
        let mut progress_guard = PrefetchProgressGuard::default();
        loop {
            if require_committed {
                inner.with_committed_state(|_| Ok(())).await?;
            }
            if let Some(ns) = ns.as_deref() {
                local_repository::wasm::clear_cache_misses(ns);
            }
            match inner.with_state(|state| op(state)) {
                Ok(v) => return Ok(v),
                Err(err) => {
                    if let Some(ns) = ns.as_deref() {
                        let mut misses = local_repository::wasm::take_cache_misses(ns);
                        misses.sort_unstable();
                        misses.dedup();
                        if !misses.is_empty() {
                            let miss_keys: Vec<[u8; 32]> =
                                misses.iter().map(|id| *id.as_bytes()).collect();
                            if !progress_guard.check_and_record(miss_keys, false) {
                                return Err(RuntimeError::Repository(RepositoryError::Unavailable));
                            }
                            let fetched =
                                local_repository::wasm::prefetch_objects(ns, &misses).await?;
                            if fetched == 0 {
                                return Err(err);
                            }
                            local_repository::wasm::pin_objects(ns, &misses)?;
                            if let Some(guard) = pin_guard.as_mut() {
                                guard.extend(&misses);
                            }
                            continue;
                        }
                    }
                    return Err(err);
                }
            }
        }
    }
}

pub(crate) async fn flush_web_namespace<R, O>(
    inner: &RuntimeInner<R, O>,
) -> Result<(), RuntimeError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    #[cfg(target_arch = "wasm32")]
    if let Some(ns) = inner.storage_namespace() {
        local_repository::wasm::flush_namespace(&ns).await?;
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = inner;
    Ok(())
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn prefetch_and_pin_version_objects<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    target: ResourceRef,
    version: FactId,
) -> Result<Option<PinnedObjectsGuard>, RuntimeError> {
    let Some(ns) = inner.storage_namespace() else {
        return Ok(None);
    };
    let root_id = inner
        .with_committed_state(|state| {
            let host = state.host_mut()?;
            let mut root = None;
            host.with_session_and_objects(|session, _, caller| {
                let proofs = session.cached_resource_seal_proofs(target)?;
                let kernel = session.kernel()?;
                if let Ok(read_handle) = kernel.open_file_read(
                    caller,
                    replica_kernel::FileReadRequest {
                        target,
                        version,
                        proofs: &proofs,
                    },
                ) && let Ok(fv) = kernel.read_file_version(&read_handle)
                {
                    root = Some(fv.content.root().binding().object_id);
                }
                Ok(())
            })?;
            Ok(root)
        })
        .await?;
    let Some(root_id) = root_id else {
        return Ok(None);
    };
    let mut guard = PinnedObjectsGuard::new(ns.clone());
    let mut frontier = vec![root_id];
    let mut visited = BTreeSet::new();
    while !frontier.is_empty() {
        let batch: Vec<ObjectId> = frontier
            .drain(..)
            .filter(|id| visited.insert(*id))
            .collect();
        if batch.is_empty() {
            break;
        }
        local_repository::wasm::prefetch_objects(&ns, &batch).await?;
        local_repository::wasm::pin_objects(&ns, &batch)?;
        guard.extend(&batch);
        let next_children = inner
            .with_committed_state(|state| {
                let host = state.host_mut()?;
                let mut out = Vec::new();
                host.with_session_and_objects(|_, objects, _| {
                    for id in &batch {
                        if let Ok(Some(obj)) = objects.read(*id) {
                            out.extend(obj.header.storage_children.as_slice().iter().copied());
                        }
                    }
                    Ok(())
                })?;
                Ok(out)
            })
            .await?;
        frontier = next_children;
    }
    Ok(Some(guard))
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn prefetch_custody_request_objects<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    scope: protocol_types::replication::ReplicaCustodyScope,
    req: &peer_transport::CustodyRequest<'_>,
) -> Result<(), RuntimeError> {
    use protocol_types::codec::WireValue;
    let Some(ns) = inner.storage_namespace() else {
        return Ok(());
    };
    let ids = match req.command() {
        protocol_types::replication::ReplicaCustodyRequest::CheckBodyObject(id) => vec![*id],
        protocol_types::replication::ReplicaCustodyRequest::Offer(offer) => {
            offer.body_objects.as_slice().to_vec()
        }
        protocol_types::replication::ReplicaCustodyRequest::SupplyBodyObject(obj) => {
            let mut ids = inner
                .with_committed_session(|session| {
                    let peer_user = req.peer_user(session.kernel()?)?;
                    Ok(session.custody_bundle_body_objects(
                        peer_user,
                        scope.destination,
                        scope.backup,
                    ))
                })
                .await?;
            ids.push(ObjectId::for_stored_object(&obj.to_canonical_bytes()));
            ids
        }
        protocol_types::replication::ReplicaCustodyRequest::CheckBundle => Vec::new(),
    };
    if !ids.is_empty() {
        local_repository::wasm::prefetch_objects(&ns, &ids).await?;
    }
    Ok(())
}
