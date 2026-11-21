use peer_transport::{CustodyCheckProgress, CustodyUploadProgress, DeviceConnection};
use peer_workflows::{CustodyTaskKind, PendingCustodyTask};
use protocol_types::recovery::CustodyActor;
use protocol_types::replication::ReplicaCustodyScope;
use replica_kernel::FileReadRequest;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use crate::actor::{RuntimeError, RuntimeInner, RuntimeState};
use crate::cursor::ProductEvent;

pub(super) async fn sync_custody_with_peer<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    peer_subject: replica_kernel::Subject,
) -> Result<bool, RuntimeError> {
    let tasks = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(Vec::new());
            }
            let tasks = state.host_mut()?.pending_custody_tasks()?;
            Ok(tasks
                .into_iter()
                .filter(|task| task.actor == CustodyActor::PeerDevice(peer_subject))
                .collect::<Vec<_>>())
        })
        .await?;
    if tasks.is_empty() || !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    let max_frame = inner
        .state
        .lock()
        .map_err(|_| RuntimeError::LockPoisoned)?
        .max_frame_bytes;
    let mut changed = false;
    for task in tasks {
        if !inner.is_current_epoch(epoch) || conn.is_closed() {
            break;
        }
        let res: Result<bool, RuntimeError> = async {
            let mut task_changed = false;
            let mut ready_to_verify = true;
            if matches!(
                task.kind,
                CustodyTaskKind::UploadAndVerify | CustodyTaskKind::RepairAndVerify
            ) {
                let (uploaded, upload_changed) =
                    run_custody_upload_task(inner, epoch, conn, &task, max_frame).await?;
                task_changed |= upload_changed;
                ready_to_verify = uploaded;
            }
            if ready_to_verify && inner.is_current_epoch(epoch) && !conn.is_closed() {
                let verify_changed =
                    run_custody_verify_task(inner, epoch, conn, &task, max_frame).await?;
                task_changed |= verify_changed;
            }
            Ok(task_changed)
        }
        .await;
        match res {
            Ok(c) => changed |= c,
            Err(err @ RuntimeError::Repository(_)) => return Err(err),
            Err(_) => {}
        }
    }
    Ok(changed)
}

async fn run_custody_upload_task<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    task: &PendingCustodyTask,
    max_frame: usize,
) -> Result<(bool, bool), RuntimeError> {
    let scope = ReplicaCustodyScope {
        destination: task.key.destination,
        backup: task.backup,
    };
    let Some(opening) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_custody(kernel, scope, max_frame)?))
        })
        .await?
    else {
        return Ok((false, false));
    };
    let client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let Some(mut upload) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let host = state.host_mut()?;
            let mut out = None;
            host.with_session_and_objects(|session, _, caller| {
                out = Some(client.begin_upload(session, caller, task.key.target, task.key.version));
                Ok(())
            })?;
            Ok(Some(out.unwrap()?))
        })
        .await?
    else {
        return Ok((false, false));
    };

    let mut changed = false;
    let mut unavailable = false;
    loop {
        let Some(progress) = inner
            .with_durable_transition(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, objects, caller| {
                    out = Some(upload.advance(session, caller, objects, entropy));
                    Ok(())
                })?;
                Ok(Some(out.unwrap()?))
            })
            .await??
        else {
            return Ok((false, false));
        };
        match progress {
            CustodyUploadProgress::NeedsNetwork => {
                upload = inner
                    .committed_transport(Some(epoch), upload.exchange())
                    .await?;
            }
            CustodyUploadProgress::NeedBodyObject(id) => {
                #[cfg(target_arch = "wasm32")]
                if let Some(ns) = inner.storage_namespace() {
                    local_repository::wasm::prefetch_objects(&ns, &[id]).await?;
                }
                #[cfg(not(target_arch = "wasm32"))]
                let _ = id;
            }
            CustodyUploadProgress::ReceiptRecorded(_) => {
                changed = true;
            }
            CustodyUploadProgress::Unavailable => {
                unavailable = true;
                break;
            }
            CustodyUploadProgress::Complete => break,
        }
    }
    if !inner.is_current_epoch(epoch) {
        return Ok((false, false));
    }
    let (client, receipt) = upload.finish()?;
    if receipt.is_some() {
        changed = true;
    }
    client.finish()?;
    if changed {
        let _ = inner
            .with_committed_state(|state| {
                if state.sync_state.is_current_epoch(epoch) {
                    state.emit(ProductEvent::ResourceUpdated {
                        target: task.key.target,
                        version: Some(task.key.version.fact_id()),
                    });
                }
                Ok(())
            })
            .await;
    }
    Ok((!unavailable, changed))
}

async fn run_custody_verify_task<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    task: &PendingCustodyTask,
    max_frame: usize,
) -> Result<bool, RuntimeError> {
    let Some(index) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(
                state
                    .host_mut()?
                    .load_domain_index_key(task.key.target.domain)?,
            ))
        })
        .await?
    else {
        return Ok(false);
    };
    let scope = ReplicaCustodyScope {
        destination: task.key.destination,
        backup: task.backup,
    };
    let Some(opening) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_custody(kernel, scope, max_frame)?))
        })
        .await?
    else {
        return Ok(false);
    };
    let client = inner
        .committed_transport(Some(epoch), opening.open())
        .await?;
    let Some(mut fetch) = inner
        .with_committed_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let host = state.host_mut()?;
            let mut out = None;
            host.with_session_and_objects(|session, _, caller| {
                let proofs = session.cached_resource_seal_proofs(task.key.target)?;
                let check = session.begin_custody_replica_check(
                    caller,
                    task.key.destination,
                    FileReadRequest {
                        target: task.key.target,
                        version: task.key.version.fact_id(),
                        proofs: &proofs,
                    },
                    &index,
                )?;
                out = Some(client.begin_replica_check(session, caller, check));
                Ok(())
            })?;
            Ok(Some(out.unwrap()?))
        })
        .await?
    else {
        return Ok(false);
    };

    let changed = loop {
        let Some(progress) = inner
            .with_durable_transition(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, _, caller| {
                    out = Some(fetch.advance(session, caller, entropy));
                    Ok(())
                })?;
                Ok(Some(out.unwrap()?))
            })
            .await??
        else {
            return Ok(false);
        };
        match progress {
            CustodyCheckProgress::NeedsNetwork => {
                fetch = inner
                    .committed_transport(Some(epoch), fetch.exchange())
                    .await?;
            }
            CustodyCheckProgress::BundleVerified | CustodyCheckProgress::ObjectVerified(_) => {}
            CustodyCheckProgress::Verified(_) | CustodyCheckProgress::Failed(_) => break true,
        }
    };
    if !inner.is_current_epoch(epoch) {
        return Ok(false);
    }
    fetch.into_client()?.finish()?;
    if changed {
        let _ = inner
            .with_committed_state(|state| {
                if state.sync_state.is_current_epoch(epoch) {
                    state.emit(ProductEvent::ResourceUpdated {
                        target: task.key.target,
                        version: Some(task.key.version.fact_id()),
                    });
                }
                Ok(())
            })
            .await;
    }
    Ok(changed)
}
