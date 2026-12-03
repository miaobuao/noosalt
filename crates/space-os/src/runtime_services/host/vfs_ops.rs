use std::sync::Arc;

use peer_fabric::FabricDataPlane;
use space_vfs::{
    HandleId, VfsHandleMeta, VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection, VfsPath,
};

use super::mappers::{
    from_model_write_policy, map_log_event, map_mounts, map_vfs_kind, map_vfs_write_policy,
};
use super::{get_node_streaming, get_node_vfs, get_node_vfs_watches, run_on_runtime};
use crate::runtime_services::accounts::now_epoch_ms;
use crate::runtime_services::error::ClientError;
use crate::runtime_services::host_assets::{get_host_asset_meta, read_host_asset_range_pinned};
use crate::runtime_services::model::*;
use crate::runtime_services::streaming::{
    MAX_SMALL_BUFFERED_WRITE_BYTES, STREAMING_CHUNK_BYTES_HINT, STREAMING_MAX_CHUNK_BYTES,
    STREAMING_SESSION_IDLE_TIMEOUT_MS, VfsWriteSession,
};

pub async fn vfs_stat(node_id: u64, pid: u64, path: String) -> Result<VfsStatInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs stat pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs stat path", &e))?;
        let st = proc_ref
            .namespace
            .stat(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs stat", &e))?;
        Ok(VfsStatInfo {
            path: st.path.as_str().to_owned(),
            kind: map_vfs_kind(st.kind),
            size: st.size,
            readonly: st.readonly,
            version_hex: st.version_hex,
            resource_hex: st.resource_hex,
            entry_hex: st.entry_hex,
            write_policy: st.write_policy.map(map_vfs_write_policy),
            creator_user_hex: st.creator_user_hex,
        })
    })
    .await
}

pub async fn vfs_readdir(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsDirEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs readdir pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs readdir path", &e))?;
        let items = proc_ref
            .namespace
            .readdir(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs readdir", &e))?;
        Ok(items
            .into_iter()
            .map(|e| VfsDirEntryInfo {
                name: e.name.into_string(),
                kind: map_vfs_kind(e.kind),
                size: e.size,
                readonly: e.readonly,
                resource_hex: e.resource_hex,
                entry_hex: e.entry_hex,
                write_policy: e.write_policy.map(map_vfs_write_policy),
                creator_user_hex: e.creator_user_hex,
            })
            .collect())
    })
    .await
}

pub async fn vfs_read(node_id: u64, pid: u64, path: String) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs read path", &e))?;
        proc_ref
            .namespace
            .read(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read", &e))
    })
    .await
}

pub async fn vfs_write(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs write path", &e))?;
        proc_ref
            .namespace
            .write(&vfs_path, &data)
            .await
            .map_err(|e| ClientError::from_vfs("vfs write", &e))
    })
    .await
}

pub async fn vfs_write_with_policy(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    write_policy: VfsWritePolicy,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write_with_policy pid", &e))?;
        let vfs_path = VfsPath::parse(&path)
            .map_err(|e| ClientError::from_vfs("vfs write_with_policy path", &e))?;
        let _ = proc_ref
            .namespace
            .write_with_policy(&vfs_path, &data, from_model_write_policy(write_policy))
            .await
            .map_err(|e| ClientError::from_vfs("vfs write_with_policy", &e))?;
        Ok(())
    })
    .await
}

pub async fn vfs_mkdir(
    node_id: u64,
    pid: u64,
    path: String,
    write_policy: Option<VfsWritePolicy>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs mkdir pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs mkdir path", &e))?;
        match write_policy {
            Some(policy) => proc_ref
                .namespace
                .mkdir_with_policy(&vfs_path, from_model_write_policy(policy))
                .await
                .map_err(|e| ClientError::from_vfs("vfs mkdir", &e)),
            None => proc_ref
                .namespace
                .mkdir(&vfs_path)
                .await
                .map_err(|e| ClientError::from_vfs("vfs mkdir", &e)),
        }
    })
    .await
}

pub async fn vfs_remove(node_id: u64, pid: u64, path: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs remove pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs remove path", &e))?;
        proc_ref
            .namespace
            .remove(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs remove", &e))
    })
    .await
}

pub async fn vfs_rename(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs rename pid", &e))?;
        let from_path =
            VfsPath::parse(&from).map_err(|e| ClientError::from_vfs("vfs rename from", &e))?;
        let to_path =
            VfsPath::parse(&to).map_err(|e| ClientError::from_vfs("vfs rename to", &e))?;
        proc_ref
            .namespace
            .rename(&from_path, &to_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs rename", &e))
    })
    .await
}

pub async fn vfs_open(
    node_id: u64,
    pid: u64,
    path: String,
    writable: bool,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs open pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs open path", &e))?;
        proc_ref
            .vfs_open_handle(&vfs_path, writable)
            .await
            .map_err(|e| ClientError::from_vfs("vfs open", &e))
    })
    .await
}

pub async fn vfs_read_range(
    node_id: u64,
    pid: u64,
    handle_id: u64,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read range pid", &e))?;
        let chunk = proc_ref
            .vfs_read_handle_range(handle_id, offset, len)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read range", &e))?;
        let total_size = chunk.total_size();
        let eof = chunk.eof();
        Ok(VfsReadChunkInfo {
            data: chunk.into_data(),
            total_size,
            eof,
        })
    })
    .await
}

pub async fn vfs_write_cas(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    expected_version_hex: Option<String>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write cas pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs write cas path", &e))?;
        proc_ref
            .vfs_write_cas(&vfs_path, &data, expected_version_hex.as_deref())
            .await
            .map_err(|e| ClientError::from_vfs("vfs write cas", &e))
    })
    .await
}

pub async fn vfs_begin_write(
    node_id: u64,
    pid: u64,
    path: String,
    expected_version_hex: Option<String>,
    total_size: Option<u64>,
) -> Result<VfsWriteSessionInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(fabric.as_ref(), now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs begin_write pid", &e))?;
        streaming.ensure_pid_quota(pid)?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs begin_write path", &e))?;
        let target = proc_ref
            .begin_streaming_write(&vfs_path, expected_version_hex.as_deref())
            .await
            .map_err(|e| ClientError::from_vfs("vfs begin_write", &e))?;
        let session_id = streaming.mint_id(fabric.as_ref(), "vfsw");
        if let Err((err, session)) = streaming.insert_vfs_write(
            session_id.clone(),
            node_id,
            pid,
            VfsWriteSession {
                expected_total_size: total_size,
                received_bytes: 0,
                last_activity_ms: now_ms,
                target,
            },
        ) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "rollback streaming write target on session insert failure"
            )]
            let _ = session.target.abort().await;
            return Err(err);
        }
        Ok(VfsWriteSessionInfo {
            session_id,
            max_chunk_bytes: STREAMING_MAX_CHUNK_BYTES,
            chunk_bytes_hint: STREAMING_CHUNK_BYTES_HINT,
        })
    })
    .await
}

pub async fn vfs_write_chunk(
    node_id: u64,
    pid: u64,
    session_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<VfsWriteChunkAckInfo, ClientError> {
    run_on_runtime(async move {
        if data.is_empty() || (data.len() as u64) > STREAMING_MAX_CHUNK_BYTES {
            return Err(ClientError::invalid_input(format!(
                "chunk length must be between 1 and {STREAMING_MAX_CHUNK_BYTES} bytes"
            )));
        }
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(fabric.as_ref(), now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs write_chunk pid", &e))?;
        let entry = streaming.get_vfs_write(node_id, pid, &session_id)?;
        let mut guard = entry.lock().await;
        let session = guard.as_mut().ok_or_else(|| {
            ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
        })?;
        if let Err(err) = proc_ref.verify_streaming_epoch(session.target.mount_revocation_epoch()) {
            let stale = guard.take();
            streaming.remove_vfs_write_entry(&session_id);
            drop(guard);
            if let Some(s) = stale {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "abort invalidated streaming write after mount epoch change"
                )]
                let _ = s.target.abort().await;
            }
            return Err(ClientError::from_vfs("vfs write_chunk epoch", &err));
        }
        if offset != session.received_bytes {
            return Err(ClientError::invalid_input(format!(
                "offset mismatch: expected {}, got {offset}",
                session.received_bytes
            )));
        }
        let Some(next_total) = session.received_bytes.checked_add(data.len() as u64) else {
            return Err(ClientError::invalid_input("write offset overflow"));
        };
        if session
            .expected_total_size
            .is_some_and(|exp| next_total > exp)
        {
            return Err(ClientError::invalid_input(
                "chunk exceeds declared total_size",
            ));
        }
        session
            .target
            .write_chunk(offset, &data, MAX_SMALL_BUFFERED_WRITE_BYTES)
            .await
            .map_err(|e| ClientError::from_vfs("vfs write_chunk", &e))?;
        session.received_bytes = next_total;
        session.last_activity_ms = now_ms;
        Ok(VfsWriteChunkAckInfo {
            session_id,
            received_bytes: session.received_bytes,
        })
    })
    .await
}

pub async fn vfs_commit_write(
    node_id: u64,
    pid: u64,
    session_id: String,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(fabric.as_ref(), now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs commit_write pid", &e))?;
        let entry = streaming.get_vfs_write(node_id, pid, &session_id)?;
        let session = {
            let mut guard = entry.lock().await;
            let session_ref = guard.as_ref().ok_or_else(|| {
                ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
            })?;
            if let Err(err) =
                proc_ref.verify_streaming_epoch(session_ref.target.mount_revocation_epoch())
            {
                let stale = guard.take();
                streaming.remove_vfs_write_entry(&session_id);
                drop(guard);
                if let Some(s) = stale {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "abort invalidated streaming write after mount epoch change"
                    )]
                    let _ = s.target.abort().await;
                }
                return Err(ClientError::from_vfs("vfs commit_write epoch", &err));
            }
            if let Some(exp) = session_ref.expected_total_size
                && session_ref.received_bytes != exp
            {
                return Err(ClientError::invalid_input(format!(
                    "expected {exp} bytes, received {}",
                    session_ref.received_bytes
                )));
            }
            let taken = guard.take().ok_or_else(|| {
                ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
            })?;
            streaming.remove_vfs_write_entry(&session_id);
            taken
        };
        session
            .target
            .commit(&proc_ref)
            .await
            .map_err(|e| ClientError::from_vfs("vfs commit_write", &e))
    })
    .await
}

pub async fn vfs_abort_write(
    node_id: u64,
    pid: u64,
    session_id: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, streaming) = get_node_streaming(node_id)?;
        let entry = streaming.take_vfs_write(node_id, pid, &session_id)?;
        let Some(session) = entry.lock().await.take() else {
            return Ok(());
        };
        session
            .target
            .abort()
            .await
            .map_err(|e| ClientError::from_vfs("vfs abort_write", &e))
    })
    .await
}

pub async fn vfs_close(node_id: u64, pid: u64, handle_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs close pid", &e))?;
        proc_ref
            .vfs_close_handle(handle_id)
            .map_err(|e| ClientError::from_vfs("vfs close", &e))
    })
    .await
}

pub async fn vfs_read_tips(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsFileTipInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read tips pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs read tips path", &e))?;
        let tips = proc_ref
            .read_tips(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read tips", &e))?;
        Ok(tips
            .into_iter()
            .map(|t| VfsFileTipInfo {
                version_hex: t.version_hex,
                size: t.size,
            })
            .collect())
    })
    .await
}

pub async fn vfs_read_version(
    node_id: u64,
    pid: u64,
    path: String,
    version_hex: String,
) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read version pid", &e))?;
        let vfs_path = VfsPath::parse(&path)
            .map_err(|e| ClientError::from_vfs("vfs read version path", &e))?;
        proc_ref
            .read_version(&vfs_path, &version_hex)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read version", &e))
    })
    .await
}

pub async fn vfs_merge_write(
    node_id: u64,
    pid: u64,
    path: String,
    parent_version_hexes: Vec<String>,
    data: Vec<u8>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs merge write pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs merge write path", &e))?;
        proc_ref
            .merge_write(&vfs_path, &parent_version_hexes, &data)
            .await
            .map_err(|e| ClientError::from_vfs("vfs merge write", &e))
    })
    .await
}

pub async fn vfs_list_mounts(node_id: u64, pid: u64) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs mounts pid", &e))?;
        let mounts = proc_ref
            .namespace
            .mounts()
            .map_err(|e| ClientError::from_vfs("vfs mounts", &e))?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn vfs_file_history(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FileVersionInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs history pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs history path", &e))?;
        let versions = proc_ref
            .file_history(&vfs_path)
            .await
            .map_err(|e| ClientError::from_vfs("vfs history", &e))?;
        Ok(versions
            .into_iter()
            .map(|v| FileVersionInfo {
                version_hex: v.version_hex,
                author_user_hex: v.author_user_hex,
                author_device_hex: v.author_device_hex,
                total_length: v.total_length,
                parent_count: v.parent_count,
            })
            .collect())
    })
    .await
}

pub async fn vfs_create_log(
    node_id: u64,
    pid: u64,
    path: String,
    flags: u8,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs create_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs create_log path", &e))?;
        let log_flags = VfsLogFlags::from_bits(flags)
            .map_err(|e| ClientError::from_vfs("vfs create_log flags", &e))?;
        proc_ref
            .vfs_create_log(&vfs_path, log_flags)
            .await
            .map_err(|e| ClientError::from_vfs("vfs create_log", &e))
    })
    .await
}

pub async fn vfs_append_log(
    node_id: u64,
    pid: u64,
    path: String,
    body: Vec<u8>,
) -> Result<VfsLogEventInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs append_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs append_log path", &e))?;
        let ev = proc_ref
            .vfs_append_log(&vfs_path, &body)
            .await
            .map_err(|e| ClientError::from_vfs("vfs append_log", &e))?;
        Ok(map_log_event(ev))
    })
    .await
}

pub async fn vfs_mutate_log(
    node_id: u64,
    pid: u64,
    path: String,
    owner_hex: String,
    nonce_hex: String,
    parent_record_hexes: Vec<String>,
    op: VfsLogMutationOpInfo,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs mutate_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs mutate_log path", &e))?;
        let core_op = match op {
            VfsLogMutationOpInfo::Edit(bytes) => VfsLogMutationOp::Edit(bytes),
            VfsLogMutationOpInfo::Redact => VfsLogMutationOp::Redact,
        };
        proc_ref
            .vfs_mutate_log(
                &vfs_path,
                &owner_hex,
                &nonce_hex,
                &parent_record_hexes,
                core_op,
            )
            .await
            .map_err(|e| ClientError::from_vfs("vfs mutate_log", &e))
    })
    .await
}

pub async fn vfs_read_log(
    node_id: u64,
    pid: u64,
    path: String,
    cursor: Option<String>,
    limit: u32,
    direction: VfsLogReadDirectionKind,
) -> Result<VfsLogReadPageInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs read_log pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs read_log path", &e))?;
        let core_dir = match direction {
            VfsLogReadDirectionKind::Forward => VfsLogReadDirection::Forward,
            VfsLogReadDirectionKind::Backward => VfsLogReadDirection::Backward,
        };
        let page = proc_ref
            .vfs_read_log(&vfs_path, cursor.as_deref(), limit, core_dir)
            .await
            .map_err(|e| ClientError::from_vfs("vfs read_log", &e))?;
        Ok(VfsLogReadPageInfo {
            events: page.events.into_iter().map(map_log_event).collect(),
            next_cursor: page.next_cursor,
        })
    })
    .await
}

pub async fn vfs_watch(
    node_id: u64,
    pid: u64,
    path: String,
    recursive: bool,
) -> Result<VfsWatchInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let watches = get_node_vfs_watches(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("vfs watch pid", &e))?;
        let vfs_path =
            VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("vfs watch path", &e))?;
        let data_plane: Arc<dyn FabricDataPlane> = fabric;
        watches
            .register_watch(&data_plane, &proc_ref, &vfs_path, recursive)
            .await
    })
    .await
}

pub async fn vfs_unwatch(node_id: u64, pid: u64, watch_id: String) -> Result<bool, ClientError> {
    run_on_runtime(async move {
        let watches = get_node_vfs_watches(node_id)?;
        watches.unwatch(pid, &watch_id)
    })
    .await
}

pub fn vfs_handle_meta(
    node_id: u64,
    pid: u64,
    handle_id: u64,
) -> Result<VfsHandleMeta, ClientError> {
    let (_, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .process(pid)
        .map_err(|e| ClientError::from_vfs("vfs handle meta pid", &e))?;
    let handle = HandleId::new(handle_id)
        .ok_or_else(|| ClientError::invalid_input("handleId must be non-zero"))?;
    proc_ref
        .namespace
        .handle_meta(handle)
        .map_err(|e| ClientError::from_vfs("vfs handle meta", &e))
}

pub async fn host_asset_get_meta(
    node_id: u64,
    pid: u64,
    slot: String,
) -> Result<Option<HostAssetInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        get_host_asset_meta(fabric.as_ref(), &pm, pid, &slot).await
    })
    .await
}

pub async fn host_asset_read_range(
    node_id: u64,
    pid: u64,
    slot: String,
    expected_revision: Option<u64>,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        read_host_asset_range_pinned(
            fabric.as_ref(),
            &pm,
            pid,
            &slot,
            expected_revision,
            offset,
            len,
        )
        .await
    })
    .await
}
