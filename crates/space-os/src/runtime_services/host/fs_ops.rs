use std::sync::Arc;

use peer_fabric::{FabricDataPlane, SpaceId};
use space_fs::{
    FsBackend, FsHandleMeta, FsLogFlags, FsLogMutationOp, FsLogReadDirection, FsPath, HandleId,
};

use super::mappers::{
    from_model_write_policy, map_fs_kind, map_fs_write_policy, map_log_event, map_mounts,
};
use super::{
    get_node_fs, get_node_fs_watches, get_node_staged_spaces, get_node_streaming, parse_id_hex,
    run_on_runtime,
};
use crate::fs::SpaceFsBackend;
use crate::runtime_services::accounts::now_epoch_ms;
use crate::runtime_services::error::ClientError;
use crate::runtime_services::host_assets::{get_host_asset_meta, read_host_asset_range_pinned};
use crate::runtime_services::model::*;
use crate::runtime_services::streaming::{
    FsWriteSession, MAX_SMALL_BUFFERED_WRITE_BYTES, STREAMING_CHUNK_BYTES_HINT,
    STREAMING_MAX_CHUNK_BYTES, STREAMING_SESSION_IDLE_TIMEOUT_MS,
};

pub async fn fs_stat(node_id: u64, pid: u64, path: String) -> Result<FsStatInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs stat pid", &e))?;
        let fs_path = FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs stat path", &e))?;
        let st = proc_ref
            .namespace
            .stat(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("fs stat", &e))?;
        Ok(FsStatInfo {
            path: st.path.as_str().to_owned(),
            kind: map_fs_kind(st.kind),
            size: st.size,
            readonly: st.readonly,
            version_hex: st.version_hex,
            resource_hex: st.resource_hex,
            entry_hex: st.entry_hex,
            write_policy: st.write_policy.map(map_fs_write_policy),
            creator_user_hex: st.creator_user_hex,
        })
    })
    .await
}

pub async fn fs_readdir(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FsDirEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs readdir pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs readdir path", &e))?;
        let items = proc_ref
            .namespace
            .readdir(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("fs readdir", &e))?;
        Ok(items
            .into_iter()
            .map(|e| FsDirEntryInfo {
                name: e.name.into_string(),
                kind: map_fs_kind(e.kind),
                size: e.size,
                readonly: e.readonly,
                resource_hex: e.resource_hex,
                entry_hex: e.entry_hex,
                write_policy: e.write_policy.map(map_fs_write_policy),
                creator_user_hex: e.creator_user_hex,
            })
            .collect())
    })
    .await
}

pub async fn fs_read(node_id: u64, pid: u64, path: String) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs read pid", &e))?;
        let fs_path = FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs read path", &e))?;
        proc_ref
            .namespace
            .read(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("fs read", &e))
    })
    .await
}

pub async fn fs_write(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs write pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs write path", &e))?;
        proc_ref
            .namespace
            .write(&fs_path, &data)
            .await
            .map_err(|e| ClientError::from_fs("fs write", &e))
    })
    .await
}

pub async fn fs_write_with_policy(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    write_policy: FsWritePolicy,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs write_with_policy pid", &e))?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("fs write_with_policy path", &e))?;
        let _ = proc_ref
            .namespace
            .write_with_policy(&fs_path, &data, from_model_write_policy(write_policy))
            .await
            .map_err(|e| ClientError::from_fs("fs write_with_policy", &e))?;
        Ok(())
    })
    .await
}

pub async fn fs_mkdir(
    node_id: u64,
    pid: u64,
    path: String,
    write_policy: Option<FsWritePolicy>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs mkdir pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs mkdir path", &e))?;
        match write_policy {
            Some(policy) => proc_ref
                .namespace
                .mkdir_with_policy(&fs_path, from_model_write_policy(policy))
                .await
                .map_err(|e| ClientError::from_fs("fs mkdir", &e)),
            None => proc_ref
                .namespace
                .mkdir(&fs_path)
                .await
                .map_err(|e| ClientError::from_fs("fs mkdir", &e)),
        }
    })
    .await
}

pub async fn fs_remove(node_id: u64, pid: u64, path: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs remove pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs remove path", &e))?;
        proc_ref
            .namespace
            .remove(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("fs remove", &e))
    })
    .await
}

pub async fn fs_rename(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs rename pid", &e))?;
        let from_path =
            FsPath::parse(&from).map_err(|e| ClientError::from_fs("fs rename from", &e))?;
        let to_path = FsPath::parse(&to).map_err(|e| ClientError::from_fs("fs rename to", &e))?;
        proc_ref
            .namespace
            .rename(&from_path, &to_path)
            .await
            .map_err(|e| ClientError::from_fs("fs rename", &e))
    })
    .await
}

pub async fn fs_open(
    node_id: u64,
    pid: u64,
    path: String,
    writable: bool,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs open pid", &e))?;
        let fs_path = FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs open path", &e))?;
        proc_ref
            .fs_open_handle(&fs_path, writable)
            .await
            .map_err(|e| ClientError::from_fs("fs open", &e))
    })
    .await
}

pub async fn fs_read_range(
    node_id: u64,
    pid: u64,
    handle_id: u64,
    offset: u64,
    len: u64,
) -> Result<FsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs read range pid", &e))?;
        let chunk = proc_ref
            .fs_read_handle_range(handle_id, offset, len)
            .await
            .map_err(|e| ClientError::from_fs("fs read range", &e))?;
        let total_size = chunk.total_size();
        let eof = chunk.eof();
        Ok(FsReadChunkInfo {
            data: chunk.into_data(),
            total_size,
            eof,
        })
    })
    .await
}

pub async fn fs_write_cas(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    expected_version_hex: Option<String>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs write cas pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs write cas path", &e))?;
        proc_ref
            .fs_write_cas(&fs_path, &data, expected_version_hex.as_deref())
            .await
            .map_err(|e| ClientError::from_fs("fs write cas", &e))
    })
    .await
}

pub async fn fs_begin_write(
    node_id: u64,
    pid: u64,
    path: String,
    expected_version_hex: Option<String>,
    total_size: Option<u64>,
) -> Result<FsWriteSessionInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(fabric.as_ref(), now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs begin_write pid", &e))?;
        streaming.ensure_pid_quota(pid)?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs begin_write path", &e))?;
        let target = proc_ref
            .begin_streaming_write(&fs_path, expected_version_hex.as_deref())
            .await
            .map_err(|e| ClientError::from_fs("fs begin_write", &e))?;
        let session_id = streaming.mint_id(fabric.as_ref(), "fsw");
        if let Err((err, session)) = streaming.insert_fs_write(
            session_id.clone(),
            node_id,
            pid,
            FsWriteSession {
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
        Ok(FsWriteSessionInfo {
            session_id,
            max_chunk_bytes: STREAMING_MAX_CHUNK_BYTES,
            chunk_bytes_hint: STREAMING_CHUNK_BYTES_HINT,
        })
    })
    .await
}

pub async fn fs_write_chunk(
    node_id: u64,
    pid: u64,
    session_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<FsWriteChunkAckInfo, ClientError> {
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
            .map_err(|e| ClientError::from_fs("fs write_chunk pid", &e))?;
        let entry = streaming.get_fs_write(node_id, pid, &session_id)?;
        let mut guard = entry.lock().await;
        let session = guard.as_mut().ok_or_else(|| {
            ClientError::not_found(format!("unknown fs write session '{session_id}'"))
        })?;
        if let Err(err) = proc_ref.verify_streaming_epoch(session.target.mount_revocation_epoch()) {
            let stale = guard.take();
            streaming.remove_fs_write_entry(&session_id);
            drop(guard);
            if let Some(s) = stale {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "abort invalidated streaming write after mount epoch change"
                )]
                let _ = s.target.abort().await;
            }
            return Err(ClientError::from_fs("fs write_chunk epoch", &err));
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
            .map_err(|e| ClientError::from_fs("fs write_chunk", &e))?;
        session.received_bytes = next_total;
        session.last_activity_ms = now_ms;
        Ok(FsWriteChunkAckInfo {
            session_id,
            received_bytes: session.received_bytes,
        })
    })
    .await
}

pub async fn fs_commit_write(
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
            .map_err(|e| ClientError::from_fs("fs commit_write pid", &e))?;
        let entry = streaming.get_fs_write(node_id, pid, &session_id)?;
        let session = {
            let mut guard = entry.lock().await;
            let session_ref = guard.as_ref().ok_or_else(|| {
                ClientError::not_found(format!("unknown fs write session '{session_id}'"))
            })?;
            if let Err(err) =
                proc_ref.verify_streaming_epoch(session_ref.target.mount_revocation_epoch())
            {
                let stale = guard.take();
                streaming.remove_fs_write_entry(&session_id);
                drop(guard);
                if let Some(s) = stale {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "abort invalidated streaming write after mount epoch change"
                    )]
                    let _ = s.target.abort().await;
                }
                return Err(ClientError::from_fs("fs commit_write epoch", &err));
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
                ClientError::not_found(format!("unknown fs write session '{session_id}'"))
            })?;
            streaming.remove_fs_write_entry(&session_id);
            taken
        };
        session
            .target
            .commit(&proc_ref)
            .await
            .map_err(|e| ClientError::from_fs("fs commit_write", &e))
    })
    .await
}

pub async fn fs_abort_write(node_id: u64, pid: u64, session_id: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, streaming) = get_node_streaming(node_id)?;
        let entry = streaming.take_fs_write(node_id, pid, &session_id)?;
        let Some(session) = entry.lock().await.take() else {
            return Ok(());
        };
        session
            .target
            .abort()
            .await
            .map_err(|e| ClientError::from_fs("fs abort_write", &e))
    })
    .await
}

pub async fn fs_close(node_id: u64, pid: u64, handle_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs close pid", &e))?;
        proc_ref
            .fs_close_handle(handle_id)
            .map_err(|e| ClientError::from_fs("fs close", &e))
    })
    .await
}

pub async fn fs_read_tips(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FsFileTipInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs read tips pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs read tips path", &e))?;
        let tips = proc_ref
            .read_tips(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("fs read tips", &e))?;
        Ok(tips
            .into_iter()
            .map(|t| FsFileTipInfo {
                version_hex: t.version_hex,
                size: t.size,
            })
            .collect())
    })
    .await
}

pub async fn fs_read_version(
    node_id: u64,
    pid: u64,
    path: String,
    version_hex: String,
) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs read version pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs read version path", &e))?;
        proc_ref
            .read_version(&fs_path, &version_hex)
            .await
            .map_err(|e| ClientError::from_fs("fs read version", &e))
    })
    .await
}

pub async fn fs_merge_write(
    node_id: u64,
    pid: u64,
    path: String,
    parent_version_hexes: Vec<String>,
    data: Vec<u8>,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs merge write pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs merge write path", &e))?;
        proc_ref
            .merge_write(&fs_path, &parent_version_hexes, &data)
            .await
            .map_err(|e| ClientError::from_fs("fs merge write", &e))
    })
    .await
}

pub async fn fs_list_mounts(node_id: u64, pid: u64) -> Result<Vec<FsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs mounts pid", &e))?;
        let mounts = proc_ref
            .namespace
            .mounts()
            .map_err(|e| ClientError::from_fs("fs mounts", &e))?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn fs_file_history(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FileVersionInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs history pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs history path", &e))?;
        let versions = proc_ref
            .file_history(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("fs history", &e))?;
        Ok(versions
            .into_iter()
            .map(|v| FileVersionInfo {
                version_hex: v.version_hex,
                author_user_hex: v.author_user_hex,
                author_device_hex: v.author_device_hex,
                total_length: v.total_length,
                parent_count: v.parent_count,
                parent_version_hexes: v.parent_version_hexes,
            })
            .collect())
    })
    .await
}

pub async fn fs_create_log(
    node_id: u64,
    pid: u64,
    path: String,
    flags: u8,
    write_policy: Option<FsWritePolicy>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs create_log pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs create_log path", &e))?;
        let log_flags = FsLogFlags::from_bits(flags)
            .map_err(|e| ClientError::from_fs("fs create_log flags", &e))?;
        match write_policy {
            Some(policy) => proc_ref
                .fs_create_log_with_policy(&fs_path, log_flags, from_model_write_policy(policy))
                .await
                .map_err(|e| ClientError::from_fs("fs create_log", &e)),
            None => proc_ref
                .fs_create_log(&fs_path, log_flags)
                .await
                .map_err(|e| ClientError::from_fs("fs create_log", &e)),
        }
    })
    .await
}

pub async fn fs_append_log(
    node_id: u64,
    pid: u64,
    path: String,
    body: Vec<u8>,
) -> Result<FsLogEventInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs append_log pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs append_log path", &e))?;
        let ev = proc_ref
            .fs_append_log(&fs_path, &body)
            .await
            .map_err(|e| ClientError::from_fs("fs append_log", &e))?;
        Ok(map_log_event(ev))
    })
    .await
}

pub async fn fs_mutate_log(
    node_id: u64,
    pid: u64,
    path: String,
    owner_hex: String,
    nonce_hex: String,
    parent_record_hexes: Vec<String>,
    op: FsLogMutationOpInfo,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs mutate_log pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs mutate_log path", &e))?;
        let core_op = match op {
            FsLogMutationOpInfo::Edit(bytes) => FsLogMutationOp::Edit(bytes),
            FsLogMutationOpInfo::Redact => FsLogMutationOp::Redact,
        };
        proc_ref
            .fs_mutate_log(
                &fs_path,
                &owner_hex,
                &nonce_hex,
                &parent_record_hexes,
                core_op,
            )
            .await
            .map_err(|e| ClientError::from_fs("fs mutate_log", &e))
    })
    .await
}

pub async fn fs_read_log(
    node_id: u64,
    pid: u64,
    path: String,
    cursor: Option<String>,
    limit: u32,
    direction: FsLogReadDirectionKind,
) -> Result<FsLogReadPageInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs read_log pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs read_log path", &e))?;
        let core_dir = match direction {
            FsLogReadDirectionKind::Forward => FsLogReadDirection::Forward,
            FsLogReadDirectionKind::Backward => FsLogReadDirection::Backward,
        };
        let page = proc_ref
            .fs_read_log(&fs_path, cursor.as_deref(), limit, core_dir)
            .await
            .map_err(|e| ClientError::from_fs("fs read_log", &e))?;
        Ok(FsLogReadPageInfo {
            events: page.events.into_iter().map(map_log_event).collect(),
            next_cursor: page.next_cursor,
        })
    })
    .await
}

pub async fn fs_watch(
    node_id: u64,
    pid: u64,
    path: String,
    recursive: bool,
) -> Result<FsWatchInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_fs(node_id)?;
        let watches = get_node_fs_watches(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("fs watch pid", &e))?;
        let fs_path =
            FsPath::parse(&path).map_err(|e| ClientError::from_fs("fs watch path", &e))?;
        let data_plane: Arc<dyn FabricDataPlane> = fabric;
        watches
            .register_watch(&data_plane, &proc_ref, &fs_path, recursive)
            .await
    })
    .await
}

pub async fn fs_unwatch(node_id: u64, pid: u64, watch_id: String) -> Result<bool, ClientError> {
    run_on_runtime(async move {
        let watches = get_node_fs_watches(node_id)?;
        watches.unwatch(pid, &watch_id)
    })
    .await
}

pub fn fs_handle_meta(node_id: u64, pid: u64, handle_id: u64) -> Result<FsHandleMeta, ClientError> {
    let (_, pm) = get_node_fs(node_id)?;
    let proc_ref = pm
        .process(pid)
        .map_err(|e| ClientError::from_fs("fs handle meta pid", &e))?;
    let handle = HandleId::new(handle_id)
        .ok_or_else(|| ClientError::invalid_input("handleId must be non-zero"))?;
    proc_ref
        .namespace
        .handle_meta(handle)
        .map_err(|e| ClientError::from_fs("fs handle meta", &e))
}

pub async fn host_asset_get_meta(
    node_id: u64,
    pid: u64,
    slot: String,
) -> Result<Option<HostAssetInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_fs(node_id)?;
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
) -> Result<FsReadChunkInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_fs(node_id)?;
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

// =============================================================================
// Schema-Blind Trusted Host Space FS Primitives (Staging & Materialized Spaces)
// =============================================================================

fn resolve_host_space_backend(
    node_id: u64,
    target: HostSpaceFsTarget,
) -> Result<Arc<SpaceFsBackend>, ClientError> {
    let (fabric, staged_spaces) = get_node_staged_spaces(node_id)?;
    match target {
        HostSpaceFsTarget::Staging { staging_id } => {
            let entry = staged_spaces.get(&staging_id)?.ok_or_else(|| {
                ClientError::not_found(format!("unknown staged space '{staging_id}'"))
            })?;
            Ok(entry.backend)
        }
        HostSpaceFsTarget::Space { space_hex } => {
            let space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
            if staged_spaces.contains_domain(space.default_domain()) {
                return Err(ClientError::invalid_input(
                    "space is currently staged; address it via its stagingId",
                ));
            }
            let data_plane: Arc<dyn FabricDataPlane> =
                Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
            Ok(Arc::new(SpaceFsBackend::for_space(data_plane, space)))
        }
    }
}

pub async fn host_space_fs_stat(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
) -> Result<FsStatInfo, ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs stat path", &e))?;
        let st = backend
            .stat(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("host_space_fs stat", &e))?;
        Ok(FsStatInfo {
            path: st.path.as_str().to_owned(),
            kind: map_fs_kind(st.kind),
            size: st.size,
            readonly: st.readonly,
            version_hex: st.version_hex,
            resource_hex: st.resource_hex,
            entry_hex: st.entry_hex,
            write_policy: st.write_policy.map(map_fs_write_policy),
            creator_user_hex: st.creator_user_hex,
        })
    })
    .await
}

pub async fn host_space_fs_readdir(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
) -> Result<Vec<FsDirEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs readdir path", &e))?;
        let items = backend
            .readdir(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("host_space_fs readdir", &e))?;
        Ok(items
            .into_iter()
            .map(|e| FsDirEntryInfo {
                name: e.name.into_string(),
                kind: map_fs_kind(e.kind),
                size: e.size,
                readonly: e.readonly,
                resource_hex: e.resource_hex,
                entry_hex: e.entry_hex,
                write_policy: e.write_policy.map(map_fs_write_policy),
                creator_user_hex: e.creator_user_hex,
            })
            .collect())
    })
    .await
}

pub async fn host_space_fs_read(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
) -> Result<Vec<u8>, ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs read path", &e))?;
        backend
            .read(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("host_space_fs read", &e))
    })
    .await
}

pub async fn host_space_fs_write(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    data: Vec<u8>,
    write_policy: Option<FsWritePolicy>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs write path", &e))?;
        match write_policy {
            Some(policy) => {
                let _ = backend
                    .write_with_policy(&fs_path, &data, from_model_write_policy(policy))
                    .await
                    .map_err(|e| ClientError::from_fs("host_space_fs write", &e))?;
                Ok(())
            }
            None => backend
                .write(&fs_path, &data)
                .await
                .map_err(|e| ClientError::from_fs("host_space_fs write", &e)),
        }
    })
    .await
}

pub async fn host_space_fs_mkdir(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    write_policy: Option<FsWritePolicy>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs mkdir path", &e))?;
        match write_policy {
            Some(policy) => backend
                .mkdir_with_policy(&fs_path, from_model_write_policy(policy))
                .await
                .map_err(|e| ClientError::from_fs("host_space_fs mkdir", &e)),
            None => backend
                .mkdir(&fs_path)
                .await
                .map_err(|e| ClientError::from_fs("host_space_fs mkdir", &e)),
        }
    })
    .await
}

pub async fn host_space_fs_remove(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs remove path", &e))?;
        backend
            .remove(&fs_path)
            .await
            .map_err(|e| ClientError::from_fs("host_space_fs remove", &e))
    })
    .await
}

pub async fn host_space_fs_create_log(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    flags: u8,
    write_policy: Option<FsWritePolicy>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs create_log path", &e))?;
        let log_flags = FsLogFlags::from_bits(flags)
            .map_err(|e| ClientError::from_fs("host_space_fs create_log flags", &e))?;
        match write_policy {
            Some(policy) => backend
                .create_log_with_policy(&fs_path, log_flags, from_model_write_policy(policy))
                .await
                .map_err(|e| ClientError::from_fs("host_space_fs create_log", &e)),
            None => backend
                .create_log(&fs_path, log_flags)
                .await
                .map_err(|e| ClientError::from_fs("host_space_fs create_log", &e)),
        }
    })
    .await
}

pub async fn host_space_fs_append_log(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    body: Vec<u8>,
) -> Result<FsLogEventInfo, ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs append_log path", &e))?;
        let ev = backend
            .append_log(&fs_path, &body)
            .await
            .map_err(|e| ClientError::from_fs("host_space_fs append_log", &e))?;
        Ok(map_log_event(ev))
    })
    .await
}

pub async fn host_space_fs_mutate_log(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    owner_hex: String,
    nonce_hex: String,
    parent_record_hexes: Vec<String>,
    op: FsLogMutationOpInfo,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs mutate_log path", &e))?;
        let core_op = match op {
            FsLogMutationOpInfo::Edit(bytes) => FsLogMutationOp::Edit(bytes),
            FsLogMutationOpInfo::Redact => FsLogMutationOp::Redact,
        };
        backend
            .mutate_log(
                &fs_path,
                &owner_hex,
                &nonce_hex,
                &parent_record_hexes,
                core_op,
            )
            .await
            .map_err(|e| ClientError::from_fs("host_space_fs mutate_log", &e))
    })
    .await
}

pub async fn host_space_fs_read_log(
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    cursor: Option<String>,
    limit: u32,
    direction: FsLogReadDirectionKind,
) -> Result<FsLogReadPageInfo, ClientError> {
    run_on_runtime(async move {
        let backend = resolve_host_space_backend(node_id, target)?;
        let fs_path = FsPath::parse(&path)
            .map_err(|e| ClientError::from_fs("host_space_fs read_log path", &e))?;
        let core_dir = match direction {
            FsLogReadDirectionKind::Forward => FsLogReadDirection::Forward,
            FsLogReadDirectionKind::Backward => FsLogReadDirection::Backward,
        };
        let page = backend
            .read_log(&fs_path, cursor.as_deref(), limit, core_dir)
            .await
            .map_err(|e| ClientError::from_fs("host_space_fs read_log", &e))?;
        Ok(FsLogReadPageInfo {
            events: page.events.into_iter().map(map_log_event).collect(),
            next_cursor: page.next_cursor,
        })
    })
    .await
}
