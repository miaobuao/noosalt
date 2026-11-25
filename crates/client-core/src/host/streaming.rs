use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use protocol_types::{EntryName, FileImportId, ResourceRef};
use space_apps::{ProcessStreamingWriteTarget, SaveAsStreamTarget};

use super::helpers::rand_32;
use super::state::{HostObjects, HostRepo, HostRuntimeHandle};
use crate::error::{ClientError, ClientErrorCode};

pub(super) const STREAMING_MAX_CHUNK_BYTES: u64 =
    peer_runtime::MAX_STREAMING_FILE_CHUNK_BYTES as u64;
pub(super) const STREAMING_CHUNK_BYTES_HINT: u64 = 2 * 1024 * 1024;
pub(super) const STREAMING_SESSION_IDLE_TIMEOUT_MS: u64 = 15 * 60 * 1000;
pub(super) const MAX_ACTIVE_STREAMING_SESSIONS_PER_PID: usize = 32;
pub(super) const MAX_NON_SPACE_BUFFERED_WRITE_BYTES: usize = 64 * 1024 * 1024;

pub(super) struct AttachmentUploadSession {
    pub(super) node_id: u64,
    pub(super) pid: u64,
    pub(super) connection_id: String,
    pub(super) import_id: FileImportId,
    pub(super) target: ResourceRef,
    pub(super) attachments_dir: ResourceRef,
    pub(super) attachment_name: String,
    pub(super) entry_name: EntryName,
    pub(super) expected_total_size: Option<u64>,
    pub(super) received_bytes: u64,
    pub(super) last_activity_ms: u64,
}

pub(super) struct VfsWriteSession {
    pub(super) node_id: u64,
    pub(super) pid: u64,
    pub(super) expected_total_size: Option<u64>,
    pub(super) received_bytes: u64,
    pub(super) last_activity_ms: u64,
    pub(super) target: ProcessStreamingWriteTarget<HostRepo, HostObjects>,
}

pub(super) struct SaveAsWriteSession {
    pub(super) node_id: u64,
    pub(super) pid: u64,
    pub(super) expected_total_size: Option<u64>,
    pub(super) received_bytes: u64,
    pub(super) last_activity_ms: u64,
    pub(super) target: SaveAsStreamTarget<HostRepo, HostObjects>,
}

pub(super) struct StreamingSessionRegistry {
    next_seq: AtomicU64,
    attachment_uploads: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<AttachmentUploadSession>>>>,
    vfs_writes: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<VfsWriteSession>>>>,
    save_as_streams: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<SaveAsWriteSession>>>>,
}

impl StreamingSessionRegistry {
    pub(super) fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            attachment_uploads: Mutex::new(BTreeMap::new()),
            vfs_writes: Mutex::new(BTreeMap::new()),
            save_as_streams: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn mint_id(&self, prefix: &str) -> Result<String, ClientError> {
        let suffix = hex::encode(&rand_32()?[..8]);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        Ok(format!("{prefix}-{seq}-{suffix}"))
    }

    fn count_active_for_pid_best_effort(&self, pid: u64) -> Result<usize, ClientError> {
        let mut total = 0_usize;
        {
            let guard = self
                .attachment_uploads
                .lock()
                .map_err(|_| ClientError::internal("attachment upload lock poisoned"))?;
            for entry in guard.values() {
                if let Ok(s) = entry.try_lock()
                    && s.pid == pid
                {
                    total = total.saturating_add(1);
                }
            }
        }
        {
            let guard = self
                .vfs_writes
                .lock()
                .map_err(|_| ClientError::internal("vfs write lock poisoned"))?;
            for entry in guard.values() {
                if let Ok(s) = entry.try_lock()
                    && s.pid == pid
                {
                    total = total.saturating_add(1);
                }
            }
        }
        {
            let guard = self
                .save_as_streams
                .lock()
                .map_err(|_| ClientError::internal("save_as stream lock poisoned"))?;
            for entry in guard.values() {
                if let Ok(s) = entry.try_lock()
                    && s.pid == pid
                {
                    total = total.saturating_add(1);
                }
            }
        }
        Ok(total)
    }

    pub(super) fn ensure_pid_quota(&self, pid: u64) -> Result<(), ClientError> {
        if self.count_active_for_pid_best_effort(pid)? >= MAX_ACTIVE_STREAMING_SESSIONS_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "too many active streaming sessions for process",
            ));
        }
        Ok(())
    }

    pub(super) fn insert_attachment_upload(
        &self,
        upload_id: String,
        session: AttachmentUploadSession,
    ) -> Result<(), ClientError> {
        self.ensure_pid_quota(session.pid)?;
        let mut guard = self
            .attachment_uploads
            .lock()
            .map_err(|_| ClientError::internal("attachment upload lock poisoned"))?;
        guard.insert(upload_id, Arc::new(tokio::sync::Mutex::new(session)));
        Ok(())
    }

    pub(super) async fn get_attachment_upload(
        &self,
        node_id: u64,
        pid: u64,
        connection_id: &str,
        upload_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<AttachmentUploadSession>>, ClientError> {
        let entry = {
            let guard = self
                .attachment_uploads
                .lock()
                .map_err(|_| ClientError::internal("attachment upload lock poisoned"))?;
            guard.get(upload_id).cloned().ok_or_else(|| {
                ClientError::not_found(format!("unknown upload session '{upload_id}'"))
            })?
        };
        let guard = entry.lock().await;
        if guard.node_id != node_id || guard.pid != pid || guard.connection_id != connection_id {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "upload session belongs to another process or connection",
            ));
        }
        drop(guard);
        Ok(entry)
    }

    pub(super) async fn take_attachment_upload(
        &self,
        node_id: u64,
        pid: u64,
        connection_id: &str,
        upload_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<AttachmentUploadSession>>, ClientError> {
        let entry = self
            .get_attachment_upload(node_id, pid, connection_id, upload_id)
            .await?;
        let mut guard = self
            .attachment_uploads
            .lock()
            .map_err(|_| ClientError::internal("attachment upload lock poisoned"))?;
        guard.remove(upload_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown upload session '{upload_id}'"))
        })?;
        Ok(entry)
    }

    pub(super) fn insert_vfs_write(
        &self,
        session_id: String,
        session: VfsWriteSession,
    ) -> Result<(), ClientError> {
        self.ensure_pid_quota(session.pid)?;
        let mut guard = self
            .vfs_writes
            .lock()
            .map_err(|_| ClientError::internal("vfs write lock poisoned"))?;
        guard.insert(session_id, Arc::new(tokio::sync::Mutex::new(session)));
        Ok(())
    }

    pub(super) async fn get_vfs_write(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<VfsWriteSession>>, ClientError> {
        let entry = {
            let guard = self
                .vfs_writes
                .lock()
                .map_err(|_| ClientError::internal("vfs write lock poisoned"))?;
            guard.get(session_id).cloned().ok_or_else(|| {
                ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
            })?
        };
        let guard = entry.lock().await;
        if guard.node_id != node_id || guard.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "vfs write session belongs to another process",
            ));
        }
        drop(guard);
        Ok(entry)
    }

    pub(super) async fn take_vfs_write(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<VfsWriteSession>>, ClientError> {
        let entry = self.get_vfs_write(node_id, pid, session_id).await?;
        let mut guard = self
            .vfs_writes
            .lock()
            .map_err(|_| ClientError::internal("vfs write lock poisoned"))?;
        guard.remove(session_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
        })?;
        Ok(entry)
    }

    pub(super) fn insert_save_as(
        &self,
        session_id: String,
        session: SaveAsWriteSession,
    ) -> Result<(), ClientError> {
        self.ensure_pid_quota(session.pid)?;
        let mut guard = self
            .save_as_streams
            .lock()
            .map_err(|_| ClientError::internal("save_as stream lock poisoned"))?;
        guard.insert(session_id, Arc::new(tokio::sync::Mutex::new(session)));
        Ok(())
    }

    pub(super) async fn get_save_as(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<SaveAsWriteSession>>, ClientError> {
        let entry = {
            let guard = self
                .save_as_streams
                .lock()
                .map_err(|_| ClientError::internal("save_as stream lock poisoned"))?;
            guard.get(session_id).cloned().ok_or_else(|| {
                ClientError::not_found(format!("unknown save_as session '{session_id}'"))
            })?
        };
        let guard = entry.lock().await;
        if guard.node_id != node_id || guard.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "save_as session belongs to another process",
            ));
        }
        drop(guard);
        Ok(entry)
    }

    pub(super) async fn take_save_as(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<SaveAsWriteSession>>, ClientError> {
        let entry = self.get_save_as(node_id, pid, session_id).await?;
        let mut guard = self
            .save_as_streams
            .lock()
            .map_err(|_| ClientError::internal("save_as stream lock poisoned"))?;
        guard.remove(session_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown save_as session '{session_id}'"))
        })?;
        Ok(entry)
    }

    async fn abort_imports(handle: &HostRuntimeHandle, import_ids: Vec<FileImportId>) {
        for import_id in import_ids {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort abort of cleaned-up streaming file import"
            )]
            let _ = handle
                .abort_streaming_file_import_committed(import_id)
                .await;
        }
    }

    pub(super) async fn abort_for_pids(&self, handle: &HostRuntimeHandle, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        let att_candidates: Vec<(String, Arc<tokio::sync::Mutex<AttachmentUploadSession>>)> = self
            .attachment_uploads
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut att_remove_ids = Vec::new();
        for (id, entry) in att_candidates {
            let guard = entry.lock().await;
            if pids.contains(&guard.pid) {
                att_remove_ids.push((id, guard.import_id));
            }
        }
        let mut import_ids = Vec::new();
        if !att_remove_ids.is_empty()
            && let Ok(mut g) = self.attachment_uploads.lock()
        {
            for (id, import_id) in att_remove_ids {
                if g.remove(&id).is_some() {
                    import_ids.push(import_id);
                }
            }
        }

        let vfs_candidates: Vec<(String, Arc<tokio::sync::Mutex<VfsWriteSession>>)> = self
            .vfs_writes
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut vfs_remove_ids = Vec::new();
        for (id, entry) in vfs_candidates {
            let guard = entry.lock().await;
            if pids.contains(&guard.pid) {
                vfs_remove_ids.push((id, guard.target.import_id()));
            }
        }
        if !vfs_remove_ids.is_empty()
            && let Ok(mut g) = self.vfs_writes.lock()
        {
            for (id, opt_import) in vfs_remove_ids {
                if g.remove(&id).is_some()
                    && let Some(import_id) = opt_import
                {
                    import_ids.push(import_id);
                }
            }
        }

        let save_candidates: Vec<(String, Arc<tokio::sync::Mutex<SaveAsWriteSession>>)> = self
            .save_as_streams
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut save_remove_ids = Vec::new();
        for (id, entry) in save_candidates {
            let guard = entry.lock().await;
            if pids.contains(&guard.pid) {
                save_remove_ids.push((id, guard.target.stream.import_id));
            }
        }
        if !save_remove_ids.is_empty()
            && let Ok(mut g) = self.save_as_streams.lock()
        {
            for (id, import_id) in save_remove_ids {
                if g.remove(&id).is_some() {
                    import_ids.push(import_id);
                }
            }
        }

        Self::abort_imports(handle, import_ids).await;
    }

    pub(super) async fn abort_attachment_uploads_for_connection(
        &self,
        handle: &HostRuntimeHandle,
        pid: u64,
        connection_id: &str,
    ) {
        let candidates: Vec<(String, Arc<tokio::sync::Mutex<AttachmentUploadSession>>)> = self
            .attachment_uploads
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut remove_ids = Vec::new();
        for (id, entry) in candidates {
            let guard = entry.lock().await;
            if guard.pid == pid && guard.connection_id == connection_id {
                remove_ids.push((id, guard.import_id));
            }
        }
        let mut import_ids = Vec::new();
        if !remove_ids.is_empty()
            && let Ok(mut g) = self.attachment_uploads.lock()
        {
            for (id, import_id) in remove_ids {
                if g.remove(&id).is_some() {
                    import_ids.push(import_id);
                }
            }
        }
        Self::abort_imports(handle, import_ids).await;
    }

    pub(super) async fn abort_stale_vfs_writes_for_pid(
        &self,
        handle: &HostRuntimeHandle,
        pid: u64,
        current_epoch: u64,
    ) {
        let candidates: Vec<(String, Arc<tokio::sync::Mutex<VfsWriteSession>>)> = self
            .vfs_writes
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut remove_ids = Vec::new();
        for (id, entry) in candidates {
            let guard = entry.lock().await;
            if guard.pid == pid && guard.target.mount_revocation_epoch() != current_epoch {
                remove_ids.push((id, guard.target.import_id()));
            }
        }
        let mut import_ids = Vec::new();
        if !remove_ids.is_empty()
            && let Ok(mut g) = self.vfs_writes.lock()
        {
            for (id, opt_import) in remove_ids {
                if g.remove(&id).is_some()
                    && let Some(import_id) = opt_import
                {
                    import_ids.push(import_id);
                }
            }
        }
        Self::abort_imports(handle, import_ids).await;
    }

    pub(super) async fn abort_all(&self, handle: &HostRuntimeHandle) {
        let att_entries: Vec<Arc<tokio::sync::Mutex<AttachmentUploadSession>>> = self
            .attachment_uploads
            .lock()
            .map(|mut g| std::mem::take(&mut *g).into_values().collect())
            .unwrap_or_default();
        let vfs_entries: Vec<Arc<tokio::sync::Mutex<VfsWriteSession>>> = self
            .vfs_writes
            .lock()
            .map(|mut g| std::mem::take(&mut *g).into_values().collect())
            .unwrap_or_default();
        let save_entries: Vec<Arc<tokio::sync::Mutex<SaveAsWriteSession>>> = self
            .save_as_streams
            .lock()
            .map(|mut g| std::mem::take(&mut *g).into_values().collect())
            .unwrap_or_default();

        let mut import_ids = Vec::new();
        for entry in att_entries {
            import_ids.push(entry.lock().await.import_id);
        }
        for entry in vfs_entries {
            if let Some(import_id) = entry.lock().await.target.import_id() {
                import_ids.push(import_id);
            }
        }
        for entry in save_entries {
            import_ids.push(entry.lock().await.target.stream.import_id);
        }
        Self::abort_imports(handle, import_ids).await;
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn clear_sync(&self) {
        if let Ok(mut g) = self.attachment_uploads.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.vfs_writes.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.save_as_streams.lock() {
            g.clear();
        }
    }

    pub(super) async fn sweep_expired(
        &self,
        handle: &HostRuntimeHandle,
        now_ms: u64,
        timeout_ms: u64,
    ) -> usize {
        let mut expired_count = 0_usize;
        let mut import_ids = Vec::new();

        let att_candidates: Vec<(String, Arc<tokio::sync::Mutex<AttachmentUploadSession>>)> = self
            .attachment_uploads
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut att_remove = Vec::new();
        for (id, entry) in att_candidates {
            let guard = entry.lock().await;
            if now_ms.saturating_sub(guard.last_activity_ms) > timeout_ms {
                att_remove.push((id, guard.import_id));
            }
        }
        if !att_remove.is_empty()
            && let Ok(mut g) = self.attachment_uploads.lock()
        {
            for (id, import_id) in att_remove {
                if g.remove(&id).is_some() {
                    import_ids.push(import_id);
                    expired_count = expired_count.saturating_add(1);
                }
            }
        }

        let vfs_candidates: Vec<(String, Arc<tokio::sync::Mutex<VfsWriteSession>>)> = self
            .vfs_writes
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut vfs_remove = Vec::new();
        for (id, entry) in vfs_candidates {
            let guard = entry.lock().await;
            if now_ms.saturating_sub(guard.last_activity_ms) > timeout_ms {
                vfs_remove.push((id, guard.target.import_id()));
            }
        }
        if !vfs_remove.is_empty()
            && let Ok(mut g) = self.vfs_writes.lock()
        {
            for (id, opt_import) in vfs_remove {
                if g.remove(&id).is_some() {
                    if let Some(import_id) = opt_import {
                        import_ids.push(import_id);
                    }
                    expired_count = expired_count.saturating_add(1);
                }
            }
        }

        let save_candidates: Vec<(String, Arc<tokio::sync::Mutex<SaveAsWriteSession>>)> = self
            .save_as_streams
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut save_remove = Vec::new();
        for (id, entry) in save_candidates {
            let guard = entry.lock().await;
            if now_ms.saturating_sub(guard.last_activity_ms) > timeout_ms {
                save_remove.push((id, guard.target.stream.import_id));
            }
        }
        if !save_remove.is_empty()
            && let Ok(mut g) = self.save_as_streams.lock()
        {
            for (id, import_id) in save_remove {
                if g.remove(&id).is_some() {
                    import_ids.push(import_id);
                    expired_count = expired_count.saturating_add(1);
                }
            }
        }

        Self::abort_imports(handle, import_ids).await;
        expired_count
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn active_counts(&self) -> (usize, usize, usize) {
        let att = self.attachment_uploads.lock().map(|g| g.len()).unwrap_or(0);
        let vfs = self.vfs_writes.lock().map(|g| g.len()).unwrap_or(0);
        let save = self.save_as_streams.lock().map(|g| g.len()).unwrap_or(0);
        (att, vfs, save)
    }
}
