use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::{BlobWriteSessionId, FabricFacade};

use super::error::{ClientError, ClientErrorCode};
use super::process::{ProcessStreamingWriteTarget, SaveAsStreamTarget};

pub const STREAMING_MAX_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
pub const STREAMING_CHUNK_BYTES_HINT: u64 = 2 * 1024 * 1024;
pub const STREAMING_SESSION_IDLE_TIMEOUT_MS: u64 = 15 * 60 * 1000;
pub const MAX_ACTIVE_STREAMING_SESSIONS_PER_PID: usize = 32;
pub const MAX_NON_SPACE_BUFFERED_WRITE_BYTES: usize = 64 * 1024 * 1024;

pub(crate) struct VfsWriteSession {
    pub node_id: u64,
    pub pid: u64,
    pub expected_total_size: Option<u64>,
    pub received_bytes: u64,
    pub last_activity_ms: u64,
    pub target: ProcessStreamingWriteTarget,
}

pub(crate) struct SaveAsWriteSession {
    pub node_id: u64,
    pub pid: u64,
    pub expected_total_size: Option<u64>,
    pub received_bytes: u64,
    pub last_activity_ms: u64,
    pub target: SaveAsStreamTarget,
}

pub(crate) struct StreamingSessionRegistry {
    next_seq: AtomicU64,
    vfs_writes: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<VfsWriteSession>>>>,
    save_as_streams: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<SaveAsWriteSession>>>>,
}

impl StreamingSessionRegistry {
    pub fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            vfs_writes: Mutex::new(BTreeMap::new()),
            save_as_streams: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn mint_id(&self, fabric: &Arc<dyn FabricFacade>, prefix: &str) -> String {
        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let suffix = hex::encode(raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{seq}-{suffix}")
    }

    fn count_active_for_pid(&self, pid: u64) -> Result<usize, ClientError> {
        let mut total = 0_usize;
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

    pub fn ensure_pid_quota(&self, pid: u64) -> Result<(), ClientError> {
        if self.count_active_for_pid(pid)? >= MAX_ACTIVE_STREAMING_SESSIONS_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "too many active streaming sessions for process",
            ));
        }
        Ok(())
    }

    pub fn insert_vfs_write(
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

    pub async fn get_vfs_write(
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

    pub async fn take_vfs_write(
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

    pub fn insert_save_as(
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

    pub async fn get_save_as(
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

    pub async fn take_save_as(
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

    async fn abort_sessions(fabric: &Arc<dyn FabricFacade>, sessions: Vec<BlobWriteSessionId>) {
        for sid in sessions {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort abort of cleaned-up streaming blob write"
            )]
            let _ = fabric.abort_blob_write(sid).await;
        }
    }

    pub async fn abort_for_pids(&self, fabric: &Arc<dyn FabricFacade>, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        let mut session_ids = Vec::new();
        let vfs_candidates: Vec<(String, Arc<tokio::sync::Mutex<VfsWriteSession>>)> = self
            .vfs_writes
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut vfs_remove = Vec::new();
        for (id, entry) in vfs_candidates {
            let guard = entry.lock().await;
            if pids.contains(&guard.pid) {
                vfs_remove.push((id, guard.target.session_id()));
            }
        }
        if !vfs_remove.is_empty()
            && let Ok(mut g) = self.vfs_writes.lock()
        {
            for (id, opt_sid) in vfs_remove {
                if g.remove(&id).is_some()
                    && let Some(sid) = opt_sid
                {
                    session_ids.push(sid);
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
            if pids.contains(&guard.pid) {
                save_remove.push((id, guard.target.stream.session_id));
            }
        }
        if !save_remove.is_empty()
            && let Ok(mut g) = self.save_as_streams.lock()
        {
            for (id, sid) in save_remove {
                if g.remove(&id).is_some() {
                    session_ids.push(sid);
                }
            }
        }
        Self::abort_sessions(fabric, session_ids).await;
    }

    pub async fn abort_stale_vfs_writes_for_pid(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pid: u64,
        current_epoch: u64,
    ) {
        let vfs_candidates: Vec<(String, Arc<tokio::sync::Mutex<VfsWriteSession>>)> = self
            .vfs_writes
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut remove_ids = Vec::new();
        for (id, entry) in vfs_candidates {
            let guard = entry.lock().await;
            if guard.pid == pid && guard.target.mount_revocation_epoch() != current_epoch {
                remove_ids.push((id, guard.target.session_id()));
            }
        }
        let mut session_ids = Vec::new();
        if !remove_ids.is_empty()
            && let Ok(mut g) = self.vfs_writes.lock()
        {
            for (id, opt_sid) in remove_ids {
                if g.remove(&id).is_some()
                    && let Some(sid) = opt_sid
                {
                    session_ids.push(sid);
                }
            }
        }
        Self::abort_sessions(fabric, session_ids).await;
    }

    pub async fn abort_all(&self, fabric: &Arc<dyn FabricFacade>) {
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
        let mut session_ids = Vec::new();
        for entry in vfs_entries {
            if let Some(sid) = entry.lock().await.target.session_id() {
                session_ids.push(sid);
            }
        }
        for entry in save_entries {
            session_ids.push(entry.lock().await.target.stream.session_id);
        }
        Self::abort_sessions(fabric, session_ids).await;
    }

    pub async fn sweep_expired(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        now_ms: u64,
        timeout_ms: u64,
    ) -> usize {
        let mut expired_count = 0_usize;
        let mut session_ids = Vec::new();

        let vfs_candidates: Vec<(String, Arc<tokio::sync::Mutex<VfsWriteSession>>)> = self
            .vfs_writes
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut vfs_remove = Vec::new();
        for (id, entry) in vfs_candidates {
            let guard = entry.lock().await;
            if now_ms.saturating_sub(guard.last_activity_ms) > timeout_ms {
                vfs_remove.push((id, guard.target.session_id()));
            }
        }
        if !vfs_remove.is_empty()
            && let Ok(mut g) = self.vfs_writes.lock()
        {
            for (id, opt_sid) in vfs_remove {
                if g.remove(&id).is_some() {
                    if let Some(sid) = opt_sid {
                        session_ids.push(sid);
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
                save_remove.push((id, guard.target.stream.session_id));
            }
        }
        if !save_remove.is_empty()
            && let Ok(mut g) = self.save_as_streams.lock()
        {
            for (id, sid) in save_remove {
                if g.remove(&id).is_some() {
                    session_ids.push(sid);
                    expired_count = expired_count.saturating_add(1);
                }
            }
        }

        Self::abort_sessions(fabric, session_ids).await;
        expired_count
    }
}
