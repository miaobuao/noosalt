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
    pub expected_total_size: Option<u64>,
    pub received_bytes: u64,
    pub last_activity_ms: u64,
    pub target: ProcessStreamingWriteTarget,
}

pub(crate) struct SaveAsWriteSession {
    pub expected_total_size: Option<u64>,
    pub received_bytes: u64,
    pub last_activity_ms: u64,
    pub target: SaveAsStreamTarget,
}

/// Session entry with immutable `(node_id, pid)` ownership metadata stored outside the
/// per-session async mutex so quota accounting and ownership checks are lock-free and
/// never bypassable under contention (eliminating the `try_lock` quota-bypass race).
/// The inner `Option<T>` is taken by value on commit/abort/eviction so a session can
/// never be double-committed or used after abort.
struct TrackedSession<T> {
    node_id: u64,
    pid: u64,
    last_activity_ms: Arc<AtomicU64>,
    state: Arc<tokio::sync::Mutex<Option<T>>>,
}

#[derive(Default)]
struct StreamingMaps {
    vfs_writes: BTreeMap<String, TrackedSession<VfsWriteSession>>,
    save_as_streams: BTreeMap<String, TrackedSession<SaveAsWriteSession>>,
}

impl StreamingMaps {
    fn count_active_for_pid(&self, pid: u64) -> usize {
        let vfs = self.vfs_writes.values().filter(|s| s.pid == pid).count();
        let save = self
            .save_as_streams
            .values()
            .filter(|s| s.pid == pid)
            .count();
        vfs.saturating_add(save)
    }
}

pub(crate) struct StreamingSessionRegistry {
    next_seq: AtomicU64,
    maps: Mutex<StreamingMaps>,
}

impl StreamingSessionRegistry {
    pub fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            maps: Mutex::new(StreamingMaps::default()),
        }
    }

    pub fn mint_id(&self, fabric: &Arc<dyn FabricFacade>, prefix: &str) -> String {
        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let suffix = hex::encode(raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{seq}-{suffix}")
    }

    pub fn ensure_pid_quota(&self, pid: u64) -> Result<(), ClientError> {
        let guard = self
            .maps
            .lock()
            .map_err(|_| ClientError::internal("streaming session lock poisoned"))?;
        if guard.count_active_for_pid(pid) >= MAX_ACTIVE_STREAMING_SESSIONS_PER_PID {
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
        node_id: u64,
        pid: u64,
        session: VfsWriteSession,
    ) -> Result<(), ClientError> {
        let mut guard = self
            .maps
            .lock()
            .map_err(|_| ClientError::internal("streaming session lock poisoned"))?;
        if guard.count_active_for_pid(pid) >= MAX_ACTIVE_STREAMING_SESSIONS_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "too many active streaming sessions for process",
            ));
        }
        let activity = session.last_activity_ms;
        guard.vfs_writes.insert(
            session_id,
            TrackedSession {
                node_id,
                pid,
                last_activity_ms: Arc::new(AtomicU64::new(activity)),
                state: Arc::new(tokio::sync::Mutex::new(Some(session))),
            },
        );
        Ok(())
    }

    pub fn get_vfs_write(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<Option<VfsWriteSession>>>, ClientError> {
        let guard = self
            .maps
            .lock()
            .map_err(|_| ClientError::internal("streaming session lock poisoned"))?;
        let tracked = guard.vfs_writes.get(session_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
        })?;
        if tracked.node_id != node_id || tracked.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "vfs write session belongs to another process",
            ));
        }
        Ok(Arc::clone(&tracked.state))
    }

    pub fn remove_vfs_write_entry(&self, session_id: &str) {
        if let Ok(mut guard) = self.maps.lock() {
            guard.vfs_writes.remove(session_id);
        }
    }

    pub fn take_vfs_write(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<Option<VfsWriteSession>>>, ClientError> {
        let mut guard = self
            .maps
            .lock()
            .map_err(|_| ClientError::internal("streaming session lock poisoned"))?;
        let Some(tracked) = guard.vfs_writes.get(session_id) else {
            return Err(ClientError::not_found(format!(
                "unknown vfs write session '{session_id}'"
            )));
        };
        if tracked.node_id != node_id || tracked.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "vfs write session belongs to another process",
            ));
        }
        let removed = guard.vfs_writes.remove(session_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown vfs write session '{session_id}'"))
        })?;
        Ok(removed.state)
    }

    pub fn insert_save_as(
        &self,
        session_id: String,
        node_id: u64,
        pid: u64,
        session: SaveAsWriteSession,
    ) -> Result<(), ClientError> {
        let mut guard = self
            .maps
            .lock()
            .map_err(|_| ClientError::internal("streaming session lock poisoned"))?;
        if guard.count_active_for_pid(pid) >= MAX_ACTIVE_STREAMING_SESSIONS_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "too many active streaming sessions for process",
            ));
        }
        let activity = session.last_activity_ms;
        guard.save_as_streams.insert(
            session_id,
            TrackedSession {
                node_id,
                pid,
                last_activity_ms: Arc::new(AtomicU64::new(activity)),
                state: Arc::new(tokio::sync::Mutex::new(Some(session))),
            },
        );
        Ok(())
    }

    pub fn get_save_as(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<Option<SaveAsWriteSession>>>, ClientError> {
        let guard = self
            .maps
            .lock()
            .map_err(|_| ClientError::internal("streaming session lock poisoned"))?;
        let tracked = guard.save_as_streams.get(session_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown save_as session '{session_id}'"))
        })?;
        if tracked.node_id != node_id || tracked.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "save_as session belongs to another process",
            ));
        }
        Ok(Arc::clone(&tracked.state))
    }

    pub fn remove_save_as_entry(&self, session_id: &str) {
        if let Ok(mut guard) = self.maps.lock() {
            guard.save_as_streams.remove(session_id);
        }
    }

    pub fn take_save_as(
        &self,
        node_id: u64,
        pid: u64,
        session_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<Option<SaveAsWriteSession>>>, ClientError> {
        let mut guard = self
            .maps
            .lock()
            .map_err(|_| ClientError::internal("streaming session lock poisoned"))?;
        let Some(tracked) = guard.save_as_streams.get(session_id) else {
            return Err(ClientError::not_found(format!(
                "unknown save_as session '{session_id}'"
            )));
        };
        if tracked.node_id != node_id || tracked.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "save_as session belongs to another process",
            ));
        }
        let removed = guard.save_as_streams.remove(session_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown save_as session '{session_id}'"))
        })?;
        Ok(removed.state)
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
        let (vfs_removed, save_removed) = {
            let Ok(mut guard) = self.maps.lock() else {
                return;
            };
            let vfs_keys: Vec<String> = guard
                .vfs_writes
                .iter()
                .filter(|(_, s)| pids.contains(&s.pid))
                .map(|(k, _)| k.clone())
                .collect();
            let vfs_removed: Vec<_> = vfs_keys
                .into_iter()
                .filter_map(|k| guard.vfs_writes.remove(&k).map(|t| t.state))
                .collect();

            let save_keys: Vec<String> = guard
                .save_as_streams
                .iter()
                .filter(|(_, s)| pids.contains(&s.pid))
                .map(|(k, _)| k.clone())
                .collect();
            let save_removed: Vec<_> = save_keys
                .into_iter()
                .filter_map(|k| guard.save_as_streams.remove(&k).map(|t| t.state))
                .collect();
            (vfs_removed, save_removed)
        };

        let mut session_ids = Vec::new();
        for state in vfs_removed {
            if let Some(session) = state.lock().await.take()
                && let Some(sid) = session.target.session_id()
            {
                session_ids.push(sid);
            }
        }
        for state in save_removed {
            if let Some(session) = state.lock().await.take() {
                session_ids.push(session.target.stream.session_id());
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
        let candidates: Vec<(String, Arc<tokio::sync::Mutex<Option<VfsWriteSession>>>)> = {
            let Ok(guard) = self.maps.lock() else {
                return;
            };
            guard
                .vfs_writes
                .iter()
                .filter(|(_, s)| s.pid == pid)
                .map(|(k, s)| (k.clone(), Arc::clone(&s.state)))
                .collect()
        };
        let mut session_ids = Vec::new();
        for (id, state) in candidates {
            let mut guard = state.lock().await;
            let stale = guard
                .as_ref()
                .is_some_and(|s| s.target.mount_revocation_epoch() != current_epoch);
            if stale {
                if let Some(session) = guard.take()
                    && let Some(sid) = session.target.session_id()
                {
                    session_ids.push(sid);
                }
                drop(guard);
                self.remove_vfs_write_entry(&id);
            }
        }
        Self::abort_sessions(fabric, session_ids).await;
    }

    pub async fn abort_all(&self, fabric: &Arc<dyn FabricFacade>) {
        let (vfs_entries, save_entries) = {
            let Ok(mut guard) = self.maps.lock() else {
                return;
            };
            let vfs_entries: Vec<_> = std::mem::take(&mut guard.vfs_writes)
                .into_values()
                .map(|t| t.state)
                .collect();
            let save_entries: Vec<_> = std::mem::take(&mut guard.save_as_streams)
                .into_values()
                .map(|t| t.state)
                .collect();
            (vfs_entries, save_entries)
        };
        let mut session_ids = Vec::new();
        for state in vfs_entries {
            if let Some(session) = state.lock().await.take()
                && let Some(sid) = session.target.session_id()
            {
                session_ids.push(sid);
            }
        }
        for state in save_entries {
            if let Some(session) = state.lock().await.take() {
                session_ids.push(session.target.stream.session_id());
            }
        }
        Self::abort_sessions(fabric, session_ids).await;
    }

    pub async fn sweep_expired(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        now_ms: u64,
        timeout_ms: u64,
    ) -> usize {
        let (vfs_candidates, save_candidates) = {
            let Ok(guard) = self.maps.lock() else {
                return 0;
            };
            // Pre-filter by lock-free `last_activity_ms` so active GB uploads never contend on
            // each other's async session mutexes during background expiration sweeps.
            let vfs: Vec<_> = guard
                .vfs_writes
                .iter()
                .filter(|(_, t)| {
                    now_ms.saturating_sub(t.last_activity_ms.load(Ordering::Relaxed)) > timeout_ms
                })
                .map(|(k, t)| {
                    (
                        k.clone(),
                        Arc::clone(&t.last_activity_ms),
                        Arc::clone(&t.state),
                    )
                })
                .collect();
            let save: Vec<_> = guard
                .save_as_streams
                .iter()
                .filter(|(_, t)| {
                    now_ms.saturating_sub(t.last_activity_ms.load(Ordering::Relaxed)) > timeout_ms
                })
                .map(|(k, t)| {
                    (
                        k.clone(),
                        Arc::clone(&t.last_activity_ms),
                        Arc::clone(&t.state),
                    )
                })
                .collect();
            (vfs, save)
        };

        let mut expired_count = 0_usize;
        let mut session_ids = Vec::new();

        for (id, activity, state) in vfs_candidates {
            let mut guard = state.lock().await;
            let expired = match guard.as_ref() {
                Some(s) => {
                    activity.store(s.last_activity_ms, Ordering::Relaxed);
                    now_ms.saturating_sub(s.last_activity_ms) > timeout_ms
                }
                None => false,
            };
            if expired {
                if let Some(session) = guard.take() {
                    if let Some(sid) = session.target.session_id() {
                        session_ids.push(sid);
                    }
                    expired_count = expired_count.saturating_add(1);
                }
                drop(guard);
                self.remove_vfs_write_entry(&id);
            }
        }

        for (id, activity, state) in save_candidates {
            let mut guard = state.lock().await;
            let expired = match guard.as_ref() {
                Some(s) => {
                    activity.store(s.last_activity_ms, Ordering::Relaxed);
                    now_ms.saturating_sub(s.last_activity_ms) > timeout_ms
                }
                None => false,
            };
            if expired {
                if let Some(session) = guard.take() {
                    session_ids.push(session.target.stream.session_id());
                    expired_count = expired_count.saturating_add(1);
                }
                drop(guard);
                self.remove_save_as_entry(&id);
            }
        }

        Self::abort_sessions(fabric, session_ids).await;
        expired_count
    }
}
