use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::FabricDataPlane;

use super::error::{ClientError, ClientErrorCode};
use super::process::ProcessStreamingWriteTarget;

pub const STREAMING_MAX_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
pub const STREAMING_CHUNK_BYTES_HINT: u64 = 2 * 1024 * 1024;
pub const STREAMING_SESSION_IDLE_TIMEOUT_MS: u64 = 15 * 60 * 1000;
pub const MAX_ACTIVE_STREAMING_SESSIONS_PER_PID: usize = 32;
pub const MAX_SMALL_BUFFERED_WRITE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct VfsWriteSession {
    pub expected_total_size: Option<u64>,
    pub received_bytes: u64,
    pub last_activity_ms: u64,
    pub target: ProcessStreamingWriteTarget,
}

/// Session entry with immutable `(node_id, pid)` ownership metadata stored outside the
/// per-session async mutex so quota accounting and ownership checks are lock-free and
/// never bypassable under contention.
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
}

impl StreamingMaps {
    fn count_active_for_pid(&self, pid: u64) -> usize {
        self.vfs_writes.values().filter(|s| s.pid == pid).count()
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

    pub fn mint_id(&self, fabric: &dyn FabricDataPlane, prefix: &str) -> String {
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
    ) -> Result<(), (ClientError, VfsWriteSession)> {
        let Ok(mut guard) = self.maps.lock() else {
            return Err((
                ClientError::internal("streaming session lock poisoned"),
                session,
            ));
        };
        if guard.count_active_for_pid(pid) >= MAX_ACTIVE_STREAMING_SESSIONS_PER_PID {
            return Err((
                ClientError::new(
                    ClientErrorCode::Conflict,
                    "too many active streaming sessions for process",
                ),
                session,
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

    pub async fn abort_for_pids(&self, _fabric: &dyn FabricDataPlane, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        let vfs_removed = {
            let Ok(mut guard) = self.maps.lock() else {
                return;
            };
            let vfs_keys: Vec<String> = guard
                .vfs_writes
                .iter()
                .filter(|(_, s)| pids.contains(&s.pid))
                .map(|(k, _)| k.clone())
                .collect();
            vfs_keys
                .into_iter()
                .filter_map(|k| guard.vfs_writes.remove(&k).map(|t| t.state))
                .collect::<Vec<_>>()
        };

        for state in vfs_removed {
            if let Some(session) = state.lock().await.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort abort of cleaned-up streaming write session"
                )]
                let _ = session.target.abort().await;
            }
        }
    }

    pub async fn abort_stale_vfs_writes_for_pid(
        &self,
        _fabric: &dyn FabricDataPlane,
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
        for (id, state) in candidates {
            let mut guard = state.lock().await;
            let stale = guard
                .as_ref()
                .is_some_and(|s| s.target.mount_revocation_epoch() != current_epoch);
            if stale {
                let taken = guard.take();
                drop(guard);
                self.remove_vfs_write_entry(&id);
                if let Some(session) = taken {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort abort of invalidated streaming write session"
                    )]
                    let _ = session.target.abort().await;
                }
            }
        }
    }

    pub async fn abort_all(&self, _fabric: &dyn FabricDataPlane) {
        let vfs_entries = {
            let Ok(mut guard) = self.maps.lock() else {
                return;
            };
            std::mem::take(&mut guard.vfs_writes)
                .into_values()
                .map(|t| t.state)
                .collect::<Vec<_>>()
        };
        for state in vfs_entries {
            if let Some(session) = state.lock().await.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort abort of streaming write session during teardown"
                )]
                let _ = session.target.abort().await;
            }
        }
    }

    pub async fn sweep_expired(
        &self,
        _fabric: &dyn FabricDataPlane,
        now_ms: u64,
        timeout_ms: u64,
    ) -> usize {
        let vfs_candidates = {
            let Ok(guard) = self.maps.lock() else {
                return 0;
            };
            guard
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
                .collect::<Vec<_>>()
        };

        let mut expired_count = 0_usize;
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
                let taken = guard.take();
                drop(guard);
                self.remove_vfs_write_entry(&id);
                if let Some(session) = taken {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort abort of expired streaming write session"
                    )]
                    let _ = session.target.abort().await;
                    expired_count = expired_count.saturating_add(1);
                }
            }
        }
        expired_count
    }
}
