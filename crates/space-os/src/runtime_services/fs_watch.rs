use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::FabricDataPlane;
use space_fs::{FsBackendWatchEvent, FsPath, NamespaceWatchHandle};
use tokio::sync::broadcast;

use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::model::{FsWatchEvent, FsWatchInfo};
use crate::runtime_services::process::{AppProcess, ProcessManager};

const MAX_WATCHES_PER_PID: usize = 64;
const BACKEND_WATCH_CHANNEL_CAPACITY: usize = 512;

struct FsWatchEntry {
    watch_id: String,
    pid: u64,
    handle: NamespaceWatchHandle,
}

/// Per-node unified `fs.watch` handle table.
///
/// Every watch—whether anchored on a Space/domain subtree, an `/open/<handle>` capability mount,
/// `/sys/*`, `/dev/mounts`, or `/var`—is registered uniformly through [`space_fs::Namespace::watch`].
/// Dropping a handle immediately drops its backend [`space_fs::FsWatchGuard`], and per-mount
/// generation validation suppresses events immediately on unmount, replacement, or session close.
pub(crate) struct FsWatchRegistry {
    next_seq: AtomicU64,
    watches: Mutex<BTreeMap<String, FsWatchEntry>>,
    backend_events_tx: broadcast::Sender<FsWatchEvent>,
}

impl FsWatchRegistry {
    pub(crate) fn new() -> Self {
        let (backend_events_tx, _) = broadcast::channel(BACKEND_WATCH_CHANNEL_CAPACITY);
        Self {
            next_seq: AtomicU64::new(1),
            watches: Mutex::new(BTreeMap::new()),
            backend_events_tx,
        }
    }

    pub(crate) fn subscribe_backend_events(&self) -> broadcast::Receiver<FsWatchEvent> {
        self.backend_events_tx.subscribe()
    }

    pub(crate) async fn register_watch(
        &self,
        fabric: &Arc<dyn FabricDataPlane>,
        proc_ref: &AppProcess,
        fs_path: &FsPath,
        recursive: bool,
    ) -> Result<FsWatchInfo, ClientError> {
        // Pre-check per-PID quota BEFORE doing any async watch setup.
        {
            let guard = self
                .watches
                .lock()
                .map_err(|_| ClientError::internal("fs watch registry lock poisoned"))?;
            let pid_count = guard.values().filter(|w| w.pid == proc_ref.pid).count();
            if pid_count >= MAX_WATCHES_PER_PID {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many active fs.watch handles for process",
                ));
            }
        }

        let mut rand_bytes = [0u8; 8];
        fabric.fill_random(&mut rand_bytes);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let watch_id = format!("watch-{seq}-{}", hex::encode(rand_bytes));

        let pid = proc_ref.pid;
        let wid_for_cb = watch_id.clone();
        let tx = self.backend_events_tx.clone();
        let on_backend_event = Arc::new(move |ev: FsBackendWatchEvent| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "backend watch delivery is best-effort when no event stream is attached"
            )]
            let _ = tx.send(FsWatchEvent {
                pid,
                watch_id: wid_for_cb.clone(),
                path: ev.rel_path.as_str().to_owned(),
                lagged: ev.lagged,
            });
        });

        let handle = proc_ref
            .namespace
            .watch(fs_path, recursive, on_backend_event)
            .await
            .map_err(|err| ClientError::from_fs("fs.watch", &err))?;

        let entry = FsWatchEntry {
            watch_id: watch_id.clone(),
            pid: proc_ref.pid,
            handle,
        };
        let mut guard = self
            .watches
            .lock()
            .map_err(|_| ClientError::internal("fs watch registry lock poisoned"))?;
        if !entry.handle.is_valid_in(&proc_ref.namespace) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "watch mount was revoked before registration committed",
            ));
        }
        let pid_count = guard.values().filter(|w| w.pid == proc_ref.pid).count();
        if pid_count >= MAX_WATCHES_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::ResourceExhausted,
                "too many active fs.watch handles for process",
            ));
        }
        guard.insert(watch_id.clone(), entry);
        Ok(FsWatchInfo {
            watch_id,
            path: fs_path.as_str().to_owned(),
            recursive,
        })
    }

    pub(crate) fn unwatch(&self, pid: u64, watch_id: &str) -> Result<bool, ClientError> {
        let mut guard = self
            .watches
            .lock()
            .map_err(|_| ClientError::internal("fs watch registry lock poisoned"))?;
        if let Some(entry) = guard.get(watch_id)
            && entry.pid != pid
        {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "fs.watch handle belongs to another process",
            ));
        }
        Ok(guard.remove(watch_id).is_some())
    }

    pub(crate) fn remove_pids(&self, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.watches.lock() {
            guard.retain(|_, w| !pids.contains(&w.pid));
        }
    }

    pub(crate) fn prune_for_pid(&self, pid: u64, pm: &ProcessManager) {
        let Ok(proc_ref) = pm.process(pid) else {
            self.remove_pids(&[pid]);
            return;
        };
        if let Ok(mut guard) = self.watches.lock() {
            guard.retain(|_, w| w.pid != pid || w.handle.is_valid_in(&proc_ref.namespace));
        }
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut guard) = self.watches.lock() {
            guard.clear();
        }
    }

    /// Emits honest `lagged: true` notifications for every valid active watch when an underlying
    /// event broadcast ring overflows, pruning any watches whose mounts or capabilities are no
    /// longer valid.
    pub(crate) fn emit_lagged_for_all_valid(&self, pm: &ProcessManager) -> Vec<FsWatchEvent> {
        let mut out = Vec::new();
        let Ok(mut guard) = self.watches.lock() else {
            return out;
        };
        guard.retain(|_, w| {
            let Ok(proc_ref) = pm.process(w.pid) else {
                return false;
            };
            if !w.handle.is_valid_in(&proc_ref.namespace) {
                return false;
            }
            out.push(FsWatchEvent {
                pid: w.pid,
                watch_id: w.watch_id.clone(),
                path: w.handle.fs_path().as_str().to_owned(),
                lagged: true,
            });
            true
        });
        out
    }
}
