use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use protocol_types::ObjectId;
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use replica_kernel::repository::RepositoryError;

use super::locks::StartupCommitState;

pub(super) const STORE_META: &str = "meta";
pub(super) const STORE_RECORDS: &str = "records";
pub(super) const STORE_OBJECTS: &str = "objects";
pub(super) const ALL_STORES: [&str; 3] = [STORE_META, STORE_RECORDS, STORE_OBJECTS];
pub(super) const MAX_OBJECT_CACHE_BYTES: usize = 64 * 1024 * 1024;
pub(super) const WRITER_LOCK_PREFIX: &str = "noosalt-writer-v1:";
pub(super) const REGISTRY_DB_PREFIX: &str = "noosalt-accounts-v1:";
pub(super) const REGISTRY_LOCK_PREFIX: &str = "noosalt-accounts-lock-v1:";
pub(super) const REGISTRY_STORE: &str = "registry";
pub(super) const REGISTRY_KEY: &str = "accounts-v1";

pub(super) const META_INSTALLATION: &str = "installation";
pub(super) const META_BOOTSTRAP_INTENT: &str = "bootstrap.intent";
pub(super) const META_BOOTSTRAP_PLAN: &str = "bootstrap.plan";
pub(super) const META_BOOTSTRAP_COMPLETE: &str = "bootstrap.complete";
pub(super) const META_DB_PREPARED: &str = "db_prepared";
pub(super) const META_OBJECT_STORE_ID: &str = "object_store_id";

#[derive(Clone, Debug)]
pub(super) enum WebMutation {
    Put {
        store: &'static str,
        key: String,
        value: Vec<u8>,
    },
    Delete {
        store: &'static str,
        key: String,
    },
}

#[derive(Default)]
pub(super) struct SharedNamespaceState {
    // Captured from the same transaction that hydrates the mounted view.
    pub(super) initialization_schema_known: bool,
    pub(super) meta: BTreeMap<String, Vec<u8>>,
    pub(super) records: BTreeMap<String, (RecordRevision, EncryptedLocalRecordV1)>,
    pub(super) object_ids: BTreeSet<String>,
    pub(super) object_cache: BTreeMap<String, Vec<u8>>,
    pub(super) lru_seq: BTreeMap<u64, String>,
    pub(super) key_seq: BTreeMap<String, u64>,
    pub(super) next_seq: u64,
    pub(super) object_cache_bytes: usize,
    pub(super) pinned_objects: BTreeSet<String>,
    pub(super) unflushed_objects: BTreeSet<String>,
    pub(super) cache_misses: BTreeSet<ObjectId>,
    pub(super) pending: VecDeque<WebMutation>,
    pub(super) flush_waiters: BTreeMap<u64, Waker>,
    pub(super) failure_waiters: BTreeMap<u64, Waker>,
    pub(super) next_waiter: u64,
    pub(super) recovery_required: bool,
    pub(super) failure_generation: u64,
    pub(super) startup_commit: Option<StartupCommitState>,
    pub(super) closing: bool,
    pub(super) release_failed: bool,
    pub(super) owner: Option<u64>,
    pub(super) lock_acquired: bool,
    pub(super) active_operations: usize,
    pub(super) flushing: bool,
    pub(super) background_flush_scheduled: Option<u64>,
    pub(super) writer_held: bool,
    pub(super) open_object_writer: bool,
}

impl SharedNamespaceState {
    pub(super) fn ensure_usable(&self) -> Result<(), RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }

    pub(super) fn ensure_not_closing(&self) -> Result<(), RepositoryError> {
        if self.release_failed {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if self.closing {
            return Err(RepositoryError::Busy);
        }
        Ok(())
    }

    pub(super) fn queue(&mut self, mutation: WebMutation) {
        self.pending.push_back(mutation);
    }

    pub(super) fn startup_commit_blocked(&self) -> bool {
        self.startup_commit.is_some_and(|gate| gate.blocked)
    }

    pub(super) fn invalidate_working_view(&mut self) -> BTreeMap<u64, Waker> {
        self.recovery_required = true;
        self.failure_generation = self.failure_generation.wrapping_add(1);
        self.startup_commit = None;
        self.pending.clear();
        self.cache_clear();
        std::mem::take(&mut self.failure_waiters)
    }

    pub(super) fn cache_touch(&mut self, key: &str) {
        if let Some(old_seq) = self.key_seq.get_mut(key) {
            let prev = *old_seq;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            *old_seq = seq;
            if let Some(existing_key) = self.lru_seq.remove(&prev) {
                self.lru_seq.insert(seq, existing_key);
            } else {
                self.lru_seq.insert(seq, key.to_owned());
            }
        }
    }

    pub(super) fn cache_insert_with_budget(&mut self, key: String, bytes: Vec<u8>, budget: usize) {
        let new_len = bytes.len();
        if let Some(old) = self.object_cache.insert(key.clone(), bytes) {
            self.object_cache_bytes = self.object_cache_bytes.saturating_sub(old.len());
            self.cache_touch(&key);
        } else {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.key_seq.insert(key.clone(), seq);
            self.lru_seq.insert(seq, key);
        }
        self.object_cache_bytes = self.object_cache_bytes.saturating_add(new_len);
        self.evict_to_budget(budget);
    }

    pub(super) fn cache_insert(&mut self, key: String, bytes: Vec<u8>) {
        self.cache_insert_with_budget(key, bytes, MAX_OBJECT_CACHE_BYTES);
    }

    pub(super) fn evict_to_budget(&mut self, budget: usize) {
        let len = self.lru_seq.len();
        let mut scanned = 0;
        while self.object_cache_bytes > budget && scanned < len {
            let Some((_, candidate)) = self.lru_seq.pop_first() else {
                break;
            };
            scanned += 1;
            if self.pinned_objects.contains(&candidate)
                || self.unflushed_objects.contains(&candidate)
            {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                self.key_seq.insert(candidate.clone(), seq);
                self.lru_seq.insert(seq, candidate);
                continue;
            }
            self.key_seq.remove(&candidate);
            if let Some(removed) = self.object_cache.remove(&candidate) {
                self.object_cache_bytes = self.object_cache_bytes.saturating_sub(removed.len());
            }
        }
    }

    pub(super) fn cache_remove(&mut self, key: &str) {
        if let Some(removed) = self.object_cache.remove(key) {
            self.object_cache_bytes = self.object_cache_bytes.saturating_sub(removed.len());
        }
        if let Some(seq) = self.key_seq.remove(key) {
            self.lru_seq.remove(&seq);
        }
        self.pinned_objects.remove(key);
        self.unflushed_objects.remove(key);
    }

    pub(super) fn cache_clear(&mut self) {
        self.object_cache.clear();
        self.lru_seq.clear();
        self.key_seq.clear();
        self.object_cache_bytes = 0;
        self.pinned_objects.clear();
        self.unflushed_objects.clear();
        self.cache_misses.clear();
    }
}

static NAMESPACES: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<SharedNamespaceState>>>>> =
    OnceLock::new();
pub(super) static NEXT_NAMESPACE_OWNER: AtomicU64 = AtomicU64::new(1);

pub(super) fn namespaces_map() -> &'static Mutex<BTreeMap<String, Arc<Mutex<SharedNamespaceState>>>>
{
    NAMESPACES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn shared_state(
    namespace: &str,
) -> Result<Arc<Mutex<SharedNamespaceState>>, RepositoryError> {
    let mut guard = namespaces_map()
        .lock()
        .map_err(|_| RepositoryError::Unavailable)?;
    Ok(guard
        .entry(namespace.to_owned())
        .or_insert_with(|| {
            Arc::new(Mutex::new(SharedNamespaceState {
                recovery_required: true,
                ..SharedNamespaceState::default()
            }))
        })
        .clone())
}

pub(super) struct OneshotState<T> {
    value: Option<Result<T, RepositoryError>>,
    waker: Option<Waker>,
}

pub(super) struct OneshotReceiver<T> {
    slot: Arc<Mutex<OneshotState<T>>>,
}

impl<T> Future for OneshotReceiver<T> {
    type Output = Result<T, RepositoryError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = match self.slot.lock() {
            Ok(guard) => guard,
            Err(_) => return Poll::Ready(Err(RepositoryError::Unavailable)),
        };
        if let Some(value) = guard.value.take() {
            Poll::Ready(value)
        } else {
            guard.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl<T> Drop for OneshotReceiver<T> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slot.lock() {
            guard.waker = None;
        }
    }
}

pub(super) fn oneshot_pair<T>() -> (Arc<Mutex<OneshotState<T>>>, OneshotReceiver<T>) {
    let slot = Arc::new(Mutex::new(OneshotState {
        value: None,
        waker: None,
    }));
    let receiver = OneshotReceiver {
        slot: Arc::clone(&slot),
    };
    (slot, receiver)
}

pub(super) fn resolve_oneshot<T>(
    slot: &Arc<Mutex<OneshotState<T>>>,
    value: Result<T, RepositoryError>,
) {
    let waker = if let Ok(mut guard) = slot.lock() {
        if guard.value.is_none() {
            guard.value = Some(value);
        }
        guard.waker.take()
    } else {
        None
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

pub(super) struct NamespaceActivity {
    pub(super) state: Arc<Mutex<SharedNamespaceState>>,
    pub(super) completed: bool,
}

impl SharedNamespaceState {
    pub(super) fn ensure_idle(&self) -> Result<(), RepositoryError> {
        if self.writer_held || self.open_object_writer || self.flushing {
            return Err(RepositoryError::Busy);
        }
        Ok(())
    }
}

impl NamespaceActivity {
    pub(super) fn begin_reload(
        state: &Arc<Mutex<SharedNamespaceState>>,
    ) -> Result<Self, RepositoryError> {
        let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        guard.ensure_idle()?;
        guard.ensure_not_closing()?;
        // Prevent access while the in-memory view is being replaced.
        guard.recovery_required = true;
        guard.flushing = true;
        Ok(Self {
            state: Arc::clone(state),
            completed: false,
        })
    }

    pub(super) fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for NamespaceActivity {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            let failures = if !self.completed {
                // Neither a failed batch nor writes derived from its tentative
                // state may be replayed. Reopening reloads the durable view.
                guard.invalidate_working_view()
            } else {
                BTreeMap::new()
            };
            guard.flushing = false;
            let waiters = std::mem::take(&mut guard.flush_waiters);
            drop(guard);
            for waker in waiters.into_values().chain(failures.into_values()) {
                waker.wake();
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum WaitKind {
    Flush,
    Failure,
}

pub(super) struct NamespaceWaiter {
    pub(super) state: Arc<Mutex<SharedNamespaceState>>,
    id: Option<u64>,
    kind: WaitKind,
}

impl NamespaceWaiter {
    pub(super) fn new(state: &Arc<Mutex<SharedNamespaceState>>, kind: WaitKind) -> Self {
        Self {
            state: Arc::clone(state),
            id: None,
            kind,
        }
    }

    pub(super) fn register(
        &mut self,
        guard: &mut SharedNamespaceState,
        waker: &Waker,
    ) -> Result<(), RepositoryError> {
        let id = match self.id {
            Some(id) => id,
            None => {
                let id = guard.next_waiter;
                guard.next_waiter = id.checked_add(1).ok_or(RepositoryError::CounterExhausted)?;
                self.id = Some(id);
                id
            }
        };
        match self.kind {
            WaitKind::Flush => &mut guard.flush_waiters,
            WaitKind::Failure => &mut guard.failure_waiters,
        }
        .insert(id, waker.clone());
        Ok(())
    }

    pub(super) fn clear(&mut self, guard: &mut SharedNamespaceState) {
        if let Some(id) = self.id.take() {
            match self.kind {
                WaitKind::Flush => &mut guard.flush_waiters,
                WaitKind::Failure => &mut guard.failure_waiters,
            }
            .remove(&id);
        }
    }
}

impl Drop for NamespaceWaiter {
    fn drop(&mut self) {
        let state = Arc::clone(&self.state);
        if let Ok(mut guard) = state.lock() {
            self.clear(&mut guard);
        }
    }
}
