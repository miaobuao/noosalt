use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::local::{
    EncryptedLocalRecordV1, LocalBootstrapCompletionV1, LocalBootstrapIntentV1,
    LocalInstallationV1, RecordRevision,
};
use protocol_types::{LocalBootstrapPlanId, LocalRecordId, LocalStoreId, ObjectId};
use replica_kernel::repository::{
    BootstrapSnapshot, InstallationDatabaseState, InstallationRepository, ObjectRepository,
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use web_sys::{
    Event, IdbDatabase, IdbFactory, IdbObjectStore, IdbOpenDbRequest, IdbRequest, IdbTransaction,
    IdbTransactionMode,
};

const STORE_META: &str = "meta";
const STORE_RECORDS: &str = "records";
const STORE_OBJECTS: &str = "objects";
const ALL_STORES: [&str; 3] = [STORE_META, STORE_RECORDS, STORE_OBJECTS];
const MAX_OBJECT_CACHE_BYTES: usize = 64 * 1024 * 1024;
const WRITER_LOCK_PREFIX: &str = "noosalt-writer-v1:";
const REGISTRY_DB_PREFIX: &str = "noosalt-accounts-v1:";
const REGISTRY_LOCK_PREFIX: &str = "noosalt-accounts-lock-v1:";
const REGISTRY_STORE: &str = "registry";
const REGISTRY_KEY: &str = "accounts-v1";

const META_INSTALLATION: &str = "installation";
const META_BOOTSTRAP_INTENT: &str = "bootstrap.intent";
const META_BOOTSTRAP_PLAN: &str = "bootstrap.plan";
const META_BOOTSTRAP_COMPLETE: &str = "bootstrap.complete";
const META_DB_PREPARED: &str = "db_prepared";
const META_OBJECT_STORE_ID: &str = "object_store_id";

#[derive(Clone, Debug)]
enum WebMutation {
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
struct SharedNamespaceState {
    // Captured from the same transaction that hydrates the mounted view.
    initialization_schema_known: bool,
    meta: BTreeMap<String, Vec<u8>>,
    records: BTreeMap<String, (RecordRevision, EncryptedLocalRecordV1)>,
    object_ids: BTreeSet<String>,
    object_cache: BTreeMap<String, Vec<u8>>,
    lru_seq: BTreeMap<u64, String>,
    key_seq: BTreeMap<String, u64>,
    next_seq: u64,
    object_cache_bytes: usize,
    pinned_objects: BTreeSet<String>,
    unflushed_objects: BTreeSet<String>,
    cache_misses: BTreeSet<ObjectId>,
    pending: VecDeque<WebMutation>,
    flush_waiters: BTreeMap<u64, Waker>,
    failure_waiters: BTreeMap<u64, Waker>,
    next_waiter: u64,
    recovery_required: bool,
    failure_generation: u64,
    startup_commit: Option<StartupCommitState>,
    closing: bool,
    release_failed: bool,
    owner: Option<u64>,
    lock_acquired: bool,
    active_operations: usize,
    flushing: bool,
    background_flush_scheduled: Option<u64>,
    writer_held: bool,
    open_object_writer: bool,
}

impl SharedNamespaceState {
    fn ensure_usable(&self) -> Result<(), RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }

    fn ensure_not_closing(&self) -> Result<(), RepositoryError> {
        if self.release_failed {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if self.closing {
            return Err(RepositoryError::Busy);
        }
        Ok(())
    }

    fn queue(&mut self, mutation: WebMutation) {
        self.pending.push_back(mutation);
    }

    fn startup_commit_blocked(&self) -> bool {
        self.startup_commit.is_some_and(|gate| gate.blocked)
    }

    fn invalidate_working_view(&mut self) -> BTreeMap<u64, Waker> {
        self.recovery_required = true;
        self.failure_generation = self.failure_generation.wrapping_add(1);
        self.startup_commit = None;
        self.pending.clear();
        self.cache_clear();
        std::mem::take(&mut self.failure_waiters)
    }

    fn cache_touch(&mut self, key: &str) {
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

    fn cache_insert_with_budget(&mut self, key: String, bytes: Vec<u8>, budget: usize) {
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

    fn cache_insert(&mut self, key: String, bytes: Vec<u8>) {
        self.cache_insert_with_budget(key, bytes, MAX_OBJECT_CACHE_BYTES);
    }

    fn evict_to_budget(&mut self, budget: usize) {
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

    fn cache_remove(&mut self, key: &str) {
        if let Some(removed) = self.object_cache.remove(key) {
            self.object_cache_bytes = self.object_cache_bytes.saturating_sub(removed.len());
        }
        if let Some(seq) = self.key_seq.remove(key) {
            self.lru_seq.remove(&seq);
        }
        self.pinned_objects.remove(key);
        self.unflushed_objects.remove(key);
    }

    fn cache_clear(&mut self) {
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
static NEXT_NAMESPACE_OWNER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static IDB_HANDLES: RefCell<BTreeMap<String, IdbDatabase>> = const { RefCell::new(BTreeMap::new()) };
    static NAMESPACE_LOCKS: RefCell<BTreeMap<String, OwnedNamespaceLock>> = const { RefCell::new(BTreeMap::new()) };
}

fn namespaces_map() -> &'static Mutex<BTreeMap<String, Arc<Mutex<SharedNamespaceState>>>> {
    NAMESPACES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn shared_state(namespace: &str) -> Result<Arc<Mutex<SharedNamespaceState>>, RepositoryError> {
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

fn db_name(namespace: &str) -> String {
    format!("noosalt-v1:{namespace}")
}

fn navigator_locks() -> Result<Object, RepositoryError> {
    let global = js_sys::global();
    let navigator = Reflect::get(&global, &JsValue::from_str("navigator"))
        .map_err(|_| RepositoryError::Unavailable)?;
    if navigator.is_null() || navigator.is_undefined() {
        return Err(RepositoryError::Unavailable);
    }
    let locks = Reflect::get(&navigator, &JsValue::from_str("locks"))
        .map_err(|_| RepositoryError::Unavailable)?;
    if locks.is_null() || locks.is_undefined() {
        return Err(RepositoryError::Unavailable);
    }
    locks
        .dyn_into::<Object>()
        .map_err(|_| RepositoryError::Unavailable)
}

struct OwnedNamespaceLock {
    owner: u64,
    lock: NamespaceLock,
}

struct NamespaceLock {
    releaser: Option<Function>,
    request: Promise,
    // The request can reject after acquisition, while release is awaited.
    _on_reject: Option<Closure<dyn FnMut(JsValue)>>,
}

impl NamespaceLock {
    fn request_release(&mut self) -> Result<(), RepositoryError> {
        if let Some(releaser) = self.releaser.take() {
            releaser
                .call0(&JsValue::UNDEFINED)
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        Ok(())
    }

    async fn release(mut self) -> Result<(), RepositoryError> {
        self.request_release()?;
        // The outer promise settles after the browser actually releases the lock.
        wasm_bindgen_futures::JsFuture::from(self.request.clone())
            .await
            .map(|_| ())
            .map_err(|_| RepositoryError::OutcomeUnknown)
    }
}

impl Drop for NamespaceLock {
    fn drop(&mut self) {
        let _ = self.request_release();
    }
}

async fn request_exclusive_lock(
    lock_name: &str,
    if_available: bool,
) -> Result<NamespaceLock, RepositoryError> {
    let locks = navigator_locks()?;
    let request_fn = Reflect::get(&locks, &JsValue::from_str("request"))
        .map_err(|_| RepositoryError::Unavailable)?
        .dyn_into::<Function>()
        .map_err(|_| RepositoryError::Unavailable)?;
    let options = Object::new();
    Reflect::set(
        &options,
        &JsValue::from_str("mode"),
        &JsValue::from_str("exclusive"),
    )
    .map_err(|_| RepositoryError::Unavailable)?;
    if if_available {
        Reflect::set(
            &options,
            &JsValue::from_str("ifAvailable"),
            &JsValue::from_bool(true),
        )
        .map_err(|_| RepositoryError::Unavailable)?;
    }

    let (slot, fut) = oneshot_pair::<Function>();
    let cb_slot = Arc::clone(&slot);
    let callback = Closure::once(move |lock: JsValue| -> Promise {
        if lock.is_null() || lock.is_undefined() {
            resolve_oneshot(&cb_slot, Err(RepositoryError::Busy));
            return Promise::resolve(&JsValue::UNDEFINED);
        }
        Promise::new(&mut |resolve: Function, _reject: Function| {
            resolve_oneshot(&cb_slot, Ok(resolve));
        })
    });
    let lock_promise: Promise = request_fn
        .call3(
            &locks,
            &JsValue::from_str(lock_name),
            &options,
            callback.as_ref().unchecked_ref(),
        )
        .map_err(|_| RepositoryError::Unavailable)?
        .dyn_into::<Promise>()
        .map_err(|_| RepositoryError::Unavailable)?;
    let rej_slot = Arc::clone(&slot);
    let on_reject = Closure::once(move |_err: JsValue| {
        resolve_oneshot(&rej_slot, Err(RepositoryError::Unavailable));
    });
    let _ = lock_promise.catch(&on_reject);

    let releaser = match fut.await {
        Ok(releaser) => releaser,
        Err(error) => {
            // Even the unavailable callback precedes settlement of the outer
            // promise. Keep its callbacks alive until that promise finishes.
            if wasm_bindgen_futures::JsFuture::from(lock_promise.clone())
                .await
                .is_err()
            {
                return Err(RepositoryError::Unavailable);
            }
            return Err(error);
        }
    };
    Ok(NamespaceLock {
        releaser: Some(releaser),
        request: lock_promise,
        _on_reject: Some(on_reject),
    })
}

async fn request_exclusive_lock_if_available(
    lock_name: &str,
) -> Result<NamespaceLock, RepositoryError> {
    request_exclusive_lock(lock_name, true).await
}

fn ensure_namespace_lock(namespace: &str) -> Result<(), RepositoryError> {
    if NAMESPACE_LOCKS.with(|map| map.borrow().contains_key(namespace)) {
        Ok(())
    } else {
        Err(RepositoryError::Unavailable)
    }
}

fn ensure_owned_namespace_lock(namespace: &str, owner: u64) -> Result<(), RepositoryError> {
    if NAMESPACE_LOCKS.with(|map| {
        map.borrow()
            .get(namespace)
            .is_some_and(|held| held.owner == owner)
    }) {
        Ok(())
    } else {
        Err(RepositoryError::OutcomeUnknown)
    }
}

/// The only owner of a Web namespace. The browser handle remains thread-local;
/// this capability is pure Rust so it can be kept in the node registry.
/// Dropping it never flushes drafts: it starts the same cleanup as `release`.
#[must_use]
pub struct NamespaceLease {
    namespace: String,
    owner: u64,
    armed: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct StartupCommitState {
    generation: NamespaceGeneration,
    blocked: bool,
}

/// A startup-only publication barrier for this lease and mount generation.
/// Dropping it before the explicit repository flush succeeds invalidates the
/// working view; it never publishes drafts on behalf of a cancelled caller.
#[must_use]
pub struct StartupCommitGate {
    namespace: String,
    state: Arc<Mutex<SharedNamespaceState>>,
    generation: NamespaceGeneration,
    armed: bool,
}

/// Preserve the preparation error even if releasing its lock also failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceOpenError {
    pub cause: RepositoryError,
    pub cleanup: Option<RepositoryError>,
}

impl NamespaceOpenError {
    pub fn status(self) -> RepositoryError {
        if self.cleanup.is_some() {
            RepositoryError::OutcomeUnknown
        } else {
            self.cause
        }
    }
}

impl From<RepositoryError> for NamespaceOpenError {
    fn from(cause: RepositoryError) -> Self {
        Self {
            cause,
            cleanup: None,
        }
    }
}

impl fmt::Display for NamespaceOpenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.cause)?;
        if let Some(cleanup) = self.cleanup {
            write!(formatter, "; release storage lock: {cleanup}")?;
        }
        Ok(())
    }
}

impl std::error::Error for NamespaceOpenError {}

/// A non-owning capability for starting cancellable callers' lower-level work.
/// It cannot release a namespace and becomes invalid when its owner is gone.
#[derive(Clone)]
pub struct NamespaceAccess {
    namespace: String,
    owner: u64,
    allow_closing: bool,
}

fn check_owner(
    guard: &SharedNamespaceState,
    owner: u64,
    allow_closing: bool,
) -> Result<(), RepositoryError> {
    if guard.owner != Some(owner) || guard.release_failed {
        return Err(RepositoryError::OutcomeUnknown);
    }
    if guard.closing && !allow_closing {
        return Err(RepositoryError::Busy);
    }
    Ok(())
}

struct NamespaceOperation {
    state: Arc<Mutex<SharedNamespaceState>>,
    owner: u64,
}

impl NamespaceOperation {
    fn begin(access: &NamespaceAccess) -> Result<Self, RepositoryError> {
        let state = shared_state(&access.namespace)?;
        {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            check_owner(&guard, access.owner, access.allow_closing)?;
            guard.ensure_usable()?;
            ensure_owned_namespace_lock(&access.namespace, access.owner)?;
            guard.active_operations = guard
                .active_operations
                .checked_add(1)
                .ok_or(RepositoryError::CounterExhausted)?;
        }
        Ok(Self {
            state,
            owner: access.owner,
        })
    }
}

impl Drop for NamespaceOperation {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock()
            && guard.owner == Some(self.owner)
        {
            guard.active_operations -= 1;
            let waiters = std::mem::take(&mut guard.flush_waiters);
            drop(guard);
            for waker in waiters.into_values() {
                waker.wake();
            }
        }
    }
}

fn current_namespace_access(namespace: &str) -> Result<NamespaceAccess, RepositoryError> {
    let state = shared_state(namespace)?;
    let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    guard.ensure_not_closing()?;
    guard.ensure_usable()?;
    let owner = guard.owner.ok_or(RepositoryError::OutcomeUnknown)?;
    ensure_owned_namespace_lock(namespace, owner)?;
    Ok(NamespaceAccess {
        namespace: namespace.to_owned(),
        owner,
        allow_closing: false,
    })
}

impl NamespaceAccess {
    pub fn check(&self) -> Result<(), RepositoryError> {
        let state = shared_state(&self.namespace)?;
        let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        check_owner(&guard, self.owner, self.allow_closing)?;
        guard.ensure_usable()?;
        ensure_owned_namespace_lock(&self.namespace, self.owner)
    }

    /// Once started, an operation is allowed to finish even if its caller is
    /// cancelled. Cleanup waits for it before releasing the browser lock.
    pub async fn run<T: 'static>(
        &self,
        operation: impl Future<Output = T> + 'static,
    ) -> Result<T, RepositoryError> {
        let active = NamespaceOperation::begin(self)?;
        let access = self.clone();
        let (slot, result) = oneshot_pair();
        wasm_bindgen_futures::spawn_local(async move {
            // Do not start a queued operation after its owner began cleanup.
            let allowed = active
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)
                .and_then(|guard| {
                    check_owner(&guard, access.owner, access.allow_closing)?;
                    guard.ensure_usable()?;
                    ensure_owned_namespace_lock(&access.namespace, access.owner)
                });
            let output = match allowed {
                Ok(()) => Ok(operation.await),
                Err(error) => Err(error),
            };
            drop(active);
            resolve_oneshot(&slot, output);
        });
        result.await
    }
}

impl NamespaceLease {
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Block publication before drafting any store-key-dependent startup
    /// writes. The access used for key-host work must belong to this lease.
    /// A batch drained before this call may still finish; it cannot contain
    /// writes first drafted after the gate was installed. Call only before a
    /// runtime is registered for this lease.
    pub fn begin_startup_commit(
        &self,
        access: &NamespaceAccess,
    ) -> Result<StartupCommitGate, RepositoryError> {
        if !self.armed
            || access.namespace != self.namespace
            || access.owner != self.owner
            || access.allow_closing
        {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let state = shared_state(&self.namespace)?;
        let (generation, waiters) = {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            check_owner(&guard, self.owner, false)?;
            guard.ensure_usable()?;
            ensure_owned_namespace_lock(&self.namespace, self.owner)?;
            if guard.startup_commit.is_some() || guard.active_operations != 0 {
                return Err(RepositoryError::Busy);
            }
            let generation = NamespaceGeneration {
                owner: self.owner,
                failure_generation: guard.failure_generation,
            };
            guard.startup_commit = Some(StartupCommitState {
                generation,
                blocked: true,
            });
            (generation, std::mem::take(&mut guard.flush_waiters))
        };
        for waker in waiters.into_values() {
            waker.wake();
        }
        Ok(StartupCommitGate {
            namespace: self.namespace.clone(),
            state,
            generation,
            armed: true,
        })
    }

    pub fn access(&self) -> NamespaceAccess {
        NamespaceAccess {
            namespace: self.namespace.clone(),
            owner: self.owner,
            allow_closing: false,
        }
    }

    /// Reserve shutdown synchronously. Only the returned capability may start
    /// the owner's final flush while other callers are being stopped.
    pub fn begin_close(&self) -> Result<NamespaceAccess, RepositoryError> {
        let state = shared_state(&self.namespace)?;
        let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        check_owner(&guard, self.owner, false)?;
        guard.closing = true;
        Ok(NamespaceAccess {
            namespace: self.namespace.clone(),
            owner: self.owner,
            allow_closing: true,
        })
    }

    /// Wait for work already started by this owner, including transactions.
    pub async fn wait_for_operations(&self) -> Result<(), RepositoryError> {
        let state = shared_state(&self.namespace)?;
        wait_for_owner_idle(&state, self.owner).await
    }

    /// Invalidate the mount and wait until the browser confirms release.
    /// Cancellation of this future does not cancel the cleanup it started.
    pub async fn release(mut self) -> Result<(), RepositoryError> {
        self.start_cleanup()?.await
    }

    fn start_cleanup(&mut self) -> Result<OneshotReceiver<()>, RepositoryError> {
        self.armed = false;
        let state = shared_state(&self.namespace).map_err(|_| RepositoryError::OutcomeUnknown)?;
        {
            let mut guard = state.lock().map_err(|_| RepositoryError::OutcomeUnknown)?;
            check_owner(&guard, self.owner, true)?;
            guard.closing = true;
            let failures = guard.invalidate_working_view();
            let waiters = std::mem::take(&mut guard.flush_waiters);
            drop(guard);
            for waker in waiters.into_values().chain(failures.into_values()) {
                waker.wake();
            }
        }
        let namespace = self.namespace.clone();
        let owner = self.owner;
        let (slot, result) = oneshot_pair();
        wasm_bindgen_futures::spawn_local(async move {
            let outcome = release_owned_namespace(&namespace, owner, &state).await;
            resolve_oneshot(&slot, outcome);
        });
        Ok(result)
    }
}

impl Drop for NamespaceLease {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.start_cleanup();
        }
    }
}

impl StartupCommitGate {
    /// Allow repository publication only after this owner observed the
    /// dependent key-host operation's successful durable terminal state.
    pub fn allow_publication(&mut self) -> Result<(), RepositoryError> {
        let waiters = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            check_owner(&guard, self.generation.owner, false)?;
            check_generation(&self.namespace, self.generation, &guard)?;
            if guard.startup_commit
                != Some(StartupCommitState {
                    generation: self.generation,
                    blocked: true,
                })
            {
                return Err(RepositoryError::OutcomeUnknown);
            }
            if guard.active_operations != 0 {
                return Err(RepositoryError::Busy);
            }
            guard.startup_commit = Some(StartupCommitState {
                generation: self.generation,
                blocked: false,
            });
            std::mem::take(&mut guard.flush_waiters)
        };
        for waker in waiters.into_values() {
            waker.wake();
        }
        Ok(())
    }

    /// Disarm only after the caller's explicit repository flush has settled.
    pub fn complete(mut self) -> Result<(), RepositoryError> {
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            check_owner(&guard, self.generation.owner, false)?;
            check_generation(&self.namespace, self.generation, &guard)?;
            if guard.startup_commit
                != Some(StartupCommitState {
                    generation: self.generation,
                    blocked: false,
                })
            {
                return Err(RepositoryError::OutcomeUnknown);
            }
            if guard.flushing || !guard.pending.is_empty() || guard.active_operations != 0 {
                return Err(RepositoryError::Busy);
            }
            guard.startup_commit = None;
        }
        self.armed = false;
        Ok(())
    }
}

impl Drop for StartupCommitGate {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut guard) = self.state.lock()
            && guard.owner == Some(self.generation.owner)
            && guard.failure_generation == self.generation.failure_generation
            && guard
                .startup_commit
                .is_some_and(|gate| gate.generation == self.generation)
        {
            let failures = guard.invalidate_working_view();
            let waiters = std::mem::take(&mut guard.flush_waiters);
            drop(guard);
            for waker in waiters.into_values().chain(failures.into_values()) {
                waker.wake();
            }
        }
    }
}

async fn release_owned_namespace(
    namespace: &str,
    owner: u64,
    state: &Arc<Mutex<SharedNamespaceState>>,
) -> Result<(), RepositoryError> {
    // If we cannot establish that every operation ended, retain the lock.
    if wait_for_owner_idle(state, owner).await.is_err() {
        if let Ok(mut guard) = state.lock()
            && guard.owner == Some(owner)
        {
            guard.release_failed = true;
            guard.closing = true;
            let waiters = std::mem::take(&mut guard.flush_waiters);
            drop(guard);
            for waker in waiters.into_values() {
                waker.wake();
            }
        }
        return Err(RepositoryError::OutcomeUnknown);
    }
    let lock_acquired = state
        .lock()
        .map_err(|_| RepositoryError::OutcomeUnknown)?
        .lock_acquired;
    let lock = NAMESPACE_LOCKS.with(|map| {
        let mut map = map.borrow_mut();
        match map.get(namespace) {
            Some(held) if held.owner != owner => Err(RepositoryError::OutcomeUnknown),
            Some(_) => Ok(map.remove(namespace).map(|held| held.lock)),
            None if lock_acquired => Err(RepositoryError::OutcomeUnknown),
            None => Ok(None),
        }
    });
    let result = match lock {
        Ok(Some(lock)) => lock.release().await,
        Ok(None) => Ok(()),
        Err(error) => Err(error),
    };
    let mut guard = state.lock().map_err(|_| RepositoryError::OutcomeUnknown)?;
    if guard.owner != Some(owner) {
        return Err(RepositoryError::OutcomeUnknown);
    }
    // A late operation must not revive this mount. A rejected release promise
    // permanently fails closed, even though the JS handle is no longer here.
    guard.recovery_required = true;
    guard.pending.clear();
    guard.cache_clear();
    guard.release_failed = result.is_err();
    guard.closing = guard.release_failed;
    if result.is_ok() {
        guard.owner = None;
        guard.lock_acquired = false;
    }
    let waiters = std::mem::take(&mut guard.flush_waiters);
    drop(guard);
    for waker in waiters.into_values() {
        waker.wake();
    }
    result
}

fn indexed_db_factory() -> Result<IdbFactory, RepositoryError> {
    let global = js_sys::global();
    let val = Reflect::get(&global, &JsValue::from_str("indexedDB"))
        .map_err(|_| RepositoryError::Unavailable)?;
    if val.is_null() || val.is_undefined() {
        return Err(RepositoryError::Unavailable);
    }
    val.dyn_into::<IdbFactory>()
        .map_err(|_| RepositoryError::Unavailable)
}

struct OneshotState<T> {
    value: Option<Result<T, RepositoryError>>,
    waker: Option<Waker>,
}

struct OneshotReceiver<T> {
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

fn oneshot_pair<T>() -> (Arc<Mutex<OneshotState<T>>>, OneshotReceiver<T>) {
    let slot = Arc::new(Mutex::new(OneshotState {
        value: None,
        waker: None,
    }));
    let receiver = OneshotReceiver {
        slot: Arc::clone(&slot),
    };
    (slot, receiver)
}

fn resolve_oneshot<T>(slot: &Arc<Mutex<OneshotState<T>>>, value: Result<T, RepositoryError>) {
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

async fn open_idb_with_stores(
    name: &str,
    stores: &[&'static str],
) -> Result<IdbDatabase, RepositoryError> {
    let factory = indexed_db_factory()?;
    let request: IdbOpenDbRequest = factory
        .open_with_u32(name, 1)
        .map_err(|_| RepositoryError::Unavailable)?;

    let req_upgrade = request.clone();
    let stores_owned: Vec<&'static str> = stores.to_vec();
    let on_upgrade = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if let Ok(res) = req_upgrade.result()
            && let Ok(db) = res.dyn_into::<IdbDatabase>()
        {
            let existing = db.object_store_names();
            for store_name in &stores_owned {
                if !existing.contains(store_name) {
                    let _ = db.create_object_store(store_name);
                }
            }
        }
    });
    request.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));

    let (slot, fut) = oneshot_pair::<IdbDatabase>();
    let req_ok = request.clone();
    let slot_ok = Arc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let parsed = req_ok
            .result()
            .and_then(|v| v.dyn_into::<IdbDatabase>())
            .map_err(|_| RepositoryError::Unavailable);
        resolve_oneshot(&slot_ok, parsed);
    });
    let slot_err = Arc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        resolve_oneshot(&slot_err, Err(RepositoryError::Unavailable));
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    // A blocked event is not terminal: the open may later upgrade or succeed.
    // Keep the owner and callbacks until success or error instead of returning
    // while an unobserved IndexedDB request is still pending.

    let db = fut.await?;
    request.set_onupgradeneeded(None);
    request.set_onsuccess(None);
    request.set_onerror(None);
    drop(on_upgrade);
    drop(on_success);
    drop(on_error);
    Ok(db)
}

async fn open_idb(namespace: &str) -> Result<IdbDatabase, RepositoryError> {
    if let Some(existing) = IDB_HANDLES.with(|map| map.borrow().get(namespace).cloned()) {
        return Ok(existing);
    }
    let db = open_idb_with_stores(&db_name(namespace), &ALL_STORES).await?;
    IDB_HANDLES.with(|map| {
        map.borrow_mut().insert(namespace.to_owned(), db.clone());
    });
    Ok(db)
}

async fn delete_idb_by_name(name: &str) -> Result<(), RepositoryError> {
    let factory = indexed_db_factory()?;
    let request: IdbOpenDbRequest = factory
        .delete_database(name)
        .map_err(|_| RepositoryError::Unavailable)?;
    let (slot, fut) = oneshot_pair::<()>();
    let slot_ok = Arc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        resolve_oneshot(&slot_ok, Ok(()));
    });
    let slot_err = Arc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        resolve_oneshot(&slot_err, Err(RepositoryError::OutcomeUnknown));
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    let res = fut.await;
    request.set_onsuccess(None);
    request.set_onerror(None);
    drop(on_success);
    drop(on_error);
    res
}

async fn await_request(request: IdbRequest) -> Result<JsValue, RepositoryError> {
    let (slot, fut) = oneshot_pair::<JsValue>();
    let req_ok = request.clone();
    let slot_ok = Arc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let res = req_ok.result().map_err(|_| RepositoryError::Unavailable);
        resolve_oneshot(&slot_ok, res);
    });
    let slot_err = Arc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        resolve_oneshot(&slot_err, Err(RepositoryError::OutcomeUnknown));
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));

    let out = fut.await;
    request.set_onsuccess(None);
    request.set_onerror(None);
    drop(on_success);
    drop(on_error);
    out
}

struct ObservedTransaction {
    tx: IdbTransaction,
    finished: bool,
    _on_complete: Closure<dyn FnMut(Event)>,
    _on_abort: Closure<dyn FnMut(Event)>,
}

impl Drop for ObservedTransaction {
    fn drop(&mut self) {
        self.tx.set_oncomplete(None);
        self.tx.set_onabort(None);
        if !self.finished {
            // A request may have been queued before a later request failed to
            // submit, or the caller may have dropped its future mid-transaction.
            let _ = self.tx.abort();
        }
    }
}

fn observe_transaction(tx: IdbTransaction) -> (ObservedTransaction, OneshotReceiver<()>) {
    let (slot, terminal) = oneshot_pair();
    let slot_ok = Arc::clone(&slot);
    let on_complete = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot_ok, Ok(()));
    });
    let on_abort = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot, Err(RepositoryError::OutcomeUnknown));
    });
    tx.set_oncomplete(Some(on_complete.as_ref().unchecked_ref()));
    tx.set_onabort(Some(on_abort.as_ref().unchecked_ref()));
    (
        ObservedTransaction {
            tx,
            finished: false,
            _on_complete: on_complete,
            _on_abort: on_abort,
        },
        terminal,
    )
}

fn strict_write_transaction_for(
    db: &IdbDatabase,
    stores: &Array,
) -> Result<(IdbTransaction, bool), JsValue> {
    // web-sys gates the options overload behind an unstable build flag.
    let transaction =
        Reflect::get(db, &JsValue::from_str("transaction"))?.dyn_into::<Function>()?;
    let options = Object::new();
    Reflect::set(
        &options,
        &JsValue::from_str("durability"),
        &JsValue::from_str("strict"),
    )?;
    let tx = transaction
        .call3(db, stores, &JsValue::from_str("readwrite"), &options)?
        .dyn_into::<IdbTransaction>()?;
    let strict = Reflect::get(&tx, &JsValue::from_str("durability"))
        .ok()
        .and_then(|value| value.as_string())
        .as_deref()
        == Some("strict");
    Ok((tx, strict))
}

#[derive(Default)]
struct TransactionCancellation {
    cancelled: bool,
    transaction: Option<IdbTransaction>,
}

async fn write_transaction_for(
    db: &IdbDatabase,
    stores: &Array,
    submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
    cancellation: Rc<RefCell<TransactionCancellation>>,
) -> Result<(), RepositoryError> {
    let (tx, strict) =
        strict_write_transaction_for(db, stores).map_err(|_| RepositoryError::OutcomeUnknown)?;
    let (mut transaction, terminal) = observe_transaction(tx);
    let cancelled = {
        let mut control = cancellation.borrow_mut();
        control.transaction = Some(transaction.tx.clone());
        control.cancelled
    };
    let submit_failed = !strict || cancelled || submit(&transaction.tx).is_err();
    if submit_failed {
        // Earlier requests may already have been queued. Abort and keep the
        // transaction/lease alive until the terminal abort or completion event.
        let _ = transaction.tx.abort();
    }
    // A request error bubbles before the transaction reaches its terminal state.
    let result = terminal.await;
    cancellation.borrow_mut().transaction = None;
    transaction.finished = true;
    if submit_failed {
        Err(RepositoryError::OutcomeUnknown)
    } else {
        result
    }
}

async fn write_transaction(
    db: &IdbDatabase,
    submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
    cancellation: Rc<RefCell<TransactionCancellation>>,
) -> Result<(), RepositoryError> {
    write_transaction_for(db, &store_names_array(), submit, cancellation).await
}

fn read_uint8_vec(val: &JsValue) -> Result<Vec<u8>, RepositoryError> {
    if let Ok(arr) = val.clone().dyn_into::<Uint8Array>() {
        return Ok(arr.to_vec());
    }
    if let Ok(js_arr) = val.clone().dyn_into::<Array>() {
        let mut out = Vec::with_capacity(js_arr.length() as usize);
        for item in js_arr.iter() {
            let byte = item.as_f64().ok_or(RepositoryError::Corrupt)?.round() as u8;
            out.push(byte);
        }
        return Ok(out);
    }
    Err(RepositoryError::Corrupt)
}

async fn read_store_keys(
    tx: &IdbTransaction,
    store_name: &str,
) -> Result<BTreeSet<String>, RepositoryError> {
    let store: IdbObjectStore = tx
        .object_store(store_name)
        .map_err(|_| RepositoryError::Unavailable)?;
    let keys_req = store
        .get_all_keys()
        .map_err(|_| RepositoryError::Unavailable)?;
    let keys_js = await_request(keys_req).await?;
    let keys_arr = Array::from(&keys_js);
    let mut keys = BTreeSet::new();
    for i in 0..keys_arr.length() {
        let key = keys_arr
            .get(i)
            .as_string()
            .ok_or(RepositoryError::Corrupt)?;
        keys.insert(key);
    }
    Ok(keys)
}

async fn read_store_pairs(
    tx: &IdbTransaction,
    store_name: &str,
) -> Result<Vec<(String, Vec<u8>)>, RepositoryError> {
    let store: IdbObjectStore = tx
        .object_store(store_name)
        .map_err(|_| RepositoryError::Unavailable)?;
    let keys_req = store
        .get_all_keys()
        .map_err(|_| RepositoryError::Unavailable)?;
    let vals_req = store.get_all().map_err(|_| RepositoryError::Unavailable)?;
    let keys_js = await_request(keys_req).await?;
    let vals_js = await_request(vals_req).await?;
    let keys_arr = Array::from(&keys_js);
    let vals_arr = Array::from(&vals_js);
    if keys_arr.length() != vals_arr.length() {
        return Err(RepositoryError::Corrupt);
    }
    let mut pairs = Vec::with_capacity(keys_arr.length() as usize);
    for i in 0..keys_arr.length() {
        let key = keys_arr
            .get(i)
            .as_string()
            .ok_or(RepositoryError::Corrupt)?;
        let bytes = read_uint8_vec(&vals_arr.get(i))?;
        pairs.push((key, bytes));
    }
    Ok(pairs)
}

fn store_names_array() -> Array {
    let names = Array::new();
    for s in ALL_STORES {
        names.push(&JsValue::from_str(s));
    }
    names
}

fn encode_stored_record(revision: RecordRevision, value: &EncryptedLocalRecordV1) -> Vec<u8> {
    let canonical = value.to_canonical_bytes();
    let mut out = Vec::with_capacity(8 + canonical.len());
    out.extend_from_slice(&revision.get().to_be_bytes());
    out.extend_from_slice(&canonical);
    out
}

fn decode_stored_record(
    bytes: &[u8],
) -> Result<(RecordRevision, EncryptedLocalRecordV1), RepositoryError> {
    if bytes.len() < 8 {
        return Err(RepositoryError::Corrupt);
    }
    let rev_bytes: [u8; 8] = bytes[..8]
        .try_into()
        .map_err(|_| RepositoryError::Corrupt)?;
    let revision =
        RecordRevision::from_u64(u64::from_be_bytes(rev_bytes)).ok_or(RepositoryError::Corrupt)?;
    let value = EncryptedLocalRecordV1::from_canonical_bytes(&bytes[8..])
        .map_err(|_| RepositoryError::Corrupt)?;
    Ok((revision, value))
}

async fn hydrate_from_idb(
    db: &IdbDatabase,
    state: &Arc<Mutex<SharedNamespaceState>>,
    generation: u64,
) -> Result<(), RepositoryError> {
    let tx = db
        .transaction_with_str_sequence_and_mode(&store_names_array(), IdbTransactionMode::Readonly)
        .map_err(|_| RepositoryError::Unavailable)?;
    let (mut transaction, terminal) = observe_transaction(tx);
    let store_names = db.object_store_names();
    let initialization_schema_known = store_names.length() as usize == ALL_STORES.len()
        && ALL_STORES.iter().all(|name| {
            store_names.contains(name)
                && transaction.tx.object_store(name).is_ok_and(|store| {
                    store.key_path().is_ok_and(|path| path.is_null())
                        && !store.auto_increment()
                        && store.index_names().length() == 0
                })
        });
    let hydrated = async {
        let meta = read_store_pairs(&transaction.tx, STORE_META).await?;
        let records = read_store_pairs(&transaction.tx, STORE_RECORDS).await?;
        let objects = read_store_keys(&transaction.tx, STORE_OBJECTS).await?;
        Ok::<_, RepositoryError>((meta, records, objects))
    }
    .await;
    if hydrated.is_err() {
        let _ = transaction.tx.abort();
    }
    // A successful last request is not yet proof that the read transaction
    // completed. Keep the lease and its old view unpublished until terminal.
    let end = terminal.await;
    transaction.finished = true;
    let (meta_pairs, record_pairs, object_ids) = hydrated?;
    end?;

    let mut records = BTreeMap::new();
    for (k, v) in record_pairs {
        records.insert(k, decode_stored_record(&v)?);
    }
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    // A cancelled owner or reset may have invalidated this read in flight.
    if guard.failure_generation != generation {
        return Err(RepositoryError::OutcomeUnknown);
    }
    guard.ensure_not_closing()?;
    guard.initialization_schema_known = initialization_schema_known;
    guard.meta = meta_pairs.into_iter().collect();
    guard.records = records;
    guard.object_ids = object_ids;
    guard.cache_clear();
    guard.pending.clear();
    guard.recovery_required = false;
    Ok(())
}

/// Reserve one owner before requesting the cross-tab writer lock, then hydrate
/// IndexedDB. The low-level request and hydration outlive a cancelled caller;
/// cancellation only starts cleanup, never the caller's remaining workflow.
pub async fn open_namespace(namespace: &str) -> Result<NamespaceLease, NamespaceOpenError> {
    let state = shared_state(namespace)?;
    let owner = {
        let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        guard.ensure_not_closing()?;
        if guard.owner.is_some() {
            return Err(RepositoryError::Busy.into());
        }
        let owner = NEXT_NAMESPACE_OWNER
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .map_err(|_| RepositoryError::CounterExhausted)?;
        guard.owner = Some(owner);
        guard.lock_acquired = false;
        guard.recovery_required = true;
        guard.active_operations = 1;
        owner
    };
    let lease = NamespaceLease {
        namespace: namespace.to_owned(),
        owner,
        armed: true,
    };
    let active = NamespaceOperation {
        state: Arc::clone(&state),
        owner,
    };
    let name = namespace.to_owned();
    let (slot, result) = oneshot_pair();
    wasm_bindgen_futures::spawn_local(async move {
        let prepared = prepare_namespace(&name, owner, &state).await;
        drop(active);
        resolve_oneshot(&slot, prepared);
    });
    match result.await {
        Ok(()) => Ok(lease),
        Err(cause) => Err(NamespaceOpenError {
            cause,
            cleanup: lease.release().await.err(),
        }),
    }
}

async fn prepare_namespace(
    namespace: &str,
    owner: u64,
    state: &Arc<Mutex<SharedNamespaceState>>,
) -> Result<(), RepositoryError> {
    {
        let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        check_owner(&guard, owner, false)?;
    }
    let lock =
        request_exclusive_lock_if_available(&format!("{WRITER_LOCK_PREFIX}{namespace}")).await?;
    // Install the exact owner's handle before checking cancellation. Cleanup
    // waits for this task and is responsible for confirming its release.
    let previous = NAMESPACE_LOCKS.with(|map| {
        map.borrow_mut()
            .insert(namespace.to_owned(), OwnedNamespaceLock { owner, lock })
    });
    if let Some(previous) = previous {
        // This is an internal invariant violation, not permission to replace a
        // possibly live lock. Preserve the old handle and fail closed.
        let replacement =
            NAMESPACE_LOCKS.with(|map| map.borrow_mut().insert(namespace.to_owned(), previous));
        if let Some(replacement) = replacement {
            replacement.lock.release().await?;
        }
        return Err(RepositoryError::OutcomeUnknown);
    }
    {
        let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        check_owner(&guard, owner, true)?;
        guard.lock_acquired = true;
        check_owner(&guard, owner, false)?;
    }
    // Another tab may have written since the last mount; never replay drafts.
    reload_namespace(namespace, state).await
}

async fn reload_namespace(
    namespace: &str,
    state: &Arc<Mutex<SharedNamespaceState>>,
) -> Result<(), RepositoryError> {
    let generation = state
        .lock()
        .map_err(|_| RepositoryError::Unavailable)?
        .failure_generation;
    let activity = NamespaceActivity::begin_reload(state)?;
    let db = open_idb(namespace).await?;
    hydrate_from_idb(&db, state, generation).await?;
    activity.complete();
    Ok(())
}

/// Lazily fetches missing content-addressed objects from IndexedDB into the
/// bounded LRU cache in a single read-only transaction.
pub async fn prefetch_objects(namespace: &str, ids: &[ObjectId]) -> Result<usize, RepositoryError> {
    let access = current_namespace_access(namespace)?;
    let namespace = namespace.to_owned();
    let ids = ids.to_vec();
    access
        .run(async move { prefetch_owned_objects(&namespace, &ids).await })
        .await?
}

async fn prefetch_owned_objects(
    namespace: &str,
    ids: &[ObjectId],
) -> Result<usize, RepositoryError> {
    let state = shared_state(namespace)?;
    let (missing, generation): (Vec<(ObjectId, String)>, NamespaceGeneration) = {
        let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        guard.ensure_usable()?;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for &id in ids {
            let key = hex::encode(id.as_bytes());
            if guard.object_ids.contains(&key)
                && !guard.object_cache.contains_key(&key)
                && seen.insert(key.clone())
            {
                out.push((id, key));
            }
        }
        (
            out,
            NamespaceGeneration {
                owner: guard.owner.ok_or(RepositoryError::OutcomeUnknown)?,
                failure_generation: guard.failure_generation,
            },
        )
    };
    if missing.is_empty() {
        return Ok(0);
    }

    let db = open_idb(namespace).await?;
    let tx = db
        .transaction_with_str_and_mode(STORE_OBJECTS, IdbTransactionMode::Readonly)
        .map_err(|_| RepositoryError::Unavailable)?;
    let obj_store = tx
        .object_store(STORE_OBJECTS)
        .map_err(|_| RepositoryError::Unavailable)?;
    let mut requests = Vec::with_capacity(missing.len());
    for (id, key) in missing {
        let req = obj_store
            .get(&JsValue::from_str(&key))
            .map_err(|_| RepositoryError::Unavailable)?;
        requests.push((id, key, req));
    }

    let mut fetched = Vec::with_capacity(requests.len());
    for (id, key, req) in requests {
        let val = await_request(req).await?;
        if val.is_null() || val.is_undefined() {
            return Err(RepositoryError::Corrupt);
        }
        let bytes = read_uint8_vec(&val)?;
        if ObjectId::for_stored_object(&bytes) != id {
            return Err(RepositoryError::Corrupt);
        }
        fetched.push((id, key, bytes));
    }

    let count = fetched.len();
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    check_generation(namespace, generation, &guard)?;
    for (id, key, bytes) in fetched {
        guard.cache_misses.remove(&id);
        if guard.object_ids.contains(&key) {
            guard.cache_insert(key, bytes);
        }
    }
    Ok(count)
}

pub fn pin_objects(namespace: &str, ids: &[ObjectId]) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    for id in ids {
        guard.pinned_objects.insert(hex::encode(id.as_bytes()));
    }
    Ok(())
}

pub fn unpin_objects(namespace: &str, ids: &[ObjectId]) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    for id in ids {
        guard.pinned_objects.remove(&hex::encode(id.as_bytes()));
    }
    guard.evict_to_budget(MAX_OBJECT_CACHE_BYTES);
    Ok(())
}

pub fn clear_cache_misses(namespace: &str) {
    if let Ok(state) = shared_state(namespace)
        && let Ok(mut guard) = state.lock()
    {
        guard.cache_misses.clear();
    }
}

pub fn take_cache_misses(namespace: &str) -> Vec<ObjectId> {
    let Ok(state) = shared_state(namespace) else {
        return Vec::new();
    };
    let Ok(mut guard) = state.lock() else {
        return Vec::new();
    };
    std::mem::take(&mut guard.cache_misses)
        .into_iter()
        .collect()
}

struct NamespaceActivity {
    state: Arc<Mutex<SharedNamespaceState>>,
    completed: bool,
}

impl SharedNamespaceState {
    fn ensure_idle(&self) -> Result<(), RepositoryError> {
        if self.writer_held || self.open_object_writer || self.flushing {
            return Err(RepositoryError::Busy);
        }
        Ok(())
    }
}

impl NamespaceActivity {
    fn begin_reload(state: &Arc<Mutex<SharedNamespaceState>>) -> Result<Self, RepositoryError> {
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

    fn complete(mut self) {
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
enum WaitKind {
    Flush,
    Failure,
}

struct NamespaceWaiter {
    state: Arc<Mutex<SharedNamespaceState>>,
    id: Option<u64>,
    kind: WaitKind,
}

impl NamespaceWaiter {
    fn new(state: &Arc<Mutex<SharedNamespaceState>>, kind: WaitKind) -> Self {
        Self {
            state: Arc::clone(state),
            id: None,
            kind,
        }
    }

    fn register(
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

    fn clear(&mut self, guard: &mut SharedNamespaceState) {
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

async fn wait_for_owner_idle(
    state: &Arc<Mutex<SharedNamespaceState>>,
    owner: u64,
) -> Result<(), RepositoryError> {
    let mut waiter = NamespaceWaiter::new(state, WaitKind::Flush);
    poll_fn(|cx| {
        let mut guard = match state.lock() {
            Ok(guard) => guard,
            Err(_) => return Poll::Ready(Err(RepositoryError::Unavailable)),
        };
        if let Err(error) = check_owner(&guard, owner, true) {
            waiter.clear(&mut guard);
            return Poll::Ready(Err(error));
        }
        if guard.active_operations == 0 && !guard.flushing {
            waiter.clear(&mut guard);
            Poll::Ready(Ok(()))
        } else if let Err(error) = waiter.register(&mut guard, cx.waker()) {
            Poll::Ready(Err(error))
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn wait_while_flushing(
    state: &Arc<Mutex<SharedNamespaceState>>,
    generation: u64,
) -> Result<(), RepositoryError> {
    let mut waiter = NamespaceWaiter::new(state, WaitKind::Flush);
    poll_fn(|cx| {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => return Poll::Ready(Err(RepositoryError::Unavailable)),
        };
        if guard.failure_generation != generation {
            waiter.clear(&mut guard);
            Poll::Ready(Err(RepositoryError::OutcomeUnknown))
        } else if guard.startup_commit_blocked() {
            waiter.clear(&mut guard);
            Poll::Ready(Err(RepositoryError::Busy))
        } else if !guard.flushing {
            waiter.clear(&mut guard);
            Poll::Ready(Ok(()))
        } else if let Err(error) = waiter.register(&mut guard, cx.waker()) {
            Poll::Ready(Err(error))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Identifies one usable mount. A failed transaction or release invalidates all
/// previously issued generations, even if the same namespace is reopened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceGeneration {
    owner: u64,
    failure_generation: u64,
}

pub fn namespace_generation(namespace: &str) -> Result<NamespaceGeneration, RepositoryError> {
    let state = shared_state(namespace)?;
    let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    guard.ensure_usable()?;
    guard.ensure_not_closing()?;
    let owner = guard.owner.ok_or(RepositoryError::OutcomeUnknown)?;
    ensure_owned_namespace_lock(namespace, owner)?;
    Ok(NamespaceGeneration {
        owner,
        failure_generation: guard.failure_generation,
    })
}

fn check_generation(
    namespace: &str,
    generation: NamespaceGeneration,
    guard: &SharedNamespaceState,
) -> Result<(), RepositoryError> {
    if guard.owner != Some(generation.owner)
        || guard.failure_generation != generation.failure_generation
        || ensure_owned_namespace_lock(namespace, generation.owner).is_err()
    {
        return Err(RepositoryError::OutcomeUnknown);
    }
    guard.ensure_usable()
}

/// Rejects a failed or replaced mount, including for callers whose data is
/// already cached above the repository and would otherwise perform no IO.
pub fn check_namespace_generation(
    namespace: &str,
    generation: NamespaceGeneration,
) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    check_generation(namespace, generation, &guard)
}

/// Synchronous callers can reject a tentative view rather than wait.
pub fn check_namespace_committed(
    namespace: &str,
    generation: NamespaceGeneration,
) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    check_generation(namespace, generation, &guard)?;
    if guard.startup_commit_blocked() || guard.flushing || !guard.pending.is_empty() {
        return Err(RepositoryError::Busy);
    }
    Ok(())
}

/// A cancellable waiter for a quiescent publication point, not a separately
/// retained snapshot. Use the view synchronously before the browser task yields.
pub struct NamespaceCommitWaiter {
    namespace: String,
    generation: NamespaceGeneration,
    waiter: NamespaceWaiter,
}

impl NamespaceCommitWaiter {
    pub fn new(namespace: &str, generation: NamespaceGeneration) -> Result<Self, RepositoryError> {
        let state = shared_state(namespace)?;
        {
            let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            check_generation(namespace, generation, &guard)?;
        }
        Ok(Self {
            namespace: namespace.to_owned(),
            generation,
            waiter: NamespaceWaiter::new(&state, WaitKind::Flush),
        })
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), RepositoryError>> {
        let state = Arc::clone(&self.waiter.state);
        let mut guard = match state.lock() {
            Ok(guard) => guard,
            Err(_) => return Poll::Ready(Err(RepositoryError::Unavailable)),
        };
        if let Err(error) = check_generation(&self.namespace, self.generation, &guard) {
            self.waiter.clear(&mut guard);
            return Poll::Ready(Err(error));
        }
        if guard.startup_commit_blocked() {
            self.waiter.clear(&mut guard);
            return Poll::Ready(Err(RepositoryError::Busy));
        }
        if !guard.flushing && guard.pending.is_empty() {
            self.waiter.clear(&mut guard);
            return Poll::Ready(Ok(()));
        }
        if let Err(error) = self.waiter.register(&mut guard, cx.waker()) {
            return Poll::Ready(Err(error));
        }
        Poll::Pending
    }
}

/// Waits for a mount to fail or be released. Dropping the future unregisters
/// the waiter, so a stopped runtime does not keep the namespace alive.
pub async fn wait_for_namespace_failure(
    namespace: &str,
    generation: NamespaceGeneration,
) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let mut waiter = NamespaceWaiter::new(&state, WaitKind::Failure);
    poll_fn(|cx| {
        let mut guard = match state.lock() {
            Ok(guard) => guard,
            Err(_) => return Poll::Ready(Err(RepositoryError::Unavailable)),
        };
        if let Err(error) = check_generation(namespace, generation, &guard) {
            waiter.clear(&mut guard);
            return Poll::Ready(Err(error));
        }
        if let Err(error) = waiter.register(&mut guard, cx.waker()) {
            return Poll::Ready(Err(error));
        }
        Poll::Pending
    })
    .await
}

struct TransactionWaitGuard {
    state: Arc<Mutex<SharedNamespaceState>>,
    generation: u64,
    cancellation: Rc<RefCell<TransactionCancellation>>,
    completed: bool,
}

impl Drop for TransactionWaitGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let transaction = {
            let mut control = self.cancellation.borrow_mut();
            control.cancelled = true;
            control.transaction.clone()
        };
        if let Some(transaction) = transaction {
            let _ = transaction.abort();
        }
        if let Ok(mut guard) = self.state.lock()
            && guard.failure_generation == self.generation
        {
            // Cancellation still invalidates the tentative view immediately;
            // the worker only remains to observe the transaction's end.
            let failures = guard.invalidate_working_view();
            let waiters = std::mem::take(&mut guard.flush_waiters);
            drop(guard);
            for waker in waiters.into_values().chain(failures.into_values()) {
                waker.wake();
            }
        }
    }
}

/// Waits for IndexedDB to commit all queued mutations. Synchronous repository
/// operations only update the working view; external acknowledgements require
/// this barrier. On an unknown outcome, close the host and reopen the namespace
/// to read IndexedDB rather than retrying mutations against the working view.
pub async fn flush_namespace(namespace: &str) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let generation = state
        .lock()
        .map_err(|_| RepositoryError::Unavailable)?
        .failure_generation;

    loop {
        let batch_opt: Option<(Vec<WebMutation>, NamespaceActivity)> = {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            if guard.failure_generation != generation {
                return Err(RepositoryError::OutcomeUnknown);
            }
            if guard.startup_commit_blocked() {
                return Err(RepositoryError::Busy);
            }
            if guard.flushing {
                None
            } else {
                guard.ensure_usable()?;
                if guard.pending.is_empty() {
                    return Ok(());
                }
                guard.flushing = true;
                let batch = guard.pending.drain(..).collect();
                Some((
                    batch,
                    NamespaceActivity {
                        state: Arc::clone(&state),
                        completed: false,
                    },
                ))
            }
        };

        let Some((batch, activity)) = batch_opt else {
            wait_while_flushing(&state, generation).await?;
            continue;
        };

        // A cancelled waiter invalidates the view and requests an abort, while
        // the worker retains the transaction until its terminal event.
        let name = namespace.to_owned();
        let batch_state = Arc::clone(&state);
        let cancellation = Rc::new(RefCell::new(TransactionCancellation::default()));
        let mut waiter = TransactionWaitGuard {
            state: Arc::clone(&state),
            generation,
            cancellation: Rc::clone(&cancellation),
            completed: false,
        };
        let (slot, result) = oneshot_pair();
        wasm_bindgen_futures::spawn_local(async move {
            let outcome = flush_batch(
                &name,
                &batch_state,
                generation,
                batch,
                activity,
                cancellation,
            )
            .await;
            resolve_oneshot(&slot, outcome);
        });
        let outcome = result.await;
        waiter.completed = true;
        outcome?;
    }
}

async fn flush_batch(
    namespace: &str,
    state: &Arc<Mutex<SharedNamespaceState>>,
    generation: u64,
    batch: Vec<WebMutation>,
    activity: NamespaceActivity,
    cancellation: Rc<RefCell<TransactionCancellation>>,
) -> Result<(), RepositoryError> {
    {
        let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        if guard.failure_generation != generation {
            return Err(RepositoryError::OutcomeUnknown);
        }
        guard.ensure_usable()?;
    }
    ensure_namespace_lock(namespace).map_err(|_| RepositoryError::OutcomeUnknown)?;
    let db = open_idb(namespace)
        .await
        .map_err(|_| RepositoryError::OutcomeUnknown)?;
    if cancellation.borrow().cancelled {
        return Err(RepositoryError::OutcomeUnknown);
    }
    write_transaction(
        &db,
        |tx| {
            for mutation in &batch {
                match mutation {
                    WebMutation::Put { store, key, value } => {
                        let array = Uint8Array::from(value.as_slice());
                        tx.object_store(store)?
                            .put_with_key(array.as_ref(), &JsValue::from_str(key))?;
                    }
                    WebMutation::Delete { store, key } => {
                        tx.object_store(store)?.delete(&JsValue::from_str(key))?;
                    }
                }
            }
            Ok(())
        },
        cancellation,
    )
    .await?;

    {
        let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        guard.unflushed_objects = guard
            .pending
            .iter()
            .filter_map(|mutation| match mutation {
                WebMutation::Put {
                    store: STORE_OBJECTS,
                    key,
                    ..
                } => Some(key.clone()),
                _ => None,
            })
            .collect();
        guard.evict_to_budget(MAX_OBJECT_CACHE_BYTES);
    }
    activity.complete();
    Ok(())
}

fn schedule_background_flush(namespace: &str) {
    let Ok(state) = shared_state(namespace) else {
        return;
    };
    let generation = {
        let Ok(mut guard) = state.lock() else {
            return;
        };
        let generation = guard.failure_generation;
        if guard.background_flush_scheduled == Some(generation) {
            return;
        }
        guard.background_flush_scheduled = Some(generation);
        generation
    };
    wasm_bindgen_futures::spawn_local(flush_scheduled_background(
        namespace.to_owned(),
        state,
        generation,
    ));
}

async fn flush_scheduled_background(
    namespace: String,
    state: Arc<Mutex<SharedNamespaceState>>,
    generation: u64,
) {
    {
        let Ok(mut guard) = state.lock() else {
            return;
        };
        if guard.background_flush_scheduled != Some(generation) {
            return;
        }
        guard.background_flush_scheduled = None;
        if guard.failure_generation != generation || guard.recovery_required {
            return;
        }
    }
    let _ = flush_namespace(&namespace).await;
}

/// Inspect the hydrated, quiescent view owned by this exact lease. Only a
/// valid transport endpoint key may precede installation creation; any other
/// metadata, record, object, or unknown store layout prevents initialization.
/// This does not inspect the separately stored key host.
pub fn is_empty_for_initialization(access: &NamespaceAccess) -> Result<bool, RepositoryError> {
    let state = shared_state(&access.namespace)?;
    let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    check_owner(&guard, access.owner, false)?;
    guard.ensure_usable()?;
    ensure_owned_namespace_lock(&access.namespace, access.owner)?;
    if guard.flushing
        || !guard.pending.is_empty()
        || guard.active_operations != 0
        || guard.writer_held
        || guard.open_object_writer
    {
        return Err(RepositoryError::Busy);
    }
    if !guard.initialization_schema_known {
        return Err(RepositoryError::Corrupt);
    }
    if !guard.records.is_empty()
        || !guard.object_ids.is_empty()
        || guard.meta.keys().any(|key| key != "endpoint.key")
    {
        return Ok(false);
    }
    if guard
        .meta
        .get("endpoint.key")
        .is_some_and(|bytes| bytes.len() != 32)
    {
        return Err(RepositoryError::Corrupt);
    }
    Ok(true)
}

/// Destructively clears database and object state, retaining only the transport
/// endpoint key. This is not an emptiness check and must not be used by normal
/// initialization. The owner's operation remains live if its caller cancels.
pub async fn reset_blank_namespace(access: &NamespaceAccess) -> Result<(), RepositoryError> {
    access.check()?;
    let state = shared_state(&access.namespace)?;
    let generation = state
        .lock()
        .map_err(|_| RepositoryError::Unavailable)?
        .failure_generation;
    let cancellation = Rc::new(RefCell::new(TransactionCancellation::default()));
    let mut waiter = TransactionWaitGuard {
        state,
        generation,
        cancellation: Rc::clone(&cancellation),
        completed: false,
    };
    let namespace = access.namespace.clone();
    let result = access
        .run(async move { reset_owned_blank_namespace(&namespace, generation, cancellation).await })
        .await;
    waiter.completed = true;
    result?
}

async fn reset_owned_blank_namespace(
    namespace: &str,
    generation: u64,
    cancellation: Rc<RefCell<TransactionCancellation>>,
) -> Result<(), RepositoryError> {
    ensure_namespace_lock(namespace)?;
    let state = shared_state(namespace)?;
    let endpoint_key = {
        let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        guard.ensure_usable()?;
        guard.meta.get("endpoint.key").cloned()
    };
    let activity = NamespaceActivity::begin_reload(&state)?;
    let db = open_idb(namespace).await?;
    if cancellation.borrow().cancelled {
        return Err(RepositoryError::OutcomeUnknown);
    }
    write_transaction(
        &db,
        |tx| {
            for store_name in ALL_STORES {
                tx.object_store(store_name)?.clear()?;
            }
            if let Some(bytes) = endpoint_key {
                let arr = Uint8Array::from(bytes.as_slice());
                tx.object_store(STORE_META)?
                    .put_with_key(arr.as_ref(), &JsValue::from_str("endpoint.key"))?;
            }
            Ok(())
        },
        Rc::clone(&cancellation),
    )
    .await?;
    if cancellation.borrow().cancelled {
        return Err(RepositoryError::OutcomeUnknown);
    }
    hydrate_from_idb(&db, &state, generation).await?;
    activity.complete();
    Ok(())
}

/// Permanently deletes all IndexedDB data for a namespace owned by `lease`,
/// closes its database handle, releases the exclusive Web Lock, and removes the
/// cached namespace state.
pub async fn destroy_namespace(lease: NamespaceLease) -> Result<(), RepositoryError> {
    let namespace = lease.namespace().to_owned();
    let _closing = lease.begin_close()?;
    lease.wait_for_operations().await?;
    let destroy_res = async {
        let db = open_idb(&namespace).await?;
        let cancellation = Rc::new(RefCell::new(TransactionCancellation::default()));
        write_transaction(
            &db,
            |tx| {
                for store_name in ALL_STORES {
                    tx.object_store(store_name)?.clear()?;
                }
                Ok(())
            },
            cancellation,
        )
        .await?;
        db.close();
        IDB_HANDLES.with(|map| {
            map.borrow_mut().remove(&namespace);
        });
        delete_idb_by_name(&db_name(&namespace)).await
    }
    .await;
    let release_res = lease.release().await;
    if destroy_res.is_ok()
        && release_res.is_ok()
        && let Ok(mut guard) = namespaces_map().lock()
    {
        guard.remove(&namespace);
    }
    destroy_res?;
    release_res
}

fn registry_db_name(root: &str) -> String {
    format!("{REGISTRY_DB_PREFIX}{root}")
}

fn registry_lock_name(root: &str) -> String {
    format!("{REGISTRY_LOCK_PREFIX}{root}")
}

fn registry_stores_array() -> Array {
    let names = Array::new();
    names.push(&JsValue::from_str(REGISTRY_STORE));
    names
}

async fn read_registry_bytes(db: &IdbDatabase) -> Result<Option<Vec<u8>>, RepositoryError> {
    let tx = db
        .transaction_with_str_sequence_and_mode(
            &registry_stores_array(),
            IdbTransactionMode::Readonly,
        )
        .map_err(|_| RepositoryError::Unavailable)?;
    let (mut transaction, terminal) = observe_transaction(tx);
    let read_res = async {
        let store = transaction
            .tx
            .object_store(REGISTRY_STORE)
            .map_err(|_| RepositoryError::Unavailable)?;
        let req = store
            .get(&JsValue::from_str(REGISTRY_KEY))
            .map_err(|_| RepositoryError::Unavailable)?;
        let val = await_request(req).await?;
        if val.is_undefined() || val.is_null() {
            Ok(None)
        } else {
            read_uint8_vec(&val).map(Some)
        }
    }
    .await;
    if read_res.is_err() {
        let _ = transaction.tx.abort();
    }
    let end = terminal.await;
    transaction.finished = true;
    let out = read_res?;
    end?;
    Ok(out)
}

#[derive(Debug)]
pub enum WebRegistryUpdateError<E> {
    Storage(RepositoryError),
    Inner(E),
}

pub async fn read_web_registry(root: &str) -> Result<Option<Vec<u8>>, RepositoryError> {
    let lock = request_exclusive_lock(&registry_lock_name(root), false).await?;
    let db_res = open_idb_with_stores(&registry_db_name(root), &[REGISTRY_STORE]).await;
    let read_res = match db_res {
        Ok(db) => {
            let out = read_registry_bytes(&db).await;
            db.close();
            out
        }
        Err(err) => Err(err),
    };
    let release_res = lock.release().await;
    let out = read_res?;
    release_res?;
    Ok(out)
}

pub async fn update_web_registry<T, E, F>(
    root: &str,
    update: F,
) -> Result<T, WebRegistryUpdateError<E>>
where
    F: FnOnce(Option<Vec<u8>>) -> Result<(Option<Vec<u8>>, T), E>,
{
    let lock = request_exclusive_lock(&registry_lock_name(root), false)
        .await
        .map_err(WebRegistryUpdateError::Storage)?;
    let db_res = open_idb_with_stores(&registry_db_name(root), &[REGISTRY_STORE])
        .await
        .map_err(WebRegistryUpdateError::Storage);
    let op_res = match db_res {
        Ok(db) => {
            let outcome = async {
                let current = read_registry_bytes(&db)
                    .await
                    .map_err(WebRegistryUpdateError::Storage)?;
                let (next_bytes, value) = update(current).map_err(WebRegistryUpdateError::Inner)?;
                if let Some(bytes) = next_bytes {
                    let cancellation = Rc::new(RefCell::new(TransactionCancellation::default()));
                    write_transaction_for(
                        &db,
                        &registry_stores_array(),
                        |tx| {
                            let arr = Uint8Array::from(bytes.as_slice());
                            tx.object_store(REGISTRY_STORE)?
                                .put_with_key(arr.as_ref(), &JsValue::from_str(REGISTRY_KEY))?;
                            Ok(())
                        },
                        cancellation,
                    )
                    .await
                    .map_err(WebRegistryUpdateError::Storage)?;
                }
                Ok(value)
            }
            .await;
            db.close();
            outcome
        }
        Err(err) => Err(err),
    };
    let release_res = lock.release().await;
    let value = op_res?;
    release_res.map_err(WebRegistryUpdateError::Storage)?;
    Ok(value)
}

pub fn now_epoch_ms() -> u64 {
    js_sys::Date::now().max(0.0) as u64
}

pub fn get_meta(namespace: &str, key: &str) -> Result<Option<Vec<u8>>, RepositoryError> {
    let state = shared_state(namespace)?;
    let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    guard.ensure_usable()?;
    Ok(guard.meta.get(key).cloned())
}

pub fn put_meta(namespace: &str, key: &str, bytes: &[u8]) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    guard.ensure_usable()?;
    guard.meta.insert(key.to_owned(), bytes.to_vec());
    guard.queue(WebMutation::Put {
        store: STORE_META,
        key: key.to_owned(),
        value: bytes.to_vec(),
    });
    drop(guard);
    schedule_background_flush(namespace);
    Ok(())
}

#[cfg(test)]
pub(crate) async fn clear_cached_state_for_test(namespace: &str) {
    let mut guard = namespaces_map().lock().unwrap();
    if let Some(state) = guard.get(namespace) {
        assert!(state.lock().unwrap().owner.is_none());
    }
    assert!(!NAMESPACE_LOCKS.with(|map| map.borrow().contains_key(namespace)));
    guard.remove(namespace);
    IDB_HANDLES.with(|map| {
        map.borrow_mut().remove(namespace);
    });
}

/// Synchronous IndexedDB-backed installation repository adapter for `wasm32`.
/// Enforces identical state transitions and bootstrap verification as
/// `SqliteInstallationRepository` after asynchronous namespace hydration.
pub struct WebInstallationRepository {
    namespace: String,
    state: Arc<Mutex<SharedNamespaceState>>,
    db_open: bool,
    plan_length: Option<usize>,
    rejected: bool,
}

impl WebInstallationRepository {
    pub fn discover(namespace: impl Into<String>) -> Result<Self, RepositoryError> {
        let namespace = namespace.into();
        let state = shared_state(&namespace)?;
        {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            if guard.writer_held {
                return Err(RepositoryError::Busy);
            }
            if guard.recovery_required {
                return Err(RepositoryError::OutcomeUnknown);
            }
            guard.writer_held = true;
        }
        Ok(Self {
            namespace,
            state,
            db_open: false,
            plan_length: None,
            rejected: false,
        })
    }

    fn read_intent_locked(
        guard: &SharedNamespaceState,
    ) -> Result<Option<LocalBootstrapIntentV1>, RepositoryError> {
        guard.ensure_usable()?;
        let Some(bytes) = guard.meta.get(META_BOOTSTRAP_INTENT) else {
            return Ok(None);
        };
        LocalBootstrapIntentV1::from_canonical_bytes(bytes)
            .map(Some)
            .map_err(|_| RepositoryError::Corrupt)
    }

    fn read_installation_locked(
        guard: &SharedNamespaceState,
    ) -> Result<Option<LocalStoreId>, RepositoryError> {
        guard.ensure_usable()?;
        let Some(bytes) = guard.meta.get(META_INSTALLATION) else {
            return Ok(None);
        };
        LocalInstallationV1::from_canonical_bytes(bytes)
            .map(|v| Some(v.store))
            .map_err(|_| RepositoryError::Corrupt)
    }
}

impl Drop for WebInstallationRepository {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.writer_held = false;
        }
    }
}

impl InstallationRepository for WebInstallationRepository {
    fn database_state(&self) -> InstallationDatabaseState {
        if self.db_open {
            return InstallationDatabaseState::Open;
        }
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return InstallationDatabaseState::Absent,
        };
        if guard.meta.contains_key(META_DB_PREPARED) {
            InstallationDatabaseState::Existing
        } else {
            InstallationDatabaseState::Absent
        }
    }

    fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        Self::read_installation_locked(&guard)
    }

    fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        let intent = Self::read_intent_locked(&guard)?;
        if intent.is_none_or(|i| i.store != store) {
            return Err(RepositoryError::Conflict);
        }
        if let Some(existing) = Self::read_installation_locked(&guard)? {
            return if existing == store {
                Ok(())
            } else {
                Err(
                    if !self.db_open && !guard.meta.contains_key(META_DB_PREPARED) {
                        RepositoryError::Conflict
                    } else {
                        RepositoryError::Corrupt
                    },
                )
            };
        }
        if self.db_open || guard.meta.contains_key(META_DB_PREPARED) {
            return Err(RepositoryError::Corrupt);
        }
        let bytes = LocalInstallationV1 { store }.to_canonical_bytes();
        guard
            .meta
            .insert(META_INSTALLATION.to_owned(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_INSTALLATION.to_owned(),
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn bootstrap_snapshot(
        &mut self,
        expected_plan_length: usize,
    ) -> Result<BootstrapSnapshot, RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        if self
            .plan_length
            .is_some_and(|known| known != expected_plan_length)
        {
            self.rejected = true;
            return Err(RepositoryError::Corrupt);
        }
        self.plan_length = Some(expected_plan_length);

        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        let intent = Self::read_intent_locked(&guard)?;
        let plan = if let Some(bytes) = guard.meta.get(META_BOOTSTRAP_PLAN) {
            if bytes.len() != expected_plan_length {
                drop(guard);
                self.rejected = true;
                return Err(RepositoryError::Corrupt);
            }
            Some(bytes.clone())
        } else {
            None
        };
        let completion = if let Some(bytes) = guard.meta.get(META_BOOTSTRAP_COMPLETE) {
            Some(
                LocalBootstrapCompletionV1::from_canonical_bytes(bytes)
                    .map_err(|_| RepositoryError::Corrupt)?,
            )
        } else {
            None
        };
        if let Some(completion) = completion {
            if intent.is_none_or(|i| i.store != completion.store)
                || plan.as_deref().map(LocalBootstrapPlanId::for_plan) != Some(completion.plan)
            {
                drop(guard);
                self.rejected = true;
                return Err(RepositoryError::Corrupt);
            }
        } else if plan.is_some() && intent.is_none() {
            drop(guard);
            self.rejected = true;
            return Err(RepositoryError::Corrupt);
        }
        Ok(BootstrapSnapshot {
            intent,
            plan,
            completion,
        })
    }

    fn begin_bootstrap(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        if self.database_state() != InstallationDatabaseState::Absent {
            return Err(RepositoryError::Conflict);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if let Some(existing_store) = Self::read_installation_locked(&guard)?
            && (existing_store != store
                || Self::read_intent_locked(&guard)?.is_none_or(|i| i.store != store))
        {
            return Err(RepositoryError::Conflict);
        }
        if let Some(intent) = Self::read_intent_locked(&guard)? {
            return if intent.store == store {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        if guard.meta.contains_key(META_BOOTSTRAP_PLAN)
            || guard.meta.contains_key(META_BOOTSTRAP_COMPLETE)
        {
            return Err(RepositoryError::Conflict);
        }
        let bytes = LocalBootstrapIntentV1 { store }.to_canonical_bytes();
        guard
            .meta
            .insert(META_BOOTSTRAP_INTENT.to_owned(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_BOOTSTRAP_INTENT.to_owned(),
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn save_bootstrap_plan(
        &mut self,
        store: LocalStoreId,
        plan: &[u8],
    ) -> Result<(), RepositoryError> {
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            if Self::read_installation_locked(&guard)? != Some(store) {
                return Err(RepositoryError::Corrupt);
            }
        }
        let snapshot = self.bootstrap_snapshot(plan.len())?;
        if snapshot.intent != Some(LocalBootstrapIntentV1 { store }) {
            return Err(RepositoryError::Conflict);
        }
        if let Some(existing) = snapshot.plan {
            return if existing == plan {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        if self.database_state() != InstallationDatabaseState::Absent {
            return Err(RepositoryError::Conflict);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        guard
            .meta
            .insert(META_BOOTSTRAP_PLAN.to_owned(), plan.to_vec());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_BOOTSTRAP_PLAN.to_owned(),
            value: plan.to_vec(),
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn complete_bootstrap(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
    ) -> Result<(), RepositoryError> {
        let Some(length) = self.plan_length else {
            return Err(RepositoryError::InvalidTransaction);
        };
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            if Self::read_installation_locked(&guard)? != Some(store) {
                return Err(RepositoryError::Corrupt);
            }
        }
        let snapshot = self.bootstrap_snapshot(length)?;
        if snapshot.intent != Some(LocalBootstrapIntentV1 { store })
            || snapshot.plan.as_deref().map(LocalBootstrapPlanId::for_plan) != Some(plan)
        {
            return Err(RepositoryError::Conflict);
        }
        let bytes = LocalBootstrapCompletionV1 { store, plan }.to_canonical_bytes();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if let Some(existing) = guard.meta.get(META_BOOTSTRAP_COMPLETE) {
            return if existing == &bytes {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        guard
            .meta
            .insert(META_BOOTSTRAP_COMPLETE.to_owned(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_BOOTSTRAP_COMPLETE.to_owned(),
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn prepare_database(&mut self) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        if self.database_state() == InstallationDatabaseState::Absent {
            let Some(length) = self.plan_length else {
                return Err(RepositoryError::InvalidTransaction);
            };
            let snapshot = self.bootstrap_snapshot(length)?;
            if snapshot.completion.is_some() {
                return Err(RepositoryError::Corrupt);
            }
            if snapshot.plan.is_none() {
                return Err(RepositoryError::InvalidTransaction);
            }
            let Some(intent) = snapshot.intent else {
                return Err(RepositoryError::Corrupt);
            };
            let guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            if Self::read_installation_locked(&guard)? != Some(intent.store) {
                return Err(RepositoryError::Corrupt);
            }
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if !guard.meta.contains_key(META_DB_PREPARED) {
            let marker = vec![1_u8];
            guard
                .meta
                .insert(META_DB_PREPARED.to_owned(), marker.clone());
            guard.queue(WebMutation::Put {
                store: STORE_META,
                key: META_DB_PREPARED.to_owned(),
                value: marker,
            });
        }
        drop(guard);
        self.db_open = true;
        schedule_background_flush(&self.namespace);
        Ok(())
    }
}

impl Repository for WebInstallationRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        match self.database_state() {
            InstallationDatabaseState::Absent => Err(RepositoryError::OutcomeUnknown),
            InstallationDatabaseState::Existing => self.prepare_database(),
            InstallationDatabaseState::Open => {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| RepositoryError::Unavailable)?;
                if guard.recovery_required {
                    return Err(RepositoryError::OutcomeUnknown);
                }
                Ok(())
            }
        }
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let key_hex = hex::encode(key.as_bytes());
        Ok(guard.records.get(&key_hex).map(|(rev, val)| StoredRecord {
            revision: *rev,
            value: val.clone(),
        }))
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        transaction.validate()?;
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if transaction.require_empty && !guard.records.is_empty() {
            return Err(RepositoryError::Conflict);
        }
        for write in &transaction.writes {
            let key_hex = hex::encode(write.key.as_bytes());
            let current = guard.records.get(&key_hex).map(|(rev, _)| *rev);
            if current != write.expected {
                return Err(RepositoryError::Conflict);
            }
        }
        for write in &transaction.writes {
            let key_hex = hex::encode(write.key.as_bytes());
            let next_rev = write.revision()?;
            let encoded = encode_stored_record(next_rev, &write.value);
            guard
                .records
                .insert(key_hex.clone(), (next_rev, write.value.clone()));
            guard.queue(WebMutation::Put {
                store: STORE_RECORDS,
                key: key_hex,
                value: encoded,
            });
        }
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }
}

/// Synchronous IndexedDB-backed content-addressed encrypted object store for `wasm32`.
pub struct WebObjectRepository {
    namespace: String,
    store: LocalStoreId,
    state: Arc<Mutex<SharedNamespaceState>>,
}

impl WebObjectRepository {
    pub fn create(
        namespace: impl Into<String>,
        store: LocalStoreId,
    ) -> Result<Self, RepositoryError> {
        let namespace = namespace.into();
        let state = shared_state(&namespace)?;
        {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            if guard.open_object_writer {
                return Err(RepositoryError::Busy);
            }
            if guard.recovery_required {
                return Err(RepositoryError::OutcomeUnknown);
            }
            if guard.meta.contains_key(META_OBJECT_STORE_ID) {
                return Err(RepositoryError::Conflict);
            }
            let bytes = store.as_bytes().to_vec();
            guard
                .meta
                .insert(META_OBJECT_STORE_ID.to_owned(), bytes.clone());
            guard.queue(WebMutation::Put {
                store: STORE_META,
                key: META_OBJECT_STORE_ID.to_owned(),
                value: bytes,
            });
            guard.open_object_writer = true;
        }
        schedule_background_flush(&namespace);
        Ok(Self {
            namespace,
            store,
            state,
        })
    }

    pub fn open(namespace: impl Into<String>) -> Result<Self, RepositoryError> {
        let namespace = namespace.into();
        let state = shared_state(&namespace)?;
        let store = {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            if guard.open_object_writer {
                return Err(RepositoryError::Busy);
            }
            if guard.recovery_required {
                return Err(RepositoryError::OutcomeUnknown);
            }
            let raw = guard
                .meta
                .get(META_OBJECT_STORE_ID)
                .ok_or(RepositoryError::Corrupt)?;
            let arr: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| RepositoryError::Corrupt)?;
            guard.open_object_writer = true;
            LocalStoreId::from_bytes(arr)
        };
        Ok(Self {
            namespace,
            store,
            state,
        })
    }

    pub fn exists_in_namespace(namespace: &str) -> bool {
        shared_state(namespace)
            .ok()
            .and_then(|s| {
                s.lock()
                    .ok()
                    .map(|g| g.meta.contains_key(META_OBJECT_STORE_ID))
            })
            .unwrap_or(false)
    }
}

impl Drop for WebObjectRepository {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.open_object_writer = false;
        }
    }
}

impl ObjectRepository for WebObjectRepository {
    fn store_id(&self) -> LocalStoreId {
        self.store
    }

    fn recover(&mut self) -> Result<(), RepositoryError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let id_hex = hex::encode(id.as_bytes());
        if !guard.object_ids.contains(&id_hex) {
            return Ok(None);
        }
        let Some(bytes) = guard.object_cache.get(&id_hex).cloned() else {
            guard.cache_misses.insert(id);
            return Err(RepositoryError::Unavailable);
        };
        guard.cache_touch(&id_hex);
        if ObjectId::for_stored_object(&bytes) != id {
            return Err(RepositoryError::Corrupt);
        }
        let object =
            CipherObjectV1::from_canonical_bytes(&bytes).map_err(|_| RepositoryError::Corrupt)?;
        Ok(Some(object))
    }

    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        object
            .validate()
            .map_err(|_| RepositoryError::InvalidTransaction)?;
        let bytes = object.to_canonical_bytes();
        let id = ObjectId::for_stored_object(&bytes);
        let id_hex = hex::encode(id.as_bytes());
        if let Some(existing) = self.read(id)? {
            if existing != *object {
                return Err(RepositoryError::Corrupt);
            }
            return Ok(id);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        guard.object_ids.insert(id_hex.clone());
        guard.unflushed_objects.insert(id_hex.clone());
        guard.cache_misses.remove(&id);
        guard.cache_insert(id_hex.clone(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_OBJECTS,
            key: id_hex,
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(id)
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        let id_hex = hex::encode(id.as_bytes());
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        guard.ensure_usable()?;
        if guard.object_ids.remove(&id_hex) {
            guard.cache_remove(&id_hex);
            guard.cache_misses.remove(&id);
            guard.queue(WebMutation::Delete {
                store: STORE_OBJECTS,
                key: id_hex,
            });
            drop(guard);
            schedule_background_flush(&self.namespace);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_types::cipher::{CipherHeaderV1, CipherKind, CipherProfile, ObjectNonce};
    use protocol_types::{AccessDomainId, CanonicalSet};
    use replica_kernel::repository::RecordWrite;
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;
    use wasm_bindgen_test::*;

    async fn open_namespace(namespace: &str) -> Result<NamespaceLease, RepositoryError> {
        super::open_namespace(namespace)
            .await
            .map_err(NamespaceOpenError::status)
    }

    fn has_storage() -> bool {
        let idb = indexed_db_factory().is_ok();
        let locks = navigator_locks().is_ok();
        // Node runs the non-browser fallback, but a browser test must not pass
        // by silently skipping the IndexedDB or Web Locks contract.
        if web_sys::window().is_some() {
            assert!(idb, "browser test requires IndexedDB");
            assert!(locks, "browser test requires Web Locks");
        }
        idb && locks
    }

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // The browser's lock callback and outer promise can be released at
    // different times, including after the Rust caller has been dropped.
    struct LockFixture {
        locks: Object,
        original: JsValue,
        had_own_request: bool,
        control: Object,
    }

    impl LockFixture {
        fn install() -> Self {
            let control = Function::new_no_args(
                r#"
                const state = {};
                state.requested = new Promise(resolve => state.requestStarted = resolve);
                state.releasing = new Promise(resolve => state.releaseStarted = resolve);
                state.request = function(name, options, callback) {
                    return new Promise((resolve, reject) => {
                        state.grant = () => {
                            const held = callback({name});
                            Promise.resolve(held).then(() => {
                                state.confirm = resolve;
                                state.fail = () => reject(new Error('release rejected'));
                                state.releaseStarted();
                            }, reject);
                        };
                        state.requestStarted();
                    });
                };
                return state;
                "#,
            )
            .call0(&JsValue::UNDEFINED)
            .unwrap()
            .dyn_into::<Object>()
            .unwrap();
            let locks = navigator_locks().unwrap();
            let name = JsValue::from_str("request");
            let had_own_request = Object::has_own(&locks, &name);
            let original = Reflect::get(&locks, &name).unwrap();
            let request = Reflect::get(&control, &name).unwrap();
            assert!(Reflect::set(&locks, &name, &request).unwrap());
            Self {
                locks,
                original,
                had_own_request,
                control,
            }
        }

        fn call(&self, method: &str) {
            Reflect::get(&self.control, &JsValue::from_str(method))
                .unwrap()
                .dyn_into::<Function>()
                .unwrap()
                .call0(&self.control)
                .unwrap();
        }

        async fn wait(&self, signal: &str) {
            let promise = Reflect::get(&self.control, &JsValue::from_str(signal))
                .unwrap()
                .dyn_into::<Promise>()
                .unwrap();
            wasm_bindgen_futures::JsFuture::from(promise).await.unwrap();
        }
    }

    impl Drop for LockFixture {
        fn drop(&mut self) {
            let request = JsValue::from_str("request");
            if self.had_own_request {
                assert!(Reflect::set(&self.locks, &request, &self.original).unwrap());
            } else {
                assert!(Reflect::delete_property(&self.locks, &request).unwrap());
            }
        }
    }

    async fn wait_for_cleanup(namespace: &str) -> Result<(), RepositoryError> {
        let state = shared_state(namespace)?;
        let mut waiter = NamespaceWaiter::new(&state, WaitKind::Flush);
        poll_fn(|cx| {
            let mut guard = state.lock().unwrap();
            if guard.release_failed {
                waiter.clear(&mut guard);
                Poll::Ready(Err(RepositoryError::OutcomeUnknown))
            } else if guard.owner.is_none() {
                waiter.clear(&mut guard);
                Poll::Ready(Ok(()))
            } else if let Err(error) = waiter.register(&mut guard, cx.waker()) {
                Poll::Ready(Err(error))
            } else {
                Poll::Pending
            }
        })
        .await
    }

    #[wasm_bindgen_test]
    async fn web_repository_enforces_bootstrap_cas_and_detects_missing_idb() {
        let ns = "wasm-repo-unit-v1";
        clear_cached_state_for_test(ns).await;

        let store = LocalStoreId::from_bytes([0x33; 32]);
        let plan = b"canonical-plan-bytes".to_vec();

        if !has_storage() {
            assert_eq!(
                open_namespace(ns).await.err(),
                Some(RepositoryError::Unavailable)
            );
            return;
        }
        let lease = open_namespace(ns).await.unwrap();
        reset_blank_namespace(&lease.access()).await.unwrap();

        {
            let mut repo = WebInstallationRepository::discover(ns).unwrap();
            assert_eq!(repo.database_state(), InstallationDatabaseState::Absent);
            repo.begin_bootstrap(store).unwrap();
            repo.bind_installation(store).unwrap();
            repo.save_bootstrap_plan(store, &plan).unwrap();
            repo.prepare_database().unwrap();
            assert_eq!(repo.database_state(), InstallationDatabaseState::Open);
            repo.complete_bootstrap(store, LocalBootstrapPlanId::for_plan(&plan))
                .unwrap();

            let key = LocalRecordId::from_bytes([0x44; 32]);
            let val = EncryptedLocalRecordV1 {
                nonce: ObjectNonce::from_bytes([0x55; 24]),
                ciphertext: vec![0x66; 24],
            };
            repo.commit(&RepositoryTransaction {
                require_empty: true,
                writes: vec![RecordWrite {
                    key,
                    expected: None,
                    value: val.clone(),
                }],
            })
            .unwrap();
            assert!(
                repo.commit(&RepositoryTransaction {
                    require_empty: false,
                    writes: vec![RecordWrite {
                        key,
                        expected: None,
                        value: val,
                    }],
                })
                .is_err()
            );

            let mut obj_repo = WebObjectRepository::create(ns, store).unwrap();
            let obj = CipherObjectV1 {
                header: CipherHeaderV1 {
                    kind: CipherKind::DataChunk,
                    domain_id: AccessDomainId::from_bytes([0x11; 32]),
                    cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
                    plaintext_length: 16,
                    storage_children: CanonicalSet::new(Vec::new()),
                    nonce: ObjectNonce::from_bytes([0x77; 24]),
                },
                ciphertext: vec![0x88; 32],
            };
            let oid = obj_repo.publish(&obj).unwrap();
            assert_eq!(obj_repo.read(oid).unwrap(), Some(obj));
        }

        flush_namespace(ns).await.unwrap();
        lease.release().await.unwrap();
        clear_cached_state_for_test(ns).await;
        let lease = open_namespace(ns).await.unwrap();
        let mut repo2 = WebInstallationRepository::discover(ns).unwrap();
        assert_eq!(repo2.installation_id().unwrap(), Some(store));
        let snap = repo2.bootstrap_snapshot(plan.len()).unwrap();
        assert_eq!(snap.plan.as_deref(), Some(plan.as_slice()));
        assert!(snap.completion.is_some());
        repo2.prepare_database().unwrap();
        let loaded = repo2
            .read(LocalRecordId::from_bytes([0x44; 32]))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.revision, RecordRevision::FIRST);
        drop(repo2);
        lease.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn initialization_probe_rejects_every_unproven_mounted_state() {
        if !has_storage() {
            return;
        }
        let ns = "wasm-repo-initialization-evidence-v1";
        let mut lease = open_namespace(ns).await.unwrap();
        reset_blank_namespace(&lease.access()).await.unwrap();
        let endpoint = [0x41; 32];
        put_meta(ns, "endpoint.key", &endpoint).unwrap();
        assert_eq!(
            is_empty_for_initialization(&lease.access()),
            Err(RepositoryError::Busy)
        );
        flush_namespace(ns).await.unwrap();
        assert_eq!(is_empty_for_initialization(&lease.access()), Ok(true));
        let repo = WebInstallationRepository::discover(ns).unwrap();
        assert_eq!(
            is_empty_for_initialization(&lease.access()),
            Err(RepositoryError::Busy)
        );
        drop(repo);

        for key in [
            META_INSTALLATION,
            META_BOOTSTRAP_INTENT,
            META_BOOTSTRAP_PLAN,
            META_BOOTSTRAP_COMPLETE,
            META_DB_PREPARED,
            META_OBJECT_STORE_ID,
            "subject.bin",
            "legacy.opaque",
        ] {
            put_meta(ns, key, b"existing").unwrap();
            flush_namespace(ns).await.unwrap();
            lease.release().await.unwrap();
            lease = open_namespace(ns).await.unwrap();
            assert_eq!(is_empty_for_initialization(&lease.access()), Ok(false));
            assert_eq!(get_meta(ns, key).unwrap(), Some(b"existing".to_vec()));
            reset_blank_namespace(&lease.access()).await.unwrap();
            assert_eq!(
                get_meta(ns, "endpoint.key").unwrap(),
                Some(endpoint.to_vec())
            );
        }

        // An orphan record or object is evidence even without any installation
        // metadata. Write the fixture directly, then rehydrate under a new lease.
        let db = open_idb(ns).await.unwrap();
        let record = EncryptedLocalRecordV1 {
            nonce: ObjectNonce::from_bytes([0x42; 24]),
            ciphertext: vec![0x43; 24],
        };
        let encoded = encode_stored_record(RecordRevision::FIRST, &record);
        write_transaction(
            &db,
            |tx| {
                tx.object_store(STORE_RECORDS)?.put_with_key(
                    Uint8Array::from(encoded.as_slice()).as_ref(),
                    &JsValue::from_str("orphan-record"),
                )?;
                Ok(())
            },
            Rc::new(RefCell::new(TransactionCancellation::default())),
        )
        .await
        .unwrap();
        let stale_access = lease.access();
        lease.release().await.unwrap();
        lease = open_namespace(ns).await.unwrap();
        assert_eq!(
            is_empty_for_initialization(&stale_access),
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(is_empty_for_initialization(&lease.access()), Ok(false));
        assert_eq!(
            shared_state(ns)
                .unwrap()
                .lock()
                .unwrap()
                .records
                .get("orphan-record"),
            Some(&(RecordRevision::FIRST, record))
        );
        reset_blank_namespace(&lease.access()).await.unwrap();
        write_transaction(
            &db,
            |tx| {
                tx.object_store(STORE_OBJECTS)?.put_with_key(
                    Uint8Array::from(&[4_u8, 5, 6][..]).as_ref(),
                    &JsValue::from_str("orphan-object"),
                )?;
                Ok(())
            },
            Rc::new(RefCell::new(TransactionCancellation::default())),
        )
        .await
        .unwrap();
        lease.release().await.unwrap();
        lease = open_namespace(ns).await.unwrap();
        assert_eq!(is_empty_for_initialization(&lease.access()), Ok(false));
        assert!(
            shared_state(ns)
                .unwrap()
                .lock()
                .unwrap()
                .object_ids
                .contains("orphan-object")
        );
        let tx = db
            .transaction_with_str_and_mode(STORE_OBJECTS, IdbTransactionMode::Readonly)
            .unwrap();
        let value = await_request(
            tx.object_store(STORE_OBJECTS)
                .unwrap()
                .get(&JsValue::from_str("orphan-object"))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(read_uint8_vec(&value).unwrap(), vec![4, 5, 6]);

        reset_blank_namespace(&lease.access()).await.unwrap();
        put_meta(ns, "endpoint.key", &[1]).unwrap();
        flush_namespace(ns).await.unwrap();
        lease.release().await.unwrap();
        lease = open_namespace(ns).await.unwrap();
        assert_eq!(
            is_empty_for_initialization(&lease.access()),
            Err(RepositoryError::Corrupt)
        );
        assert_eq!(get_meta(ns, "endpoint.key").unwrap(), Some(vec![1]));
        lease.release().await.unwrap();

        // An extra object store is invisible to the normal hydrate and thus
        // cannot be treated as evidence of an empty database.
        let unknown_ns = "wasm-repo-unknown-schema-v1";
        let create = Function::new_with_args(
            "name",
            r#"
            return new Promise((resolve, reject) => {
                const request = indexedDB.open(name, 1);
                request.onupgradeneeded = () => {
                    for (const name of ['meta', 'records', 'objects', 'legacy']) {
                        request.result.createObjectStore(name);
                    }
                };
                request.onerror = () => reject(request.error);
                request.onsuccess = () => {
                    const db = request.result;
                    const tx = db.transaction('legacy', 'readwrite');
                    tx.objectStore('legacy').put(new Uint8Array([7, 8]), 'keep');
                    tx.oncomplete = () => { db.close(); resolve(); };
                    tx.onabort = () => { db.close(); reject(tx.error); };
                };
            });
            "#,
        );
        let created = create
            .call1(
                &JsValue::UNDEFINED,
                &JsValue::from_str(&db_name(unknown_ns)),
            )
            .unwrap()
            .unchecked_into::<Promise>();
        wasm_bindgen_futures::JsFuture::from(created).await.unwrap();
        let lease = open_namespace(unknown_ns).await.unwrap();
        assert_eq!(
            is_empty_for_initialization(&lease.access()),
            Err(RepositoryError::Corrupt)
        );
        let db = open_idb(unknown_ns).await.unwrap();
        let tx = db
            .transaction_with_str_and_mode("legacy", IdbTransactionMode::Readonly)
            .unwrap();
        let value = await_request(
            tx.object_store("legacy")
                .unwrap()
                .get(&JsValue::from_str("keep"))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(read_uint8_vec(&value).unwrap(), vec![7, 8]);
        lease.release().await.unwrap();

        // Force an abort after the last read request succeeds: mounting must
        // wait for the transaction terminal event and leave the evidence intact.
        let abort_ns = "wasm-repo-initialization-read-abort-v1";
        let lease = open_namespace(abort_ns).await.unwrap();
        put_meta(abort_ns, "legacy.opaque", b"still here").unwrap();
        flush_namespace(abort_ns).await.unwrap();
        lease.release().await.unwrap();
        let db = open_idb(abort_ns).await.unwrap();
        let name = JsValue::from_str("transaction");
        let had_own = Object::has_own(db.unchecked_ref::<Object>(), &name);
        let original = Reflect::get(db.as_ref(), &name).unwrap();
        let abort_read = Function::new_with_args(
            "stores, mode, options",
            r#"
            const tx = IDBDatabase.prototype.transaction.call(this, stores, mode, options);
            if (mode === 'readonly') {
                tx.addEventListener('abort', () => { this.__readAbortFinished = true; });
                const objectStore = tx.objectStore.bind(tx);
                tx.objectStore = name => {
                    const store = objectStore(name);
                    if (name === 'objects') {
                        const getAllKeys = store.getAllKeys.bind(store);
                        store.getAllKeys = () => {
                            const request = getAllKeys();
                            request.addEventListener('success', () => tx.abort());
                            return request;
                        };
                    }
                    return store;
                };
            }
            return tx;
            "#,
        );
        assert!(Reflect::set(db.as_ref(), &name, abort_read.as_ref()).unwrap());
        assert_eq!(
            open_namespace(abort_ns).await.err(),
            Some(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(
            Reflect::get(db.as_ref(), &JsValue::from_str("__readAbortFinished"))
                .unwrap()
                .as_bool(),
            Some(true)
        );
        if had_own {
            assert!(Reflect::set(db.as_ref(), &name, &original).unwrap());
        } else {
            assert!(Reflect::delete_property(db.unchecked_ref::<Object>(), &name).unwrap());
        }
        let lease = open_namespace(abort_ns).await.unwrap();
        assert_eq!(
            get_meta(abort_ns, "legacy.opaque").unwrap(),
            Some(b"still here".to_vec())
        );
        lease.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn startup_gate_blocks_publication_and_fences_old_owners() {
        let ns = "wasm-startup-publication-gate-v1";
        clear_cached_state_for_test(ns).await;
        if !has_storage() {
            return;
        }
        let lease = open_namespace(ns).await.unwrap();
        reset_blank_namespace(&lease.access()).await.unwrap();
        let state = shared_state(ns).unwrap();
        let generation = namespace_generation(ns).unwrap();
        let mut failure = Box::pin(wait_for_namespace_failure(ns, generation));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(failure.as_mut().poll(&mut cx).is_pending());

        // An unrelated batch already drained before the gate may finish, but
        // a second flush waiting for it must not wait through a closed gate.
        put_meta(ns, "before-gate", b"independent").unwrap();
        let mut prior_flush = Box::pin(flush_namespace(ns));
        assert!(prior_flush.as_mut().poll(&mut cx).is_pending());
        let mut waiting_flush = Box::pin(flush_namespace(ns));
        assert!(waiting_flush.as_mut().poll(&mut cx).is_pending());
        let mut committed = NamespaceCommitWaiter::new(ns, generation).unwrap();
        assert!(committed.poll(&mut cx).is_pending());
        let mut old_gate = lease.begin_startup_commit(&lease.access()).unwrap();
        assert_eq!(
            waiting_flush.as_mut().poll(&mut cx),
            Poll::Ready(Err(RepositoryError::Busy))
        );
        assert_eq!(
            committed.poll(&mut cx),
            Poll::Ready(Err(RepositoryError::Busy))
        );
        assert_eq!(
            check_namespace_committed(ns, generation),
            Err(RepositoryError::Busy)
        );
        assert_eq!(flush_namespace(ns).await, Err(RepositoryError::Busy));
        assert_eq!(prior_flush.await, Err(RepositoryError::Busy));

        put_meta(ns, "old-draft", b"not durable").unwrap();
        assert_eq!(flush_namespace(ns).await, Err(RepositoryError::Busy));
        // A readonly IndexedDB transaction also yields to the scheduled
        // background task, which must not drain the gated mutation.
        let db = open_idb(ns).await.unwrap();
        let tx = db
            .transaction_with_str_and_mode(STORE_META, IdbTransactionMode::Readonly)
            .unwrap();
        let (mut transaction, terminal) = observe_transaction(tx);
        let request = transaction
            .tx
            .object_store(STORE_META)
            .unwrap()
            .get(&JsValue::from_str("old-draft"))
            .unwrap();
        assert!(await_request(request).await.unwrap().is_undefined());
        terminal.await.unwrap();
        transaction.finished = true;
        {
            let guard = state.lock().unwrap();
            assert!(!guard.flushing);
            assert!(!guard.pending.is_empty());
            assert_eq!(guard.background_flush_scheduled, None);
        }
        let stale_background = flush_scheduled_background(
            ns.to_owned(),
            Arc::clone(&state),
            generation.failure_generation,
        );
        lease.release().await.unwrap();
        assert_eq!(
            failure.as_mut().poll(&mut cx),
            Poll::Ready(Err(RepositoryError::OutcomeUnknown))
        );
        drop(failure);

        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(get_meta(ns, "old-draft").unwrap(), None);
        assert_eq!(
            get_meta(ns, "before-gate").unwrap().as_deref(),
            Some(&b"independent"[..])
        );
        let current = namespace_generation(ns).unwrap();
        let mut current_gate = lease.begin_startup_commit(&lease.access()).unwrap();
        put_meta(ns, "current-draft", b"publish after key").unwrap();
        assert_eq!(
            state.lock().unwrap().background_flush_scheduled,
            Some(current.failure_generation)
        );
        // A late old task must neither clear the new task nor flush its batch.
        stale_background.await;
        assert_eq!(
            state.lock().unwrap().background_flush_scheduled,
            Some(current.failure_generation)
        );
        assert_eq!(
            old_gate.allow_publication(),
            Err(RepositoryError::OutcomeUnknown)
        );
        drop(old_gate);
        assert_eq!(check_namespace_generation(ns, current), Ok(()));
        assert_eq!(flush_namespace(ns).await, Err(RepositoryError::Busy));
        current_gate.allow_publication().unwrap();
        flush_namespace(ns).await.unwrap();
        current_gate.complete().unwrap();
        lease.release().await.unwrap();

        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(
            get_meta(ns, "current-draft").unwrap().as_deref(),
            Some(&b"publish after key"[..])
        );
        let generation = namespace_generation(ns).unwrap();
        put_meta(ns, "before-cancel", b"independent").unwrap();
        let mut prior_flush = Box::pin(flush_namespace(ns));
        assert!(prior_flush.as_mut().poll(&mut cx).is_pending());
        let mut waiting_flush = Box::pin(flush_namespace(ns));
        assert!(waiting_flush.as_mut().poll(&mut cx).is_pending());
        let gate = lease.begin_startup_commit(&lease.access()).unwrap();
        put_meta(ns, "cancelled-draft", b"discard").unwrap();
        drop(gate);
        assert_eq!(
            waiting_flush.as_mut().poll(&mut cx),
            Poll::Ready(Err(RepositoryError::OutcomeUnknown))
        );
        assert_eq!(
            check_namespace_generation(ns, generation),
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(
            flush_namespace(ns).await,
            Err(RepositoryError::OutcomeUnknown)
        );
        drop(prior_flush);
        lease.release().await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(get_meta(ns, "cancelled-draft").unwrap(), None);
        lease.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn committed_boundary_waits_for_all_batches_and_invalidates_failed_mounts() {
        let ns = "wasm-committed-boundary-v1";
        clear_cached_state_for_test(ns).await;
        if !has_storage() {
            return;
        }
        let lease = open_namespace(ns).await.unwrap();
        reset_blank_namespace(&lease.access()).await.unwrap();
        let generation = namespace_generation(ns).unwrap();
        let state = shared_state(ns).unwrap();
        let mut committed = NamespaceCommitWaiter::new(ns, generation).unwrap();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);

        put_meta(ns, "first", b"one").unwrap();
        assert_eq!(
            check_namespace_committed(ns, generation),
            Err(RepositoryError::Busy)
        );
        assert!(committed.poll(&mut cx).is_pending());
        let mut cancelled = NamespaceCommitWaiter::new(ns, generation).unwrap();
        assert!(cancelled.poll(&mut cx).is_pending());
        assert_eq!(state.lock().unwrap().flush_waiters.len(), 2);
        drop(cancelled);
        assert_eq!(state.lock().unwrap().flush_waiters.len(), 1);
        let mut flush = Box::pin(flush_namespace(ns));
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        // This write is derived from the working view while the first IDB
        // transaction is in flight; neither batch alone is a publishable view.
        put_meta(ns, "second", b"two").unwrap();
        assert!(committed.poll(&mut cx).is_pending());
        flush.await.unwrap();
        assert!(wakes.0.load(Ordering::SeqCst) > 0);
        assert_eq!(committed.poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(check_namespace_committed(ns, generation), Ok(()));

        let mut cancelled_watch = Box::pin(wait_for_namespace_failure(ns, generation));
        assert!(cancelled_watch.as_mut().poll(&mut cx).is_pending());
        assert_eq!(state.lock().unwrap().failure_waiters.len(), 1);
        drop(cancelled_watch);
        assert!(state.lock().unwrap().failure_waiters.is_empty());
        let mut failure = Box::pin(wait_for_namespace_failure(ns, generation));
        assert!(failure.as_mut().poll(&mut cx).is_pending());

        // A request submitted before a later synchronous submission failure
        // must not commit alone, and waiters must observe the failed mount.
        put_meta(ns, "draft", b"not committed").unwrap();
        state.lock().unwrap().queue(WebMutation::Delete {
            store: "missing-store",
            key: "unused".to_owned(),
        });
        assert!(committed.poll(&mut cx).is_pending());
        assert_eq!(
            flush_namespace(ns).await,
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(
            failure.as_mut().poll(&mut cx),
            Poll::Ready(Err(RepositoryError::OutcomeUnknown))
        );
        assert_eq!(
            committed.poll(&mut cx),
            Poll::Ready(Err(RepositoryError::OutcomeUnknown))
        );
        assert_eq!(get_meta(ns, "draft"), Err(RepositoryError::OutcomeUnknown));
        drop(failure);

        lease.begin_close().unwrap();
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        lease.release().await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(get_meta(ns, "first").unwrap().as_deref(), Some(&b"one"[..]));
        assert_eq!(
            get_meta(ns, "second").unwrap().as_deref(),
            Some(&b"two"[..])
        );
        assert_eq!(get_meta(ns, "draft").unwrap(), None);
        assert_eq!(
            check_namespace_generation(ns, generation),
            Err(RepositoryError::OutcomeUnknown)
        );
        let reopened = namespace_generation(ns).unwrap();
        assert_ne!(reopened, generation);
        let mut reopened_waiter = NamespaceCommitWaiter::new(ns, reopened).unwrap();
        assert_eq!(reopened_waiter.poll(&mut cx), Poll::Ready(Ok(())));

        // Simulate a browser that accepts the options argument but ignores
        // strict durability. Its transaction must be aborted, not confirmed.
        let db = open_idb(ns).await.unwrap();
        let method = JsValue::from_str("transaction");
        let had_own_method = Object::has_own(db.unchecked_ref::<Object>(), &method);
        let original = Reflect::get(&db, &method).unwrap();
        let ignores_options = Function::new_with_args(
            "stores, mode, options",
            "return IDBDatabase.prototype.transaction.call(this, stores, mode)",
        );
        assert!(Reflect::set(&db, &method, &ignores_options).unwrap());
        put_meta(ns, "no-strict", b"not committed").unwrap();
        let unsupported = flush_namespace(ns).await;
        if had_own_method {
            assert!(Reflect::set(&db, &method, &original).unwrap());
        } else {
            assert!(Reflect::delete_property(db.unchecked_ref::<Object>(), &method).unwrap());
        }
        assert_eq!(unsupported, Err(RepositoryError::OutcomeUnknown));
        lease.release().await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(get_meta(ns, "no-strict").unwrap(), None);

        // A cancelled flush still invalidates its generation and aborts the
        // already submitted transaction; release waits for its terminal event.
        let generation = namespace_generation(ns).unwrap();
        let tracked = JsValue::from_str("__noosalt_cancelled_flush_started");
        let tracking_transaction = Function::new_with_args(
            "stores, mode, options",
            "this.__noosalt_cancelled_flush_started = true; return IDBDatabase.prototype.transaction.call(this, stores, mode, options)",
        );
        assert!(Reflect::set(&db, &method, &tracking_transaction).unwrap());
        put_meta(ns, "cancelled", b"draft").unwrap();
        let mut cancelled_flush = Box::pin(flush_namespace(ns));
        assert!(cancelled_flush.as_mut().poll(&mut cx).is_pending());
        wasm_bindgen_futures::JsFuture::from(Promise::resolve(&JsValue::UNDEFINED))
            .await
            .unwrap();
        assert_eq!(Reflect::get(&db, &tracked).unwrap().as_bool(), Some(true));
        drop(cancelled_flush);
        if had_own_method {
            assert!(Reflect::set(&db, &method, &original).unwrap());
        } else {
            assert!(Reflect::delete_property(db.unchecked_ref::<Object>(), &method).unwrap());
        }
        assert!(Reflect::delete_property(db.unchecked_ref::<Object>(), &tracked).unwrap());
        assert_eq!(
            check_namespace_generation(ns, generation),
            Err(RepositoryError::OutcomeUnknown)
        );
        lease.release().await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(get_meta(ns, "cancelled").unwrap(), None);
        lease.release().await.unwrap();

        // A rejected Web Locks request must not fall back to an unlocked
        // writer or leave a false local owner behind.
        let denied_ns = "wasm-lock-refusal-v1";
        clear_cached_state_for_test(denied_ns).await;
        let locks = navigator_locks().unwrap();
        let request = JsValue::from_str("request");
        let had_own_request = Object::has_own(&locks, &request);
        let original = Reflect::get(&locks, &request).unwrap();
        let reject = Function::new_no_args("return Promise.reject(new Error('lock rejected'))");
        assert!(Reflect::set(&locks, &request, &reject).unwrap());
        let denied = open_namespace(denied_ns).await;
        if had_own_request {
            assert!(Reflect::set(&locks, &request, &original).unwrap());
        } else {
            assert!(Reflect::delete_property(&locks, &request).unwrap());
        }
        assert_eq!(denied.err(), Some(RepositoryError::Unavailable));
        let lease = open_namespace(denied_ns).await.unwrap();
        lease.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn cancelled_acquisition_and_hydration_hold_the_owner_until_release() {
        if !has_storage() {
            return;
        }
        let mut cx = Context::from_waker(Waker::noop());

        // Cancel after Web Locks received the request but before its callback.
        let ns = "wasm-owner-cancel-request-v1";
        clear_cached_state_for_test(ns).await;
        let fixture = LockFixture::install();
        let mut opening = Box::pin(open_namespace(ns));
        assert!(opening.as_mut().poll(&mut cx).is_pending());
        fixture.wait("requested").await;
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        drop(opening);
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        fixture.call("grant");
        fixture.wait("releasing").await;
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        fixture.call("confirm");
        drop(fixture);
        wait_for_cleanup(ns).await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        // No repository has been discovered yet, but the owner is exclusive.
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        lease.release().await.unwrap();

        // Cancel with an actual IndexedDB open/read in progress. Its callbacks
        // must stay alive and a late hydration must not revive the old mount.
        let ns = "wasm-owner-cancel-hydration-v1";
        clear_cached_state_for_test(ns).await;
        let fixture = LockFixture::install();
        let mut opening = Box::pin(open_namespace(ns));
        assert!(opening.as_mut().poll(&mut cx).is_pending());
        fixture.wait("requested").await;
        fixture.call("grant");
        wasm_bindgen_futures::JsFuture::from(Promise::resolve(&JsValue::UNDEFINED))
            .await
            .unwrap();
        assert!(shared_state(ns).unwrap().lock().unwrap().flushing);
        drop(opening);
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        fixture.wait("releasing").await;
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        fixture.call("confirm");
        drop(fixture);
        wait_for_cleanup(ns).await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        lease.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn cancelled_reset_aborts_without_erasing_committed_data() {
        if !has_storage() {
            return;
        }
        let ns = "wasm-owner-cancel-reset-v1";
        clear_cached_state_for_test(ns).await;
        let lease = open_namespace(ns).await.unwrap();
        put_meta(ns, "keep", b"persisted").unwrap();
        flush_namespace(ns).await.unwrap();
        let generation = namespace_generation(ns).unwrap();
        let db = open_idb(ns).await.unwrap();
        let method = JsValue::from_str("transaction");
        let marker = JsValue::from_str("__noosalt_reset_started");
        let had_own_method = Object::has_own(db.unchecked_ref::<Object>(), &method);
        let original = Reflect::get(&db, &method).unwrap();
        let tracked = Function::new_with_args(
            "stores, mode, options",
            "this.__noosalt_reset_started = true; return IDBDatabase.prototype.transaction.call(this, stores, mode, options)",
        );
        assert!(Reflect::set(&db, &method, &tracked).unwrap());
        let access = lease.access();
        let mut reset = Box::pin(reset_blank_namespace(&access));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(reset.as_mut().poll(&mut cx).is_pending());
        wasm_bindgen_futures::JsFuture::from(Promise::resolve(&JsValue::UNDEFINED))
            .await
            .unwrap();
        assert_eq!(Reflect::get(&db, &marker).unwrap().as_bool(), Some(true));
        drop(reset);
        if had_own_method {
            assert!(Reflect::set(&db, &method, &original).unwrap());
        } else {
            assert!(Reflect::delete_property(db.unchecked_ref::<Object>(), &method).unwrap());
        }
        assert!(Reflect::delete_property(db.unchecked_ref::<Object>(), &marker).unwrap());
        assert_eq!(
            check_namespace_generation(ns, generation),
            Err(RepositoryError::OutcomeUnknown)
        );
        lease.release().await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(
            get_meta(ns, "keep").unwrap().as_deref(),
            Some(&b"persisted"[..])
        );
        lease.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn cancelled_release_waits_for_owned_work_and_rejects_stale_owners() {
        if !has_storage() {
            return;
        }
        let ns = "wasm-owner-cancel-release-v1";
        clear_cached_state_for_test(ns).await;
        let fixture = LockFixture::install();
        let mut cx = Context::from_waker(Waker::noop());
        let mut opening = Box::pin(open_namespace(ns));
        assert!(opening.as_mut().poll(&mut cx).is_pending());
        fixture.wait("requested").await;
        fixture.call("grant");
        let lease = opening.await.unwrap();
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        let generation = namespace_generation(ns).unwrap();
        let stale = lease.access();
        let old_owner = lease.owner;

        let (started, wait_started) = oneshot_pair::<()>();
        let (finish, wait_finish) = oneshot_pair::<()>();
        let mut operation = Box::pin(stale.run(async move {
            resolve_oneshot(&started, Ok(()));
            wait_finish.await
        }));
        assert!(operation.as_mut().poll(&mut cx).is_pending());
        wait_started.await.unwrap();
        drop(operation);
        lease.begin_close().unwrap();
        let mut release = Box::pin(lease.release());
        assert!(release.as_mut().poll(&mut cx).is_pending());
        drop(release);
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        assert!(
            Reflect::get(&fixture.control, &JsValue::from_str("confirm"))
                .unwrap()
                .is_undefined()
        );
        resolve_oneshot(&finish, Ok(()));
        fixture.wait("releasing").await;
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        fixture.call("confirm");
        drop(fixture);
        wait_for_cleanup(ns).await.unwrap();

        let current = open_namespace(ns).await.unwrap();
        assert_eq!(
            check_namespace_generation(ns, generation),
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(
            stale.run(async {}).await,
            Err(RepositoryError::OutcomeUnknown)
        );
        let obsolete = NamespaceLease {
            namespace: ns.to_owned(),
            owner: old_owner,
            armed: true,
        };
        assert_eq!(
            obsolete.release().await,
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        // Dropping even an unpolled explicit release transfers cleanup to Drop.
        drop(current.release());
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        wait_for_cleanup(ns).await.unwrap();
        let current = open_namespace(ns).await.unwrap();
        current.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn rejected_lock_release_cannot_be_cleared_by_retrying_release() {
        let ns = "wasm-lock-release-failure-v1";
        clear_cached_state_for_test(ns).await;
        if !has_storage() {
            return;
        }
        let lease = open_namespace(ns).await.unwrap();
        let stale = lease.access();
        NAMESPACE_LOCKS.with(|locks| {
            let mut locks = locks.borrow_mut();
            let held = locks.get_mut(ns).unwrap();
            held.lock.request = Promise::reject(&JsValue::from_str("injected release failure"));
        });
        assert_eq!(lease.release().await, Err(RepositoryError::OutcomeUnknown));
        assert_eq!(
            open_namespace(ns).await.err(),
            Some(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(
            stale.run(async {}).await,
            Err(RepositoryError::OutcomeUnknown)
        );
        // A new page owns a new state map; this reset is test-only.
        namespaces_map().lock().unwrap().remove(ns);

        let ns = "wasm-lock-cancelled-release-failure-v1";
        clear_cached_state_for_test(ns).await;
        let fixture = LockFixture::install();
        let mut cx = Context::from_waker(Waker::noop());
        let mut opening = Box::pin(open_namespace(ns));
        assert!(opening.as_mut().poll(&mut cx).is_pending());
        fixture.wait("requested").await;
        fixture.call("grant");
        let lease = opening.await.unwrap();
        let mut release = Box::pin(lease.release());
        assert!(release.as_mut().poll(&mut cx).is_pending());
        drop(release);
        fixture.wait("releasing").await;
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        fixture.call("fail");
        drop(fixture);
        assert_eq!(
            wait_for_cleanup(ns).await,
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(
            open_namespace(ns).await.err(),
            Some(RepositoryError::OutcomeUnknown)
        );
        namespaces_map().lock().unwrap().remove(ns);

        // A corrupt hydrate and a rejected release are both reported; the
        // release failure must not erase the original recovery evidence.
        let ns = "wasm-open-and-release-failure-v1";
        clear_cached_state_for_test(ns).await;
        let lease = open_namespace(ns).await.unwrap();
        let state = shared_state(ns).unwrap();
        state.lock().unwrap().queue(WebMutation::Put {
            store: STORE_RECORDS,
            key: "broken".to_owned(),
            value: vec![1],
        });
        flush_namespace(ns).await.unwrap();
        lease.release().await.unwrap();
        let fixture = LockFixture::install();
        let (slot, result) = oneshot_pair();
        wasm_bindgen_futures::spawn_local(async move {
            let error = super::open_namespace(ns).await.err().unwrap();
            resolve_oneshot(&slot, Ok(error));
        });
        fixture.wait("requested").await;
        fixture.call("grant");
        fixture.wait("releasing").await;
        fixture.call("fail");
        let error = result.await.unwrap();
        assert_eq!(error.cause, RepositoryError::Corrupt);
        assert_eq!(error.cleanup, Some(RepositoryError::OutcomeUnknown));
        assert_eq!(error.status(), RepositoryError::OutcomeUnknown);
        drop(fixture);
        assert_eq!(
            open_namespace(ns).await.err(),
            Some(RepositoryError::OutcomeUnknown)
        );
        // Remove only the injected test record, then simulate a new page.
        let db = open_idb(ns).await.unwrap();
        write_transaction(
            &db,
            |tx| {
                tx.object_store(STORE_RECORDS)?
                    .delete(&JsValue::from_str("broken"))?;
                Ok(())
            },
            Rc::new(RefCell::new(TransactionCancellation::default())),
        )
        .await
        .unwrap();
        namespaces_map().lock().unwrap().remove(ns);
    }

    #[wasm_bindgen_test]
    async fn wait_while_flushing_wakes_on_failed_generation() {
        let ns = "wasm-flush-waiter-test";
        clear_cached_state_for_test(ns).await;
        let state = shared_state(ns).unwrap();
        let guard_to_drop = {
            let mut guard = state.lock().unwrap();
            guard.flushing = true;
            NamespaceActivity {
                state: Arc::clone(&state),
                completed: false,
            }
        };
        wasm_bindgen_futures::spawn_local(async move {
            let (slot, fut) = oneshot_pair::<()>();
            resolve_oneshot(&slot, Ok(()));
            let _ = fut.await;
            drop(guard_to_drop);
        });
        assert_eq!(
            wait_while_flushing(&state, 0).await,
            Err(RepositoryError::OutcomeUnknown)
        );
        let guard = state.lock().unwrap();
        assert!(!guard.flushing);
        assert_eq!(guard.ensure_usable(), Err(RepositoryError::OutcomeUnknown));
    }

    #[wasm_bindgen_test]
    async fn web_object_cache_is_lazy_bounded_and_enforces_locks_and_recovery() {
        let ns = "wasm-repo-lazy-lock-v1";
        clear_cached_state_for_test(ns).await;

        // LRU eviction preserves pinned and unflushed entries while evicting cold unpinned ones.
        {
            let mut st = SharedNamespaceState::default();
            st.pinned_objects.insert("p".to_owned());
            st.unflushed_objects.insert("u".to_owned());
            st.cache_insert_with_budget("p".to_owned(), vec![1; 30], 64);
            st.cache_insert_with_budget("cold".to_owned(), vec![2; 30], 64);
            st.cache_insert_with_budget("u".to_owned(), vec![3; 30], 64);
            assert!(st.object_cache.contains_key("p"));
            assert!(st.object_cache.contains_key("u"));
            assert!(!st.object_cache.contains_key("cold"));
        }

        if !has_storage() {
            return;
        }

        let lease = open_namespace(ns).await.unwrap();
        reset_blank_namespace(&lease.access()).await.unwrap();

        // Contending writer lock request fails closed with Busy until released.
        assert_eq!(
            request_exclusive_lock_if_available(&format!("{WRITER_LOCK_PREFIX}{ns}"))
                .await
                .err(),
            Some(RepositoryError::Busy)
        );

        let store = LocalStoreId::from_bytes([0x22; 32]);
        let obj = CipherObjectV1 {
            header: CipherHeaderV1 {
                kind: CipherKind::DataChunk,
                domain_id: AccessDomainId::from_bytes([0x12; 32]),
                cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
                plaintext_length: 8,
                storage_children: CanonicalSet::new(Vec::new()),
                nonce: ObjectNonce::from_bytes([0x34; 24]),
            },
            ciphertext: vec![0x56; 24],
        };
        let oid = {
            let mut obj_repo = WebObjectRepository::create(ns, store).unwrap();
            let id = obj_repo.publish(&obj).unwrap();
            flush_namespace(ns).await.unwrap();
            // The first request is valid; a synchronous error on the second must
            // abort the transaction, not allow the first request to commit alone.
            put_meta(ns, "uncommitted", b"draft").unwrap();
            obj_repo.state.lock().unwrap().queue(WebMutation::Delete {
                store: "missing-store",
                key: "unused".to_owned(),
            });
            assert_eq!(
                flush_namespace(ns).await,
                Err(RepositoryError::OutcomeUnknown)
            );
            assert_eq!(obj_repo.recover(), Err(RepositoryError::OutcomeUnknown));
            assert_eq!(
                get_meta(ns, "uncommitted"),
                Err(RepositoryError::OutcomeUnknown)
            );
            assert_eq!(
                flush_namespace(ns).await,
                Err(RepositoryError::OutcomeUnknown)
            );
            assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
            id
        };
        // Dropping repositories does not transfer ownership of their mount.
        assert_eq!(open_namespace(ns).await.err(), Some(RepositoryError::Busy));
        lease.release().await.unwrap();
        let lease = open_namespace(ns).await.unwrap();
        assert_eq!(get_meta(ns, "uncommitted").unwrap(), None);
        flush_namespace(ns).await.unwrap();
        assert_eq!(prefetch_objects(ns, &[oid]).await.unwrap(), 1);
        let reopened = WebObjectRepository::open(ns).unwrap();
        assert_eq!(reopened.read(oid).unwrap(), Some(obj.clone()));
        drop(reopened);

        // Simulate fresh page reload (in-memory cache dropped, IDB retained): read records cache miss and returns Unavailable until prefetched.
        lease.release().await.unwrap();
        clear_cached_state_for_test(ns).await;
        let lease = open_namespace(ns).await.unwrap();
        let reopened2 = WebObjectRepository::open(ns).unwrap();
        assert_eq!(reopened2.read(oid), Err(RepositoryError::Unavailable));
        assert_eq!(take_cache_misses(ns), vec![oid]);
        assert_eq!(prefetch_objects(ns, &[oid]).await.unwrap(), 1);
        assert_eq!(reopened2.read(oid).unwrap(), Some(obj));
        drop(reopened2);
        lease.release().await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn destroy_namespace_and_web_registry_roundtrip() {
        if !has_storage() {
            return;
        }
        let root = "wasm-account-registry-root-v1";
        let _ = delete_idb_by_name(&registry_db_name(root)).await;
        assert_eq!(read_web_registry(root).await.unwrap(), None);

        let val = update_web_registry::<_, (), _>(root, |existing| {
            assert!(existing.is_none());
            Ok((Some(b"registry-bytes-1".to_vec()), 42_u32))
        })
        .await
        .unwrap();
        assert_eq!(val, 42);
        assert_eq!(
            read_web_registry(root).await.unwrap(),
            Some(b"registry-bytes-1".to_vec())
        );

        let err = update_web_registry::<(), &str, _>(root, |existing| {
            assert_eq!(existing.as_deref(), Some(b"registry-bytes-1".as_slice()));
            Err("aborted")
        })
        .await
        .unwrap_err();
        assert!(matches!(err, WebRegistryUpdateError::Inner("aborted")));
        assert_eq!(
            read_web_registry(root).await.unwrap(),
            Some(b"registry-bytes-1".to_vec())
        );

        let ns = "wasm-destroy-namespace-v1";
        clear_cached_state_for_test(ns).await;
        let lease = open_namespace(ns).await.unwrap();
        put_meta(ns, "endpoint.key", &[7; 32]).unwrap();
        flush_namespace(ns).await.unwrap();
        destroy_namespace(lease).await.unwrap();

        let reopened = open_namespace(ns).await.unwrap();
        assert!(is_empty_for_initialization(&reopened.access()).unwrap());
        destroy_namespace(reopened).await.unwrap();
        delete_idb_by_name(&registry_db_name(root)).await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn web_object_remove_handles_evicted_and_missing_objects_without_prefetch() {
        let ns = "wasm-repo-remove-evicted-v1";
        clear_cached_state_for_test(ns).await;

        let state = shared_state(ns).unwrap();
        let store = LocalStoreId::from_bytes([0x44; 32]);
        let evicted_id = ObjectId::from_bytes([0xaa; 32]);
        let evicted_hex = hex::encode(evicted_id.as_bytes());
        let missing_id = ObjectId::from_bytes([0xbb; 32]);

        {
            let mut guard = state.lock().unwrap();
            guard.recovery_required = false;
            guard.open_object_writer = true;
            guard.object_ids.insert(evicted_hex.clone());
            guard.cache_misses.insert(evicted_id);
        }

        let mut repo = WebObjectRepository {
            namespace: ns.to_owned(),
            store,
            state: state.clone(),
        };

        // Evicted object present in object_ids but absent from object_cache must be removable
        // without prefetching into RAM.
        repo.remove(evicted_id).unwrap();
        {
            let guard = state.lock().unwrap();
            assert!(!guard.object_ids.contains(&evicted_hex));
            assert!(!guard.cache_misses.contains(&evicted_id));
            assert!(guard.pending.iter().any(|m| matches!(
                m,
                WebMutation::Delete {
                    store: STORE_OBJECTS,
                    key,
                } if key == &evicted_hex
            )));
        }

        // Removing an already-absent object is an idempotent no-op.
        let pending_before = state.lock().unwrap().pending.len();
        repo.remove(missing_id).unwrap();
        assert_eq!(state.lock().unwrap().pending.len(), pending_before);

        // Removing while recovery_required is set fails closed with OutcomeUnknown.
        state.lock().unwrap().recovery_required = true;
        assert_eq!(
            repo.remove(missing_id),
            Err(RepositoryError::OutcomeUnknown)
        );
    }

    #[wasm_bindgen_test]
    fn generation_stamped_lru_eviction_order_and_removal() {
        let mut st = SharedNamespaceState::default();
        st.cache_insert_with_budget("a".to_owned(), vec![1; 30], 90);
        st.cache_insert_with_budget("b".to_owned(), vec![2; 30], 90);
        st.cache_insert_with_budget("c".to_owned(), vec![3; 30], 90);
        assert_eq!(st.object_cache.len(), 3);
        assert_eq!(st.lru_seq.len(), 3);
        assert_eq!(st.key_seq.len(), 3);

        // Touching "a" makes "b" the oldest unpinned entry.
        st.cache_touch("a");
        st.cache_insert_with_budget("d".to_owned(), vec![4; 30], 90);
        assert!(st.object_cache.contains_key("a"));
        assert!(!st.object_cache.contains_key("b"));
        assert!(st.object_cache.contains_key("c"));
        assert!(st.object_cache.contains_key("d"));
        assert_eq!(st.lru_seq.len(), 3);
        assert_eq!(st.key_seq.len(), 3);
        assert_eq!(st.object_cache_bytes, 90);

        // Removing "c" drops it from cache and both LRU maps cleanly.
        st.cache_remove("c");
        assert!(!st.object_cache.contains_key("c"));
        assert!(!st.key_seq.contains_key("c"));
        assert_eq!(st.lru_seq.len(), 2);
        assert_eq!(st.key_seq.len(), 2);
        assert_eq!(st.object_cache_bytes, 60);
    }
}
