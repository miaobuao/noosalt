use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use js_sys::{Function, Object, Promise, Reflect};
use replica_kernel::repository::RepositoryError;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};

use super::state::{
    NamespaceWaiter, OneshotReceiver, SharedNamespaceState, WaitKind, oneshot_pair,
    resolve_oneshot, shared_state,
};

thread_local! {
    pub(super) static NAMESPACE_LOCKS: RefCell<BTreeMap<String, OwnedNamespaceLock>> = const { RefCell::new(BTreeMap::new()) };
}

pub(super) fn navigator_locks() -> Result<Object, RepositoryError> {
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

pub(super) struct OwnedNamespaceLock {
    pub(super) owner: u64,
    pub(super) lock: NamespaceLock,
}

pub(super) struct NamespaceLock {
    releaser: Option<Function>,
    pub(super) request: Promise,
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

    pub(super) async fn release(mut self) -> Result<(), RepositoryError> {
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate errors when requesting Web Locks release"
        )]
        let _ = self.request_release();
    }
}

pub(super) async fn request_exclusive_lock(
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
    drop(lock_promise.catch(&on_reject));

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

pub(super) async fn request_exclusive_lock_if_available(
    lock_name: &str,
) -> Result<NamespaceLock, RepositoryError> {
    request_exclusive_lock(lock_name, true).await
}

pub(super) fn ensure_namespace_lock(namespace: &str) -> Result<(), RepositoryError> {
    if NAMESPACE_LOCKS.with(|map| map.borrow().contains_key(namespace)) {
        Ok(())
    } else {
        Err(RepositoryError::Unavailable)
    }
}

pub(super) fn ensure_owned_namespace_lock(
    namespace: &str,
    owner: u64,
) -> Result<(), RepositoryError> {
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
    pub(super) namespace: String,
    pub(super) owner: u64,
    pub(super) armed: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct StartupCommitState {
    pub(super) generation: NamespaceGeneration,
    pub(super) blocked: bool,
}

/// A startup-only publication barrier for this lease and mount generation.
/// Dropping it before the explicit repository flush succeeds invalidates the
/// working view; it never publishes drafts on behalf of a cancelled caller.
#[must_use]
pub struct StartupCommitGate {
    namespace: String,
    pub(super) state: Arc<Mutex<SharedNamespaceState>>,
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
    pub(super) namespace: String,
    pub(super) owner: u64,
    pub(super) allow_closing: bool,
}

pub(super) fn check_owner(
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

pub(super) struct NamespaceOperation {
    pub(super) state: Arc<Mutex<SharedNamespaceState>>,
    pub(super) owner: u64,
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

pub(super) fn current_namespace_access(
    namespace: &str,
) -> Result<NamespaceAccess, RepositoryError> {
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate errors while launching background lease cleanup"
            )]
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

pub(super) async fn wait_for_owner_idle(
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

pub(super) async fn wait_while_flushing(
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
    pub(super) owner: u64,
    pub(super) failure_generation: u64,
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

pub(super) fn check_generation(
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
