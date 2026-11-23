use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use js_sys::{Array, Uint8Array};
use replica_kernel::repository::RepositoryError;
use wasm_bindgen::JsValue;
use web_sys::{IdbDatabase, IdbTransactionMode};

use super::idb::{
    IDB_HANDLES, TransactionCancellation, await_request, db_name, delete_idb_by_name,
    hydrate_from_idb, observe_transaction, open_idb, open_idb_with_stores, read_uint8_vec,
    write_transaction, write_transaction_for,
};
use super::locks::{
    NAMESPACE_LOCKS, NamespaceAccess, NamespaceLease, NamespaceOpenError, NamespaceOperation,
    OwnedNamespaceLock, check_owner, ensure_namespace_lock, ensure_owned_namespace_lock,
    request_exclusive_lock, request_exclusive_lock_if_available, wait_while_flushing,
};
use super::state::{
    ALL_STORES, MAX_OBJECT_CACHE_BYTES, NEXT_NAMESPACE_OWNER, NamespaceActivity,
    REGISTRY_DB_PREFIX, REGISTRY_KEY, REGISTRY_LOCK_PREFIX, REGISTRY_STORE, STORE_META,
    STORE_OBJECTS, SharedNamespaceState, WRITER_LOCK_PREFIX, WebMutation, namespaces_map,
    oneshot_pair, resolve_oneshot, shared_state,
};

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
            super::idb::abort_tx_best_effort(&transaction);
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

pub(super) fn schedule_background_flush(namespace: &str) {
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

pub(super) async fn flush_scheduled_background(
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
    #[expect(
        clippy::let_underscore_must_use,
        reason = "background microtask flush records any failure in namespace state for subsequent operations"
    )]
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

pub(super) fn registry_db_name(root: &str) -> String {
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
        super::idb::abort_tx_best_effort(&transaction.tx);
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
    let raw = js_sys::Date::now();
    if !raw.is_finite() || raw < 1.0 {
        return 0;
    }
    let bits = raw.to_bits();
    let exp = u32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    let Some(shift) = exp.checked_sub(1023) else {
        return 0;
    };
    if shift >= 64 {
        return u64::MAX;
    }
    let mantissa = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
    if shift >= 52 {
        mantissa << (shift - 52)
    } else {
        mantissa >> (52 - shift)
    }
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
