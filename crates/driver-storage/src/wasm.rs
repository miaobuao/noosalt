//! Web (`wasm32`) strict-durability IndexedDB implementation of [`RawStorePort`].
//!
//! Durability, memory-boundedness, concurrency, and WASM lifecycle guarantees:
//! - RAII `Drop` guards unconditionally clear JS event handlers and abort unfinished transactions
//!   (zero WASM Closure UAF on error or cancellation) and close `IdbDatabase` on drop.
//! - Verifies `tx.durability === "strict"` on every write transaction (fail closed if unsupported).
//! - `onversionchange` closes the handle AND flips `closed` so subsequent reads/writes/flushes
//!   fail closed with `HalError::Closed`.
//! - Zero cold-boot hydration: `open` acquires the exclusive Web Lock and opens IndexedDB without
//!   loading KV values or blob payloads into WASM linear memory. All KV reads/scans/deletes and
//!   blob reads/existence checks run directly against IndexedDB on demand.
//! - Physical blob chunk byte lengths are maintained atomically in a compact `blob_meta` store
//!   (8 bytes per chunk) inside the same strict transaction as `blob_chunks`, so
//!   `list_blob_chunk_sizes` never reads blob payloads on boot.
//! - Serializes all IDB writes under an async `write_gate` (strict Persist-Before-Commit).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Poll, Waker};

use bytes::Bytes;
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use node_substrate::hal::{
    BlobChunkId, BlobChunkPage, HalError, HalFuture, KeyRange, KvNamespace, KvPage, KvWriteOp,
    PageCursor, RawStorePort, STORAGE_VERSION_V1, ScanDirection,
};
use send_wrapper::SendWrapper;
use tokio::sync::Mutex as AsyncMutex;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use web_sys::{
    Event, IdbDatabase, IdbFactory, IdbKeyRange, IdbOpenDbRequest, IdbRequest, IdbTransaction,
    IdbTransactionMode,
};

use crate::opfs_blobs::OpfsBlobStore;

const DB_PREFIX: &str = "spacekernel-rawstore:";
const LOCK_PREFIX: &str = "spacekernel-rawstore-writer:";
const REGISTRY_DB_PREFIX: &str = "spacekernel-registry:";
const REGISTRY_LOCK_PREFIX: &str = "spacekernel-registry-lock:";
const IDB_SCHEMA_VERSION: u32 = 1;
const STORE_KV: &str = "kv_store";
const STORE_BLOBS: &str = "blob_chunks";
const STORE_BLOB_META: &str = "blob_meta";
const STORE_REGISTRY: &str = "registry";
const REGISTRY_KEY: &str = "accounts";

struct DbCloseGuard(IdbDatabase);
impl Drop for DbCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct PendingLockClosures {
    _on_grant: Closure<dyn FnMut(JsValue) -> Promise>,
    _on_reject: Closure<dyn FnMut(JsValue)>,
}

struct WebLockCancelGuard {
    cancelled: Rc<Cell<bool>>,
    slot: Rc<RefCell<OneshotState<Function>>>,
    armed: bool,
}

impl Drop for WebLockCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancelled.set(true);
            if let Ok(mut g) = self.slot.try_borrow_mut()
                && let OneshotState::Ready(Ok(releaser)) =
                    std::mem::replace(&mut *g, OneshotState::Consumed)
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "Drop cannot propagate Web Locks releaser JS exceptions"
                )]
                let _ = releaser.call0(&JsValue::UNDEFINED);
            }
        }
    }
}

struct WebExclusiveLock {
    releaser: Function,
    _request: Promise,
}

impl Drop for WebExclusiveLock {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate Web Locks releaser JS exceptions"
        )]
        let _ = self.releaser.call0(&JsValue::UNDEFINED);
    }
}

async fn acquire_web_lock(
    lock_name: &str,
    if_available: bool,
) -> Result<WebExclusiveLock, HalError> {
    let global = js_sys::global();
    let navigator = Reflect::get(&global, &JsValue::from_str("navigator"))
        .map_err(|_| HalError::Store("navigator unavailable".into()))?;
    let locks = Reflect::get(&navigator, &JsValue::from_str("locks"))
        .map_err(|_| HalError::Store("navigator.locks unavailable".into()))?;
    if locks.is_null() || locks.is_undefined() {
        return Err(HalError::Store("Web Locks API unavailable".into()));
    }
    let request_fn = Reflect::get(&locks, &JsValue::from_str("request"))
        .and_then(|v| v.dyn_into::<Function>())
        .map_err(|_| HalError::Store("navigator.locks.request unavailable".into()))?;
    let options = Object::new();
    Reflect::set(
        &options,
        &JsValue::from_str("mode"),
        &JsValue::from_str("exclusive"),
    )
    .map_err(|_| HalError::Store("lock options failed".into()))?;
    if if_available {
        Reflect::set(
            &options,
            &JsValue::from_str("ifAvailable"),
            &JsValue::from_bool(true),
        )
        .map_err(|_| HalError::Store("lock options failed".into()))?;
    }

    let (slot, fut) = oneshot_pair::<Function>();
    let cancelled = Rc::new(Cell::new(false));
    let mut cancel_guard = WebLockCancelGuard {
        cancelled: Rc::clone(&cancelled),
        slot: Rc::clone(&slot),
        armed: true,
    };

    let cb_slot = Rc::clone(&slot);
    let cb_cancelled = Rc::clone(&cancelled);
    let callback = Closure::once(move |lock: JsValue| -> Promise {
        if cb_cancelled.get() {
            return Promise::resolve(&JsValue::UNDEFINED);
        }
        if lock.is_null() || lock.is_undefined() {
            resolve_oneshot(
                &cb_slot,
                Err(HalError::Busy(
                    "storage namespace locked by another tab".into(),
                )),
            );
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
        .and_then(|v| v.dyn_into::<Promise>())
        .map_err(|_| HalError::Store("navigator.locks.request failed".into()))?;
    let rej_slot = Rc::clone(&slot);
    let on_reject = Closure::once(move |_err: JsValue| {
        resolve_oneshot(&rej_slot, Err(HalError::Store("web lock rejected".into())));
    });
    let settled_promise = lock_promise.catch(&on_reject);

    // Keep both closures alive until `settled_promise` resolves/rejects, even if this Future is
    // cancelled/dropped early, avoiding WASM closure-dropped panics/UAF.
    let closures = PendingLockClosures {
        _on_grant: callback,
        _on_reject: on_reject,
    };
    wasm_bindgen_futures::spawn_local(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "background waiter only keeps JS lock callbacks alive until settlement"
        )]
        let _ = wasm_bindgen_futures::JsFuture::from(settled_promise).await;
        drop(closures);
    });

    let releaser = match fut.await {
        Ok(r) => {
            cancel_guard.armed = false;
            r
        }
        Err(err) => {
            cancel_guard.armed = false;
            return Err(err);
        }
    };
    Ok(WebExclusiveLock {
        releaser,
        _request: lock_promise,
    })
}

fn ensure_open(closed: &AtomicBool) -> Result<(), HalError> {
    if closed.load(Ordering::Acquire) {
        return Err(HalError::Closed);
    }
    Ok(())
}

enum WasmBlobBacking {
    Opfs(OpfsBlobStore),
    IdbFallback,
}

/// Web IndexedDB (`durability: "strict"`) + OPFS content-addressed [`RawStorePort`].
/// Acquires an exclusive Web Lock per namespace, closes cleanly on `versionchange`,
/// keeps ordered KV metadata in IndexedDB, stores content-addressed blob chunks in OPFS
/// (falling back to IndexedDB `blob_chunks` if OPFS is unavailable), and serializes every
/// batch/blob write under an async `write_gate`.
pub struct WasmIdbRawStore {
    db: SendWrapper<IdbDatabase>,
    blobs: SendWrapper<WasmBlobBacking>,
    _on_versionchange: SendWrapper<Closure<dyn FnMut(Event)>>,
    _lock: SendWrapper<WebExclusiveLock>,
    write_gate: AsyncMutex<()>,
    closed: Arc<AtomicBool>,
}

impl Drop for WasmIdbRawStore {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.db.set_onversionchange(None);
        self.db.close();
    }
}

async fn acquire_web_lock_with_microtask_retry(
    lock_name: &str,
) -> Result<WebExclusiveLock, HalError> {
    match acquire_web_lock(lock_name, true).await {
        Ok(lock) => Ok(lock),
        Err(HalError::Busy(_)) => {
            // Releasing a dropped `WebExclusiveLock` in the same tab resolves its JS Promise on
            // the microtask queue; drain microtasks once before failing closed as `Busy`.
            for _ in 0..2 {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "microtask yield promise always resolves"
                )]
                let _ = wasm_bindgen_futures::JsFuture::from(Promise::resolve(&JsValue::UNDEFINED))
                    .await;
            }
            acquire_web_lock(lock_name, true).await
        }
        Err(err) => Err(err),
    }
}

async fn request_persistent_storage_best_effort() {
    let global = js_sys::global();
    let Ok(navigator) = Reflect::get(&global, &JsValue::from_str("navigator")) else {
        return;
    };
    let Ok(storage) = Reflect::get(&navigator, &JsValue::from_str("storage")) else {
        return;
    };
    if storage.is_null() || storage.is_undefined() {
        return;
    }
    let Ok(persist_val) = Reflect::get(&storage, &JsValue::from_str("persist")) else {
        return;
    };
    let Ok(persist_fn) = persist_val.dyn_into::<Function>() else {
        return;
    };
    let Ok(call_val) = persist_fn.call0(&storage) else {
        return;
    };
    let Ok(promise) = call_val.dyn_into::<Promise>() else {
        return;
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "navigator.storage.persist() is best-effort and may be declined by browser policy"
    )]
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

impl WasmIdbRawStore {
    /// Opens or creates the IndexedDB + OPFS store for `namespace` under an exclusive Web Lock
    /// without loading KV values or blob payloads into WASM linear memory.
    pub async fn open(namespace: &str) -> Result<Self, HalError> {
        let lock_name = format!("{LOCK_PREFIX}{namespace}");
        let lock = acquire_web_lock_with_microtask_retry(&lock_name).await?;
        let name = format!("{DB_PREFIX}{namespace}");
        let db = open_idb(&name).await?;
        let blobs = match OpfsBlobStore::try_open(namespace).await? {
            Some(opfs) => WasmBlobBacking::Opfs(opfs),
            None => WasmBlobBacking::IdbFallback,
        };
        let closed = Arc::new(AtomicBool::new(false));
        let db_for_vc = db.clone();
        let closed_for_vc = Arc::clone(&closed);
        let on_versionchange = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
            closed_for_vc.store(true, Ordering::Release);
            db_for_vc.close();
        });
        db.set_onversionchange(Some(on_versionchange.as_ref().unchecked_ref()));
        request_persistent_storage_best_effort().await;
        Ok(Self {
            db: SendWrapper::new(db),
            blobs: SendWrapper::new(blobs),
            _on_versionchange: SendWrapper::new(on_versionchange),
            _lock: SendWrapper::new(lock),
            write_gate: AsyncMutex::new(()),
            closed,
        })
    }
}

type BlockedTimerSlot = Rc<RefCell<Option<(JsValue, Closure<dyn FnMut()>)>>>;

struct DeleteReqGuard {
    req: IdbOpenDbRequest,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
    _on_blocked: Closure<dyn FnMut(Event)>,
    blocked_timer: BlockedTimerSlot,
}

fn clear_blocked_timer(blocked_timer: &BlockedTimerSlot) {
    if let Ok(mut slot) = blocked_timer.try_borrow_mut()
        && let Some((id, _cb)) = slot.take()
        && let Ok(clear_val) = Reflect::get(&js_sys::global(), &JsValue::from_str("clearTimeout"))
        && let Ok(clear_fn) = clear_val.dyn_into::<Function>()
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate clearTimeout JS exceptions"
        )]
        let _ = clear_fn.call1(&js_sys::global(), &id);
    }
}

fn make_blocked_handler<T: 'static>(
    slot: Rc<RefCell<OneshotState<T>>>,
    blocked_timer: BlockedTimerSlot,
    message: &'static str,
) -> Closure<dyn FnMut(Event)> {
    Closure::<dyn FnMut(Event)>::new(move |_| {
        if let Ok(mut guard) = blocked_timer.try_borrow_mut() {
            if guard.is_some() {
                return;
            }
            let global = js_sys::global();
            if let Ok(set_timeout_val) = Reflect::get(&global, &JsValue::from_str("setTimeout"))
                && let Ok(set_timeout) = set_timeout_val.dyn_into::<Function>()
            {
                let timeout_slot = Rc::clone(&slot);
                let cb = Closure::once(move || {
                    resolve_oneshot(&timeout_slot, Err(HalError::Busy(message.into())));
                });
                if let Ok(id) = set_timeout.call2(
                    &global,
                    cb.as_ref().unchecked_ref(),
                    &JsValue::from(5_000_i32),
                ) {
                    *guard = Some((id, cb));
                    return;
                }
            }
        }
        resolve_oneshot(&slot, Err(HalError::Busy(message.into())));
    })
}

fn is_quota_exceeded_js(err: &JsValue) -> bool {
    Reflect::get(err, &JsValue::from_str("name"))
        .ok()
        .and_then(|v| v.as_string())
        .as_deref()
        == Some("QuotaExceededError")
}

impl Drop for DeleteReqGuard {
    fn drop(&mut self) {
        self.req.set_onsuccess(None);
        self.req.set_onerror(None);
        self.req.set_onblocked(None);
        clear_blocked_timer(&self.blocked_timer);
    }
}

async fn sleep_macrotask_ms(ms: i32) {
    let global = js_sys::global();
    let Ok(set_timeout_val) = Reflect::get(&global, &JsValue::from_str("setTimeout")) else {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "microtask yield promise always resolves"
        )]
        let _ = wasm_bindgen_futures::JsFuture::from(Promise::resolve(&JsValue::UNDEFINED)).await;
        return;
    };
    let Ok(set_timeout) = set_timeout_val.dyn_into::<Function>() else {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "microtask yield promise always resolves"
        )]
        let _ = wasm_bindgen_futures::JsFuture::from(Promise::resolve(&JsValue::UNDEFINED)).await;
        return;
    };
    let (slot, fut) = oneshot_pair::<()>();
    let cb_slot = Rc::clone(&slot);
    let cb = Closure::once(move || {
        resolve_oneshot(&cb_slot, Ok(()));
    });
    let timer_id = set_timeout
        .call2(&global, cb.as_ref().unchecked_ref(), &JsValue::from(ms))
        .ok();
    struct TimeoutCancelGuard {
        timer_id: Option<JsValue>,
        _cb: Closure<dyn FnMut()>,
    }
    impl Drop for TimeoutCancelGuard {
        fn drop(&mut self) {
            if let Some(id) = self.timer_id.take()
                && let Ok(clear_val) =
                    Reflect::get(&js_sys::global(), &JsValue::from_str("clearTimeout"))
                && let Ok(clear_fn) = clear_val.dyn_into::<Function>()
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "Drop cannot propagate clearTimeout JS exceptions"
                )]
                let _ = clear_fn.call1(&js_sys::global(), &id);
            }
        }
    }
    let mut guard = TimeoutCancelGuard { timer_id, _cb: cb };
    if guard.timer_id.is_some() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "macrotask timer resolves with Ok(())"
        )]
        let _ = fut.await;
        guard.timer_id = None;
    }
}

async fn acquire_web_lock_for_destroy(lock_name: &str) -> Result<WebExclusiveLock, HalError> {
    // Closing an account node cancels same-worker background tasks that drop `WasmIdbRawStore`
    // on subsequent event-loop turns. Wait briefly across macrotasks before failing as `Busy`.
    const MAX_ATTEMPTS: usize = 40;
    const RETRY_DELAY_MS: i32 = 50;
    for attempt in 0..MAX_ATTEMPTS {
        match acquire_web_lock_with_microtask_retry(lock_name).await {
            Ok(lock) => return Ok(lock),
            Err(HalError::Busy(_)) if attempt + 1 < MAX_ATTEMPTS => {
                sleep_macrotask_ms(RETRY_DELAY_MS).await;
            }
            Err(err) => return Err(err),
        }
    }
    acquire_web_lock(lock_name, true).await
}

/// Deletes the OPFS blobs and IndexedDB database backing `namespace` under an exclusive Web Lock.
pub async fn destroy_namespace(namespace: &str) -> Result<(), HalError> {
    let lock_name = format!("{LOCK_PREFIX}{namespace}");
    let _lock = acquire_web_lock_for_destroy(&lock_name).await?;
    OpfsBlobStore::destroy_namespace(namespace).await;
    let factory = idb_factory()?;
    let db_name = format!("{DB_PREFIX}{namespace}");
    let req: IdbOpenDbRequest = factory
        .delete_database(&db_name)
        .map_err(|_| HalError::Store("indexedDB deleteDatabase failed".into()))?;
    let (slot, fut) = oneshot_pair::<()>();
    let blocked_timer: BlockedTimerSlot = Rc::new(RefCell::new(None));
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot_ok, Ok(()));
    });
    let slot_err = Rc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(
            &slot_err,
            Err(HalError::Store("indexedDB deleteDatabase error".into())),
        );
    });
    let slot_blocked = Rc::clone(&slot);
    let timer_slot = Rc::clone(&blocked_timer);
    let on_blocked = Closure::<dyn FnMut(Event)>::new(move |_| {
        // Because we already hold the exclusive Web Lock for `namespace`, a transient `onblocked`
        // event is usually Chromium's IndexedDB thread finishing our own just-closed `db.close()`.
        // Give it a bounded grace window to fire `onsuccess` before failing closed as `Busy`.
        if let Ok(mut guard) = timer_slot.try_borrow_mut() {
            if guard.is_some() {
                return;
            }
            let global = js_sys::global();
            if let Ok(set_timeout_val) = Reflect::get(&global, &JsValue::from_str("setTimeout"))
                && let Ok(set_timeout) = set_timeout_val.dyn_into::<Function>()
            {
                let timeout_slot = Rc::clone(&slot_blocked);
                let cb = Closure::once(move || {
                    resolve_oneshot(
                        &timeout_slot,
                        Err(HalError::Busy(
                            "indexedDB deleteDatabase blocked by another tab".into(),
                        )),
                    );
                });
                if let Ok(id) = set_timeout.call2(
                    &global,
                    cb.as_ref().unchecked_ref(),
                    &JsValue::from(5_000_i32),
                ) {
                    *guard = Some((id, cb));
                    return;
                }
            }
        }
        resolve_oneshot(
            &slot_blocked,
            Err(HalError::Busy(
                "indexedDB deleteDatabase blocked by another tab".into(),
            )),
        );
    });
    req.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    req.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    req.set_onblocked(Some(on_blocked.as_ref().unchecked_ref()));
    let _guard = DeleteReqGuard {
        req,
        _on_success: on_success,
        _on_error: on_error,
        _on_blocked: on_blocked,
        blocked_timer,
    };
    fut.await
}

async fn open_registry_idb(root_key: &str) -> Result<DbCloseGuard, HalError> {
    let factory = idb_factory()?;
    let name = format!("{REGISTRY_DB_PREFIX}{root_key}");
    let request: IdbOpenDbRequest = factory
        .open_with_u32(&name, IDB_SCHEMA_VERSION)
        .map_err(|_| HalError::Store("registry indexedDB open failed".into()))?;
    let req_up = request.clone();
    let on_upgrade = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if let Ok(res) = req_up.result()
            && let Ok(db) = res.dyn_into::<IdbDatabase>()
            && !db.object_store_names().contains(STORE_REGISTRY)
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "IDB onupgradeneeded callback cannot propagate errors"
            )]
            let _ = db.create_object_store(STORE_REGISTRY);
        }
    });
    request.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));
    let (slot, fut) = oneshot_pair::<IdbDatabase>();
    let req_ok = request.clone();
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        let res = req_ok
            .result()
            .and_then(|v| v.dyn_into::<IdbDatabase>())
            .map_err(|_| HalError::Store("registry indexedDB open result invalid".into()));
        resolve_oneshot(&slot_ok, res);
    });
    let req_err = request.clone();
    let slot_err = Rc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(
            &slot_err,
            Err(idb_open_error_to_hal(
                &req_err,
                "registry indexedDB open error",
            )),
        );
    });
    let blocked_timer: BlockedTimerSlot = Rc::new(RefCell::new(None));
    let on_blocked = make_blocked_handler(
        Rc::clone(&slot),
        Rc::clone(&blocked_timer),
        "registry indexedDB open blocked by another tab",
    );
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    request.set_onblocked(Some(on_blocked.as_ref().unchecked_ref()));
    let _guard = OpenReqGuard {
        req: request,
        _on_upgrade: on_upgrade,
        _on_success: on_success,
        _on_error: on_error,
        _on_blocked: on_blocked,
        blocked_timer,
    };
    Ok(DbCloseGuard(fut.await?))
}

/// Reads opaque workspace registry bytes from strict IndexedDB under a Web Lock.
pub async fn read_web_registry(root_key: &str) -> Result<Option<Vec<u8>>, HalError> {
    let lock_name = format!("{REGISTRY_LOCK_PREFIX}{root_key}");
    let _lock = acquire_web_lock(&lock_name, false).await?;
    let db_guard = open_registry_idb(root_key).await?;
    let tx = db_guard
        .0
        .transaction_with_str_and_mode(STORE_REGISTRY, IdbTransactionMode::Readonly)
        .map_err(|_| HalError::Store("registry readonly tx failed".into()))?;
    let observed = ObservedTx::new(tx);
    let store = observed
        .tx()
        .object_store(STORE_REGISTRY)
        .map_err(|_| HalError::Store("registry store missing".into()))?;
    let (_req_guard, req_fut) = observe_request(
        store
            .get(&JsValue::from_str(REGISTRY_KEY))
            .map_err(|_| HalError::Store("registry get failed".into()))?,
    );
    let val = req_fut.await;
    observed.finish().await?;
    let js_val = val?;
    if js_val.is_null() || js_val.is_undefined() {
        return Ok(None);
    }
    let arr = js_val
        .dyn_into::<Uint8Array>()
        .map_err(|_| HalError::Store("corrupt registry bytes".into()))?;
    Ok(Some(arr.to_vec()))
}

/// Persists opaque workspace registry bytes into strict IndexedDB under a Web Lock.
pub async fn write_web_registry(root_key: &str, bytes: &[u8]) -> Result<(), HalError> {
    let lock_name = format!("{REGISTRY_LOCK_PREFIX}{root_key}");
    let _lock = acquire_web_lock(&lock_name, false).await?;
    let db_guard = open_registry_idb(root_key).await?;
    let owned = bytes.to_vec();
    run_strict_write_tx_stores(&db_guard.0, &[STORE_REGISTRY], move |tx| {
        let store = tx.object_store(STORE_REGISTRY)?;
        let k = JsValue::from_str(REGISTRY_KEY);
        let v = Uint8Array::from(owned.as_slice());
        let _req = store.put_with_key(&v.into(), &k)?;
        Ok(())
    })
    .await
}

fn encode_kv_idb_key(ns: KvNamespace, key: &[u8]) -> String {
    match ns {
        KvNamespace::Kernel(b) => format!("k:{b:02x}:{}", hex::encode(key)),
        KvNamespace::Fabric(b) => format!("f:{b:02x}:{}", hex::encode(key)),
        KvNamespace::TransportSecret => format!("t:00:{}", hex::encode(key)),
    }
}

/// Exclusive upper bound covering every lowercase-hex encoded key starting with `prefix_str`.
/// Since `'g'` strictly exceeds `'f'` (highest lowercase hex digit), no sibling prefix or
/// namespace can fall below `format!("{prefix_str}g")`.
fn kv_prefix_exclusive_upper_bound(prefix_str: &str) -> String {
    format!("{prefix_str}g")
}

fn decode_kv_idb_key(raw: &str) -> Result<(KvNamespace, Vec<u8>), HalError> {
    let mut parts = raw.splitn(3, ':');
    let kind = parts
        .next()
        .ok_or_else(|| HalError::Corrupt("missing kv key kind".into()))?;
    let bucket_hex = parts
        .next()
        .ok_or_else(|| HalError::Corrupt("missing kv key bucket".into()))?;
    let key_hex = parts
        .next()
        .ok_or_else(|| HalError::Corrupt("missing kv key body".into()))?;
    let bucket = u8::from_str_radix(bucket_hex, 16)
        .map_err(|_| HalError::Corrupt("invalid kv bucket hex".into()))?;
    let ns = match kind {
        "k" => KvNamespace::Kernel(bucket),
        "f" => KvNamespace::Fabric(bucket),
        "t" if bucket == 0 => KvNamespace::TransportSecret,
        _ => return Err(HalError::Corrupt("unknown kv namespace prefix".into())),
    };
    let key = hex::decode(key_hex).map_err(|_| HalError::Corrupt("invalid kv key hex".into()))?;
    Ok((ns, key))
}

fn decode_blob_id_hex(raw: &str) -> Result<BlobChunkId, HalError> {
    let bytes = hex::decode(raw).map_err(|_| HalError::Corrupt("invalid blob id hex".into()))?;
    let arr32: [u8; 32] = bytes
        .try_into()
        .map_err(|_| HalError::Corrupt("invalid blob id len".into()))?;
    Ok(BlobChunkId::from_bytes(arr32))
}

fn decode_blob_size_bytes(val: JsValue) -> Result<u64, HalError> {
    let arr = val
        .dyn_into::<Uint8Array>()
        .map_err(|_| HalError::Corrupt("corrupt non-Uint8Array value in IDB blob_meta".into()))?;
    let raw = arr.to_vec();
    let fixed: [u8; 8] = raw
        .try_into()
        .map_err(|_| HalError::Corrupt("corrupt blob_meta length".into()))?;
    Ok(u64::from_le_bytes(fixed))
}

fn js_count_to_u64(val: &JsValue) -> Result<u64, HalError> {
    let n = val
        .as_f64()
        .ok_or_else(|| HalError::Corrupt("expected numeric IDB count".into()))?;
    if !n.is_finite() || n < 0.0 || n.fract() != 0.0 {
        return Err(HalError::Corrupt("invalid numeric IDB count".into()));
    }
    format!("{n:.0}")
        .parse::<u64>()
        .map_err(|_| HalError::Corrupt("out-of-range IDB count".into()))
}

struct OpenReqGuard {
    req: IdbOpenDbRequest,
    _on_upgrade: Closure<dyn FnMut(Event)>,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
    _on_blocked: Closure<dyn FnMut(Event)>,
    blocked_timer: BlockedTimerSlot,
}

impl Drop for OpenReqGuard {
    fn drop(&mut self) {
        self.req.set_onupgradeneeded(None);
        self.req.set_onsuccess(None);
        self.req.set_onerror(None);
        self.req.set_onblocked(None);
        clear_blocked_timer(&self.blocked_timer);
    }
}

struct ReqGuard {
    req: IdbRequest,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
}

impl Drop for ReqGuard {
    fn drop(&mut self) {
        self.req.set_onsuccess(None);
        self.req.set_onerror(None);
    }
}

/// Unified RAII IndexedDB transaction observer: aborts on drop unless `finish()` completes.
struct ObservedTx {
    tx: IdbTransaction,
    settled: bool,
    slot: Rc<RefCell<OneshotState<()>>>,
    _on_complete: Closure<dyn FnMut(Event)>,
    _on_abort: Closure<dyn FnMut(Event)>,
}

fn dom_error_name(target: &JsValue) -> Option<String> {
    let err = Reflect::get(target, &JsValue::from_str("error")).ok()?;
    if err.is_null() || err.is_undefined() {
        return None;
    }
    Reflect::get(&err, &JsValue::from_str("name"))
        .ok()
        .and_then(|v| v.as_string())
}

impl ObservedTx {
    fn new(tx: IdbTransaction) -> Self {
        let slot = Rc::new(RefCell::new(OneshotState::Pending(None)));
        let slot_ok = Rc::clone(&slot);
        let on_complete = Closure::<dyn FnMut(Event)>::new(move |_| {
            resolve_oneshot(&slot_ok, Ok(()));
        });
        let slot_err = Rc::clone(&slot);
        let tx_for_abort = tx.clone();
        let on_abort = Closure::<dyn FnMut(Event)>::new(move |_| {
            let err = match dom_error_name(tx_for_abort.as_ref()).as_deref() {
                Some("QuotaExceededError") => HalError::DiskFull("indexedDB quota exceeded".into()),
                Some(name) => HalError::Store(format!("idb tx aborted: {name}")),
                None => HalError::Store("idb tx aborted".into()),
            };
            resolve_oneshot(&slot_err, Err(err));
        });
        tx.set_oncomplete(Some(on_complete.as_ref().unchecked_ref()));
        tx.set_onabort(Some(on_abort.as_ref().unchecked_ref()));
        Self {
            tx,
            settled: false,
            slot,
            _on_complete: on_complete,
            _on_abort: on_abort,
        }
    }

    fn tx(&self) -> &IdbTransaction {
        &self.tx
    }

    async fn finish(mut self) -> Result<(), HalError> {
        let res = poll_oneshot(&self.slot).await;
        self.settled = true;
        res
    }
}

impl Drop for ObservedTx {
    fn drop(&mut self) {
        self.tx.set_oncomplete(None);
        self.tx.set_onabort(None);
        if !self.settled {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "idb abort throws if transaction already settled"
            )]
            let _ = self.tx.abort();
        }
    }
}

/// Strict 3-state single-use oneshot cell: eliminates `(Some(val), Some(waker))` and post-consumption stalls.
enum OneshotState<T> {
    Pending(Option<Waker>),
    Ready(Result<T, HalError>),
    Consumed,
}

async fn poll_oneshot<T>(slot: &Rc<RefCell<OneshotState<T>>>) -> Result<T, HalError> {
    let reader = Rc::clone(slot);
    poll_fn(move |cx| {
        let mut guard = reader.borrow_mut();
        match std::mem::replace(&mut *guard, OneshotState::Consumed) {
            OneshotState::Ready(val) => Poll::Ready(val),
            OneshotState::Pending(_) => {
                *guard = OneshotState::Pending(Some(cx.waker().clone()));
                Poll::Pending
            }
            OneshotState::Consumed => Poll::Ready(Err(HalError::Store(
                "oneshot polled after completion".into(),
            ))),
        }
    })
    .await
}

fn oneshot_pair<T>() -> (
    Rc<RefCell<OneshotState<T>>>,
    impl std::future::Future<Output = Result<T, HalError>>,
) {
    let slot = Rc::new(RefCell::new(OneshotState::Pending(None)));
    let reader = Rc::clone(&slot);
    let fut = async move { poll_oneshot(&reader).await };
    (slot, fut)
}

fn resolve_oneshot<T>(slot: &Rc<RefCell<OneshotState<T>>>, val: Result<T, HalError>) {
    let waker = {
        let mut guard = slot.borrow_mut();
        match &mut *guard {
            OneshotState::Pending(w) => {
                let waker = w.take();
                *guard = OneshotState::Ready(val);
                waker
            }
            OneshotState::Ready(_) | OneshotState::Consumed => None,
        }
    };
    if let Some(w) = waker {
        w.wake();
    }
}

fn observe_request(
    req: IdbRequest,
) -> (
    ReqGuard,
    impl std::future::Future<Output = Result<JsValue, HalError>>,
) {
    let (slot, fut) = oneshot_pair::<JsValue>();
    let req_ok = req.clone();
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        let res = req_ok
            .result()
            .map_err(|_| HalError::Store("idb request result error".into()));
        resolve_oneshot(&slot_ok, res);
    });
    let slot_err = Rc::clone(&slot);
    let req_err = req.clone();
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        let err = match dom_error_name(req_err.as_ref()).as_deref() {
            Some("QuotaExceededError") => HalError::DiskFull("indexedDB quota exceeded".into()),
            Some(name) => HalError::Store(format!("idb request error: {name}")),
            None => HalError::Store("idb request error".into()),
        };
        resolve_oneshot(&slot_err, Err(err));
    });
    req.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    req.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    (
        ReqGuard {
            req,
            _on_success: on_success,
            _on_error: on_error,
        },
        fut,
    )
}

type RawIdbKvList = Vec<(String, Vec<u8>)>;

fn observe_backward_cursor_request(
    req: IdbRequest,
    fetch_limit: usize,
) -> (
    ReqGuard,
    impl std::future::Future<Output = Result<RawIdbKvList, HalError>>,
) {
    let (slot, fut) = oneshot_pair::<RawIdbKvList>();
    let collected: Rc<RefCell<RawIdbKvList>> =
        Rc::new(RefCell::new(Vec::with_capacity(fetch_limit.min(256))));
    let req_ok = req.clone();
    let slot_ok = Rc::clone(&slot);
    let col_ok = Rc::clone(&collected);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        let cursor_val = match req_ok.result() {
            Ok(v) => v,
            Err(_) => {
                resolve_oneshot(
                    &slot_ok,
                    Err(HalError::Store("idb cursor result error".into())),
                );
                return;
            }
        };
        if cursor_val.is_null() || cursor_val.is_undefined() {
            let out = std::mem::take(&mut *col_ok.borrow_mut());
            resolve_oneshot(&slot_ok, Ok(out));
            return;
        }
        let Some(k_str) = Reflect::get(&cursor_val, &JsValue::from_str("key"))
            .ok()
            .and_then(|v| v.as_string())
        else {
            resolve_oneshot(
                &slot_ok,
                Err(HalError::Corrupt(
                    "corrupt non-string key in IDB kv_store cursor".into(),
                )),
            );
            return;
        };
        let Some(arr) = Reflect::get(&cursor_val, &JsValue::from_str("value"))
            .ok()
            .and_then(|v| v.dyn_into::<Uint8Array>().ok())
        else {
            resolve_oneshot(
                &slot_ok,
                Err(HalError::Corrupt(
                    "corrupt non-Uint8Array value in IDB kv_store cursor".into(),
                )),
            );
            return;
        };
        let done = {
            let mut buf = col_ok.borrow_mut();
            buf.push((k_str, arr.to_vec()));
            buf.len() >= fetch_limit
        };
        if done {
            let out = std::mem::take(&mut *col_ok.borrow_mut());
            resolve_oneshot(&slot_ok, Ok(out));
            return;
        }
        let cont_res = Reflect::get(&cursor_val, &JsValue::from_str("continue"))
            .and_then(|f| f.dyn_into::<Function>())
            .and_then(|f| f.call0(&cursor_val));
        if cont_res.is_err() {
            resolve_oneshot(
                &slot_ok,
                Err(HalError::Store("idb cursor continue failed".into())),
            );
        }
    });
    let slot_err = Rc::clone(&slot);
    let req_err = req.clone();
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        let err = match dom_error_name(req_err.as_ref()).as_deref() {
            Some("QuotaExceededError") => HalError::DiskFull("indexedDB quota exceeded".into()),
            Some(name) => HalError::Store(format!("idb cursor error: {name}")),
            None => HalError::Store("idb cursor error".into()),
        };
        resolve_oneshot(&slot_err, Err(err));
    });
    req.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    req.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    (
        ReqGuard {
            req,
            _on_success: on_success,
            _on_error: on_error,
        },
        fut,
    )
}

fn idb_open_error_to_hal(req: &IdbOpenDbRequest, fallback: &str) -> HalError {
    if dom_error_name(req.as_ref()).as_deref() == Some("VersionError") {
        return HalError::VersionTooNew {
            found: None,
            supported: STORAGE_VERSION_V1,
        };
    }
    HalError::Store(fallback.into())
}

fn idb_factory() -> Result<IdbFactory, HalError> {
    let global = js_sys::global();
    let val = Reflect::get(&global, &JsValue::from_str("indexedDB"))
        .map_err(|_| HalError::Store("indexedDB unavailable".into()))?;
    if val.is_null() || val.is_undefined() {
        return Err(HalError::Store("indexedDB absent".into()));
    }
    val.dyn_into::<IdbFactory>()
        .map_err(|_| HalError::Store("indexedDB invalid type".into()))
}

async fn open_idb(name: &str) -> Result<IdbDatabase, HalError> {
    let factory = idb_factory()?;
    let request: IdbOpenDbRequest = factory
        .open_with_u32(name, IDB_SCHEMA_VERSION)
        .map_err(|_| HalError::Store("indexedDB open failed".into()))?;

    let req_up = request.clone();
    let on_upgrade = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if let Ok(res) = req_up.result()
            && let Ok(db) = res.dyn_into::<IdbDatabase>()
        {
            let existing = db.object_store_names();
            for s in [STORE_KV, STORE_BLOBS, STORE_BLOB_META] {
                if !existing.contains(s) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "IDB onupgradeneeded callback cannot propagate errors"
                    )]
                    let _ = db.create_object_store(s);
                }
            }
        }
    });
    request.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));

    let (slot, fut) = oneshot_pair::<IdbDatabase>();
    let req_ok = request.clone();
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        let res = req_ok
            .result()
            .and_then(|v| v.dyn_into::<IdbDatabase>())
            .map_err(|_| HalError::Store("indexedDB open result invalid".into()));
        resolve_oneshot(&slot_ok, res);
    });
    let req_err = request.clone();
    let slot_err = Rc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(
            &slot_err,
            Err(idb_open_error_to_hal(&req_err, "indexedDB open error")),
        );
    });
    let blocked_timer: BlockedTimerSlot = Rc::new(RefCell::new(None));
    let on_blocked = make_blocked_handler(
        Rc::clone(&slot),
        Rc::clone(&blocked_timer),
        "indexedDB open blocked by another tab",
    );
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    request.set_onblocked(Some(on_blocked.as_ref().unchecked_ref()));

    let _guard = OpenReqGuard {
        req: request,
        _on_upgrade: on_upgrade,
        _on_success: on_success,
        _on_error: on_error,
        _on_blocked: on_blocked,
        blocked_timer,
    };
    fut.await
}

fn open_strict_write_tx(db: &IdbDatabase, store_names: &[&str]) -> Result<ObservedTx, HalError> {
    let stores = Array::new();
    for name in store_names {
        stores.push(&JsValue::from_str(name));
    }
    let tx_fn = Reflect::get(db, &JsValue::from_str("transaction"))
        .and_then(|v| v.dyn_into::<Function>())
        .map_err(|_| HalError::Store("idb transaction method unavailable".into()))?;
    let opts = Object::new();
    Reflect::set(
        &opts,
        &JsValue::from_str("durability"),
        &JsValue::from_str("strict"),
    )
    .map_err(|_| HalError::Store("idb options failed".into()))?;
    let tx = tx_fn
        .call3(db, &stores, &JsValue::from_str("readwrite"), &opts)
        .and_then(|v| v.dyn_into::<IdbTransaction>())
        .map_err(|_| HalError::Store("idb readwrite strict tx failed".into()))?;
    let is_strict = Reflect::get(&tx, &JsValue::from_str("durability"))
        .ok()
        .and_then(|v| v.as_string())
        .as_deref()
        == Some("strict");
    if !is_strict {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "idb abort may throw if transaction already terminated"
        )]
        let _ = tx.abort();
        return Err(HalError::Store(
            "browser IndexedDB does not support strict durability".into(),
        ));
    }
    Ok(ObservedTx::new(tx))
}

async fn run_strict_write_tx_stores(
    db: &IdbDatabase,
    store_names: &[&str],
    submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
) -> Result<(), HalError> {
    let observed = open_strict_write_tx(db, store_names)?;
    if let Err(js_err) = submit(observed.tx()) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "idb abort may throw if transaction already terminated"
        )]
        let _ = observed.tx().abort();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "aborted transaction finish result is intentionally discarded to return submission error"
        )]
        let _ = observed.finish().await;
        if is_quota_exceeded_js(&js_err) {
            return Err(HalError::DiskFull("indexedDB quota exceeded".into()));
        }
        return Err(HalError::Store("idb tx request submission failed".into()));
    }
    observed.finish().await
}

async fn read_kv_from_idb(
    db: &IdbDatabase,
    ns: KvNamespace,
    key: &[u8],
) -> Result<Option<Bytes>, HalError> {
    let tx = db
        .transaction_with_str_and_mode(STORE_KV, IdbTransactionMode::Readonly)
        .map_err(|_| HalError::Store("idb readonly kv tx failed".into()))?;
    let observed = ObservedTx::new(tx);
    let store = observed
        .tx()
        .object_store(STORE_KV)
        .map_err(|_| HalError::Store("kv_store missing".into()))?;
    let k = JsValue::from_str(&encode_kv_idb_key(ns, key));
    let (_g, req_fut) = observe_request(
        store
            .get(&k)
            .map_err(|_| HalError::Store("kv get failed".into()))?,
    );
    let val = req_fut.await?;
    observed.finish().await?;
    if val.is_null() || val.is_undefined() {
        return Ok(None);
    }
    let u8arr = val
        .dyn_into::<Uint8Array>()
        .map_err(|_| HalError::Corrupt("corrupt non-Uint8Array value in IDB kv_store".into()))?;
    Ok(Some(Bytes::from(u8arr.to_vec())))
}

async fn read_blob_chunk_from_idb(
    db: &IdbDatabase,
    id: BlobChunkId,
) -> Result<Option<Bytes>, HalError> {
    let tx = db
        .transaction_with_str_and_mode(STORE_BLOBS, IdbTransactionMode::Readonly)
        .map_err(|_| HalError::Store("idb readonly blob tx failed".into()))?;
    let observed = ObservedTx::new(tx);
    let store = observed
        .tx()
        .object_store(STORE_BLOBS)
        .map_err(|_| HalError::Store("blob_chunks missing".into()))?;
    let k = JsValue::from_str(&hex::encode(id.as_bytes()));
    let (_g, req_fut) = observe_request(
        store
            .get(&k)
            .map_err(|_| HalError::Store("blob get failed".into()))?,
    );
    let val = req_fut.await?;
    observed.finish().await?;
    if val.is_null() || val.is_undefined() {
        return Ok(None);
    }
    let u8arr = val
        .dyn_into::<Uint8Array>()
        .map_err(|_| HalError::Corrupt("corrupt non-Uint8Array value in IDB blob_chunks".into()))?;
    Ok(Some(Bytes::from(u8arr.to_vec())))
}

async fn list_blob_ids_from_idb(db: &IdbDatabase) -> Result<Vec<BlobChunkId>, HalError> {
    let tx = db
        .transaction_with_str_and_mode(STORE_BLOBS, IdbTransactionMode::Readonly)
        .map_err(|_| HalError::Store("idb readonly blob list tx failed".into()))?;
    let observed = ObservedTx::new(tx);
    let store = observed
        .tx()
        .object_store(STORE_BLOBS)
        .map_err(|_| HalError::Store("blob_chunks missing".into()))?;
    let (_g, req_fut) = observe_request(
        store
            .get_all_keys()
            .map_err(|_| HalError::Store("blob get_all_keys failed".into()))?,
    );
    let keys_val = req_fut.await?;
    observed.finish().await?;
    let keys = Array::from(&keys_val);
    let mut out = Vec::new();
    for i in 0..keys.length() {
        let k_str = keys
            .get(i)
            .as_string()
            .ok_or_else(|| HalError::Corrupt("corrupt non-string key in IDB blob_chunks".into()))?;
        out.push(decode_blob_id_hex(&k_str)?);
    }
    Ok(out)
}

async fn estimate_browser_available_bytes() -> Option<u64> {
    let global = js_sys::global();
    let navigator = Reflect::get(&global, &JsValue::from_str("navigator")).ok()?;
    let storage = Reflect::get(&navigator, &JsValue::from_str("storage")).ok()?;
    if storage.is_null() || storage.is_undefined() {
        return None;
    }
    let estimate_fn = Reflect::get(&storage, &JsValue::from_str("estimate"))
        .ok()?
        .dyn_into::<Function>()
        .ok()?;
    let promise = estimate_fn
        .call0(&storage)
        .ok()?
        .dyn_into::<Promise>()
        .ok()?;
    let result = wasm_bindgen_futures::JsFuture::from(promise).await.ok()?;
    let quota = Reflect::get(&result, &JsValue::from_str("quota"))
        .ok()?
        .as_f64()?;
    let usage = Reflect::get(&result, &JsValue::from_str("usage"))
        .ok()?
        .as_f64()?;
    if !quota.is_finite() || !usage.is_finite() || quota < 0.0 || usage < 0.0 {
        return None;
    }
    let remaining = (quota - usage).max(0.0).floor();
    if remaining >= u64::MAX as f64 {
        Some(u64::MAX)
    } else {
        format!("{remaining:.0}").parse::<u64>().ok()
    }
}

impl RawStorePort for WasmIdbRawStore {
    fn commit_batch(&self, ops: Vec<KvWriteOp>) -> HalFuture<'_, Result<(), HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            if ops.is_empty() {
                return Ok(());
            }
            let _write_guard = self.write_gate.lock().await;
            ensure_open(&self.closed)?;
            run_strict_write_tx_stores(&self.db, &[STORE_KV], move |tx| {
                let store = tx.object_store(STORE_KV)?;
                for op in ops {
                    match op {
                        KvWriteOp::Put { ns, key, value } => {
                            let k = JsValue::from_str(&encode_kv_idb_key(ns, &key));
                            let v = Uint8Array::from(value.as_ref());
                            let _req = store.put_with_key(&v.into(), &k)?;
                        }
                        KvWriteOp::Delete { ns, key } => {
                            let k = JsValue::from_str(&encode_kv_idb_key(ns, &key));
                            let _req = store.delete(&k)?;
                        }
                    }
                }
                Ok(())
            })
            .await
        });
        Box::pin(fut)
    }

    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        // Every write already completes a serialized IndexedDB `durability: "strict"` transaction.
        Box::pin(async move {
            let _write_guard = self.write_gate.lock().await;
            ensure_open(&self.closed)?;
            Ok(())
        })
    }

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let key_owned = key.to_vec();
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            read_kv_from_idb(&self.db, ns, &key_owned).await
        });
        Box::pin(fut)
    }

    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        let keys_owned = keys.to_vec();
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            if keys_owned.is_empty() {
                return Ok(Vec::new());
            }
            let tx = self
                .db
                .transaction_with_str_and_mode(STORE_KV, IdbTransactionMode::Readonly)
                .map_err(|_| HalError::Store("idb readonly multi_get tx failed".into()))?;
            let observed = ObservedTx::new(tx);
            let store = observed
                .tx()
                .object_store(STORE_KV)
                .map_err(|_| HalError::Store("kv_store missing".into()))?;

            // Queue ALL requests synchronously before awaiting any of them to prevent IDB auto-commit.
            let mut pending = Vec::new();
            for key in &keys_owned {
                let k = JsValue::from_str(&encode_kv_idb_key(ns, key));
                let req = store
                    .get(&k)
                    .map_err(|_| HalError::Store("kv multi_get failed".into()))?;
                pending.push(observe_request(req));
            }
            let mut results = Vec::new();
            for (_guard, req_fut) in pending {
                let val = req_fut.await?;
                if val.is_null() || val.is_undefined() {
                    results.push(None);
                } else {
                    let u8arr = val.dyn_into::<Uint8Array>().map_err(|_| {
                        HalError::Corrupt("corrupt non-Uint8Array value in IDB kv_store".into())
                    })?;
                    results.push(Some(Bytes::from(u8arr.to_vec())));
                }
            }
            observed.finish().await?;
            Ok(results)
        });
        Box::pin(fut)
    }

    fn scan_range_dir(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        direction: ScanDirection,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            let prefix_str = encode_kv_idb_key(ns, &range.prefix);
            let prefix_upper_str = kv_prefix_exclusive_upper_bound(&prefix_str);

            match direction {
                ScanDirection::Forward => {
                    let (lower_str, lower_open) = match &cursor {
                        Some(c) if c.0.as_slice() >= range.prefix.as_slice() => {
                            if !c.0.starts_with(&range.prefix) {
                                return Ok(KvPage::new(Vec::new(), false));
                            }
                            (encode_kv_idb_key(ns, &c.0), true)
                        }
                        _ => (prefix_str, false),
                    };
                    let key_range = IdbKeyRange::bound_with_lower_open_and_upper_open(
                        &JsValue::from_str(&lower_str),
                        &JsValue::from_str(&prefix_upper_str),
                        lower_open,
                        true,
                    )
                    .map_err(|_| HalError::Store("idb scan_range key range failed".into()))?;

                    let fetch_limit = limit.get().saturating_add(1);
                    let tx = self
                        .db
                        .transaction_with_str_and_mode(STORE_KV, IdbTransactionMode::Readonly)
                        .map_err(|_| HalError::Store("idb readonly scan_range tx failed".into()))?;
                    let observed = ObservedTx::new(tx);
                    let store = observed
                        .tx()
                        .object_store(STORE_KV)
                        .map_err(|_| HalError::Store("kv_store missing".into()))?;
                    let range_js: &JsValue = key_range.as_ref();
                    let (_g1, keys_fut) = observe_request(
                        store
                            .get_all_keys_with_key_and_limit(range_js, fetch_limit)
                            .map_err(|_| {
                                HalError::Store("kv scan_range get_all_keys failed".into())
                            })?,
                    );
                    let (_g2, vals_fut) = observe_request(
                        store
                            .get_all_with_key_and_limit(range_js, fetch_limit)
                            .map_err(|_| HalError::Store("kv scan_range get_all failed".into()))?,
                    );
                    let keys_val = keys_fut.await?;
                    let vals_val = vals_fut.await?;
                    observed.finish().await?;

                    let keys = Array::from(&keys_val);
                    let vals = Array::from(&vals_val);
                    if keys.length() != vals.length() {
                        return Err(HalError::Corrupt(
                            "corrupt IDB kv_store key/value count mismatch".into(),
                        ));
                    }
                    let max_items = limit.get();
                    let has_more = keys.length() > max_items;
                    let take_count = keys.length().min(max_items);
                    let mut entries = Vec::new();
                    for i in 0..take_count {
                        let k_str = keys.get(i).as_string().ok_or_else(|| {
                            HalError::Corrupt("corrupt non-string key in IDB kv_store".into())
                        })?;
                        let (item_ns, key) = decode_kv_idb_key(&k_str)?;
                        if item_ns != ns || !key.starts_with(&range.prefix) {
                            return Err(HalError::Corrupt(
                                "IDB scan_range returned out-of-range key".into(),
                            ));
                        }
                        let arr = vals.get(i).dyn_into::<Uint8Array>().map_err(|_| {
                            HalError::Corrupt("corrupt non-Uint8Array value in IDB kv_store".into())
                        })?;
                        entries.push((key, Bytes::from(arr.to_vec())));
                    }
                    Ok(KvPage::new(entries, has_more))
                }
                ScanDirection::Backward => {
                    let upper_str = match &cursor {
                        Some(c) => {
                            if c.0.as_slice() <= range.prefix.as_slice() {
                                return Ok(KvPage::new(Vec::new(), false));
                            }
                            let cur_str = encode_kv_idb_key(ns, &c.0);
                            if cur_str < prefix_upper_str {
                                cur_str
                            } else {
                                prefix_upper_str
                            }
                        }
                        None => prefix_upper_str,
                    };
                    let key_range = IdbKeyRange::bound_with_lower_open_and_upper_open(
                        &JsValue::from_str(&prefix_str),
                        &JsValue::from_str(&upper_str),
                        false,
                        true,
                    )
                    .map_err(|_| {
                        HalError::Store("idb backward scan_range key range failed".into())
                    })?;

                    let max_items = usize::try_from(limit.get()).unwrap_or(usize::MAX);
                    let fetch_limit = max_items.saturating_add(1);
                    let tx = self
                        .db
                        .transaction_with_str_and_mode(STORE_KV, IdbTransactionMode::Readonly)
                        .map_err(|_| {
                            HalError::Store("idb readonly backward scan_range tx failed".into())
                        })?;
                    let observed = ObservedTx::new(tx);
                    let store = observed
                        .tx()
                        .object_store(STORE_KV)
                        .map_err(|_| HalError::Store("kv_store missing".into()))?;
                    let open_cursor_fn =
                        Reflect::get(store.as_ref(), &JsValue::from_str("openCursor"))
                            .and_then(|v| v.dyn_into::<Function>())
                            .map_err(|_| HalError::Store("idb openCursor unavailable".into()))?;
                    let req = open_cursor_fn
                        .call2(
                            store.as_ref(),
                            key_range.as_ref(),
                            &JsValue::from_str("prev"),
                        )
                        .and_then(|v| v.dyn_into::<IdbRequest>())
                        .map_err(|_| HalError::Store("idb openCursor(prev) failed".into()))?;
                    let (_g, rows_fut) = observe_backward_cursor_request(req, fetch_limit);
                    let raw_rows = rows_fut.await?;
                    observed.finish().await?;

                    let has_more = raw_rows.len() > max_items;
                    let mut entries = Vec::with_capacity(raw_rows.len().min(max_items));
                    for (k_str, val_vec) in raw_rows.into_iter().take(max_items) {
                        let (item_ns, key) = decode_kv_idb_key(&k_str)?;
                        if item_ns != ns || !key.starts_with(&range.prefix) {
                            return Err(HalError::Corrupt(
                                "IDB backward scan_range returned out-of-range key".into(),
                            ));
                        }
                        entries.push((key, Bytes::from(val_vec)));
                    }
                    Ok(KvPage::new(entries, has_more))
                }
            }
        });
        Box::pin(fut)
    }

    fn delete_range(
        &self,
        ns: KvNamespace,
        start_inclusive: Vec<u8>,
        end_inclusive: Vec<u8>,
    ) -> HalFuture<'_, Result<u64, HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            if start_inclusive > end_inclusive {
                return Ok(0);
            }
            let _write_guard = self.write_gate.lock().await;
            ensure_open(&self.closed)?;

            let lower_str = encode_kv_idb_key(ns, &start_inclusive);
            let upper_str = encode_kv_idb_key(ns, &end_inclusive);
            let key_range = IdbKeyRange::bound_with_lower_open_and_upper_open(
                &JsValue::from_str(&lower_str),
                &JsValue::from_str(&upper_str),
                false,
                false,
            )
            .map_err(|_| HalError::Store("idb delete_range key range failed".into()))?;
            let range_js: &JsValue = key_range.as_ref();

            let observed = open_strict_write_tx(&self.db, &[STORE_KV])?;
            let store = observed
                .tx()
                .object_store(STORE_KV)
                .map_err(|_| HalError::Store("kv_store missing".into()))?;
            // IndexedDB executes requests in FIFO order within a transaction, so `count`
            // observes the exact number of matching keys before `delete` removes them atomically.
            let (_g_count, count_fut) = observe_request(
                store
                    .count_with_key(range_js)
                    .map_err(|_| HalError::Store("kv delete_range count failed".into()))?,
            );
            let (_g_del, del_fut) = observe_request(
                store
                    .delete(range_js)
                    .map_err(|_| HalError::Store("kv delete_range delete failed".into()))?,
            );
            let count_val = count_fut.await?;
            let _ = del_fut.await?;
            observed.finish().await?;
            js_count_to_u64(&count_val)
        });
        Box::pin(fut)
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.put_blob_chunks(vec![(id, bytes)])
    }

    fn put_blob_chunks(
        &self,
        chunks: Vec<(BlobChunkId, Bytes)>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            if chunks.is_empty() {
                return Ok(());
            }
            let _write_guard = self.write_gate.lock().await;
            ensure_open(&self.closed)?;
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.put_chunks(&chunks).await,
                WasmBlobBacking::IdbFallback => {
                    run_strict_write_tx_stores(
                        &self.db,
                        &[STORE_BLOBS, STORE_BLOB_META],
                        move |tx| {
                            let blob_store = tx.object_store(STORE_BLOBS)?;
                            let meta_store = tx.object_store(STORE_BLOB_META)?;
                            for (id, bytes) in chunks {
                                let k = JsValue::from_str(&hex::encode(id.as_bytes()));
                                let len_bytes = (bytes.len() as u64).to_le_bytes();
                                let v = Uint8Array::from(bytes.as_ref());
                                let _req = blob_store.put_with_key(&v.into(), &k)?;
                                let mv = Uint8Array::from(len_bytes.as_slice());
                                let _mreq = meta_store.put_with_key(&mv.into(), &k)?;
                            }
                            Ok(())
                        },
                    )
                    .await
                }
            }
        });
        Box::pin(fut)
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.get_chunk(id).await,
                WasmBlobBacking::IdbFallback => read_blob_chunk_from_idb(&self.db, id).await,
            }
        });
        Box::pin(fut)
    }

    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>> {
        let ids_owned = ids.to_vec();
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            if ids_owned.is_empty() {
                return Ok(BTreeSet::new());
            }
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.has_chunks(&ids_owned).await,
                WasmBlobBacking::IdbFallback => {
                    let tx = self
                        .db
                        .transaction_with_str_and_mode(STORE_BLOBS, IdbTransactionMode::Readonly)
                        .map_err(|_| {
                            HalError::Store("idb readonly has_blob_chunks tx failed".into())
                        })?;
                    let observed = ObservedTx::new(tx);
                    let store = observed
                        .tx()
                        .object_store(STORE_BLOBS)
                        .map_err(|_| HalError::Store("blob_chunks missing".into()))?;
                    let mut pending = Vec::new();
                    for id in ids_owned {
                        let k = JsValue::from_str(&hex::encode(id.as_bytes()));
                        let req = store
                            .count_with_key(&k)
                            .map_err(|_| HalError::Store("blob count failed".into()))?;
                        pending.push((id, observe_request(req)));
                    }
                    let mut present = BTreeSet::new();
                    for (id, (_guard, count_fut)) in pending {
                        let count_val = count_fut.await?;
                        if js_count_to_u64(&count_val)? > 0 {
                            present.insert(id);
                        }
                    }
                    observed.finish().await?;
                    Ok(present)
                }
            }
        });
        Box::pin(fut)
    }

    fn blob_chunk_sizes(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeMap<BlobChunkId, u64>, HalError>> {
        let ids_owned = ids.to_vec();
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            if ids_owned.is_empty() {
                return Ok(BTreeMap::new());
            }
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.chunk_sizes(&ids_owned).await,
                WasmBlobBacking::IdbFallback => {
                    let tx = self
                        .db
                        .transaction_with_str_and_mode(
                            STORE_BLOB_META,
                            IdbTransactionMode::Readonly,
                        )
                        .map_err(|_| {
                            HalError::Store("idb readonly blob_chunk_sizes tx failed".into())
                        })?;
                    let observed = ObservedTx::new(tx);
                    let store = observed
                        .tx()
                        .object_store(STORE_BLOB_META)
                        .map_err(|_| HalError::Store("blob_meta missing".into()))?;
                    let mut pending = Vec::new();
                    for id in ids_owned {
                        let k = JsValue::from_str(&hex::encode(id.as_bytes()));
                        let req = store
                            .get(&k)
                            .map_err(|_| HalError::Store("blob_meta get failed".into()))?;
                        pending.push((id, observe_request(req)));
                    }
                    let mut out = BTreeMap::new();
                    for (id, (_guard, fut)) in pending {
                        let val = fut.await?;
                        if !val.is_null() && !val.is_undefined() {
                            out.insert(id, decode_blob_size_bytes(val)?);
                        }
                    }
                    observed.finish().await?;
                    Ok(out)
                }
            }
        });
        Box::pin(fut)
    }

    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        let ids_owned = ids.to_vec();
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            if ids_owned.is_empty() {
                return Ok(());
            }
            let _write_guard = self.write_gate.lock().await;
            ensure_open(&self.closed)?;
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.delete_chunks(&ids_owned).await,
                WasmBlobBacking::IdbFallback => {
                    run_strict_write_tx_stores(
                        &self.db,
                        &[STORE_BLOBS, STORE_BLOB_META],
                        move |tx| {
                            let blob_store = tx.object_store(STORE_BLOBS)?;
                            let meta_store = tx.object_store(STORE_BLOB_META)?;
                            for id in ids_owned {
                                let k = JsValue::from_str(&hex::encode(id.as_bytes()));
                                let _req = blob_store.delete(&k)?;
                                let _mreq = meta_store.delete(&k)?;
                            }
                            Ok(())
                        },
                    )
                    .await
                }
            }
        });
        Box::pin(fut)
    }

    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.list_all_ids().await,
                WasmBlobBacking::IdbFallback => list_blob_ids_from_idb(&self.db).await,
            }
        });
        Box::pin(fut)
    }

    fn list_blob_chunk_sizes(&self) -> HalFuture<'_, Result<Vec<(BlobChunkId, u64)>, HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.list_all_sizes().await,
                WasmBlobBacking::IdbFallback => {
                    let tx = self
                        .db
                        .transaction_with_str_and_mode(
                            STORE_BLOB_META,
                            IdbTransactionMode::Readonly,
                        )
                        .map_err(|_| HalError::Store("idb readonly blob_meta tx failed".into()))?;
                    let observed = ObservedTx::new(tx);
                    let store = observed
                        .tx()
                        .object_store(STORE_BLOB_META)
                        .map_err(|_| HalError::Store("blob_meta missing".into()))?;
                    let (_g1, keys_fut) =
                        observe_request(store.get_all_keys().map_err(|_| {
                            HalError::Store("blob_meta get_all_keys failed".into())
                        })?);
                    let (_g2, vals_fut) = observe_request(
                        store
                            .get_all()
                            .map_err(|_| HalError::Store("blob_meta get_all failed".into()))?,
                    );
                    let keys_val = keys_fut.await?;
                    let vals_val = vals_fut.await?;
                    observed.finish().await?;

                    let keys = Array::from(&keys_val);
                    let vals = Array::from(&vals_val);
                    if keys.length() != vals.length() {
                        return Err(HalError::Corrupt(
                            "corrupt IDB blob_meta key/value count mismatch".into(),
                        ));
                    }
                    let mut out = Vec::new();
                    for i in 0..keys.length() {
                        let k_str = keys.get(i).as_string().ok_or_else(|| {
                            HalError::Corrupt("corrupt non-string key in IDB blob_meta".into())
                        })?;
                        let id = decode_blob_id_hex(&k_str)?;
                        let size = decode_blob_size_bytes(vals.get(i))?;
                        out.push((id, size));
                    }
                    Ok(out)
                }
            }
        });
        Box::pin(fut)
    }

    fn list_blob_chunks_page(
        &self,
        cursor: Option<BlobChunkId>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<BlobChunkPage, HalError>> {
        let fut = SendWrapper::new(async move {
            ensure_open(&self.closed)?;
            match &*self.blobs {
                WasmBlobBacking::Opfs(opfs) => opfs.list_page(cursor, limit).await,
                WasmBlobBacking::IdbFallback => {
                    let fetch_limit = limit.get().saturating_add(1);
                    let range_opt = match cursor {
                        Some(after) => Some(
                            IdbKeyRange::lower_bound_with_open(
                                &JsValue::from_str(&hex::encode(after.as_bytes())),
                                true,
                            )
                            .map_err(|_| {
                                HalError::Store("idb blob page key range failed".into())
                            })?,
                        ),
                        None => None,
                    };
                    let tx = self
                        .db
                        .transaction_with_str_and_mode(
                            STORE_BLOB_META,
                            IdbTransactionMode::Readonly,
                        )
                        .map_err(|_| HalError::Store("idb readonly blob page tx failed".into()))?;
                    let observed = ObservedTx::new(tx);
                    let store = observed
                        .tx()
                        .object_store(STORE_BLOB_META)
                        .map_err(|_| HalError::Store("blob_meta missing".into()))?;
                    let (keys_req, vals_req) = match &range_opt {
                        Some(range) => {
                            let r: &JsValue = range.as_ref();
                            (
                                store
                                    .get_all_keys_with_key_and_limit(r, fetch_limit)
                                    .map_err(|_| {
                                        HalError::Store("blob_meta page keys failed".into())
                                    })?,
                                store
                                    .get_all_with_key_and_limit(r, fetch_limit)
                                    .map_err(|_| {
                                        HalError::Store("blob_meta page vals failed".into())
                                    })?,
                            )
                        }
                        None => (
                            store
                                .get_all_keys_with_key_and_limit(&JsValue::UNDEFINED, fetch_limit)
                                .map_err(|_| {
                                    HalError::Store("blob_meta page keys failed".into())
                                })?,
                            store
                                .get_all_with_key_and_limit(&JsValue::UNDEFINED, fetch_limit)
                                .map_err(|_| {
                                    HalError::Store("blob_meta page vals failed".into())
                                })?,
                        ),
                    };
                    let (_g1, keys_fut) = observe_request(keys_req);
                    let (_g2, vals_fut) = observe_request(vals_req);
                    let keys_val = keys_fut.await?;
                    let vals_val = vals_fut.await?;
                    observed.finish().await?;

                    let keys = Array::from(&keys_val);
                    let vals = Array::from(&vals_val);
                    if keys.length() != vals.length() {
                        return Err(HalError::Corrupt(
                            "corrupt IDB blob_meta page key/value mismatch".into(),
                        ));
                    }
                    let max_items = limit.get();
                    let has_more = keys.length() > max_items;
                    let take_count = keys.length().min(max_items);
                    let mut entries = Vec::new();
                    for i in 0..take_count {
                        let k_str = keys.get(i).as_string().ok_or_else(|| {
                            HalError::Corrupt("corrupt non-string key in IDB blob_meta".into())
                        })?;
                        let id = decode_blob_id_hex(&k_str)?;
                        let size = decode_blob_size_bytes(vals.get(i))?;
                        entries.push((id, size));
                    }
                    Ok(BlobChunkPage::new(entries, has_more))
                }
            }
        });
        Box::pin(fut)
    }

    fn has_any_blob_chunks(&self) -> HalFuture<'_, Result<bool, HalError>> {
        let fut = SendWrapper::new(async move {
            let page = self.list_blob_chunks_page(None, NonZeroU32::MIN).await?;
            Ok(!page.entries().is_empty())
        });
        Box::pin(fut)
    }

    fn available_storage_bytes(&self) -> HalFuture<'_, Option<u64>> {
        let fut = SendWrapper::new(async move { estimate_browser_available_bytes().await });
        Box::pin(fut)
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use wasm_bindgen_test::*;

    use super::*;

    fn has_browser_indexed_db() -> bool {
        let available = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("indexedDB"))
            .ok()
            .is_some_and(|v| !v.is_undefined() && !v.is_null());
        assert!(
            available || option_env!("WASM_BINDGEN_USE_BROWSER").is_none(),
            "browser storage tests require IndexedDB"
        );
        available
    }

    #[wasm_bindgen_test]
    async fn wasm_idb_raw_store_persists_lazily_and_tracks_blob_sizes() {
        if !has_browser_indexed_db() {
            return;
        }
        let ns_name = "driver-storage-test-v1";
        destroy_namespace(ns_name).await.expect("cleanup 1");
        let store1 = WasmIdbRawStore::open(ns_name).await.expect("open 1");
        let ns = KvNamespace::Kernel(3);
        let ns_other = KvNamespace::Kernel(4);
        let chunk_id = BlobChunkId::from_bytes([0x42; 32]);
        let chunk_bytes = Bytes::from_static(b"opaque-blob-payload");
        store1
            .commit_batch(vec![
                KvWriteOp::Put {
                    ns,
                    key: b"alpha/1".to_vec(),
                    value: Bytes::from_static(b"hello-idb-1"),
                },
                KvWriteOp::Put {
                    ns,
                    key: b"alpha/2".to_vec(),
                    value: Bytes::from_static(b"hello-idb-2"),
                },
                KvWriteOp::Put {
                    ns,
                    key: b"beta/1".to_vec(),
                    value: Bytes::from_static(b"other-prefix"),
                },
                KvWriteOp::Put {
                    ns: ns_other,
                    key: b"alpha/1".to_vec(),
                    value: Bytes::from_static(b"other-ns"),
                },
            ])
            .await
            .expect("commit");
        store1
            .put_blob_chunk(chunk_id, chunk_bytes.clone())
            .await
            .expect("put blob");
        store1.flush_durable().await.expect("flush");
        drop(store1);

        let store2 = WasmIdbRawStore::open(ns_name).await.expect("reopen");
        assert_eq!(
            store2.get(ns, b"alpha/1").await.expect("get"),
            Some(Bytes::from_static(b"hello-idb-1"))
        );
        assert_eq!(
            store2
                .multi_get(
                    ns,
                    &[
                        b"alpha/1".to_vec(),
                        b"missing".to_vec(),
                        b"alpha/2".to_vec()
                    ]
                )
                .await
                .expect("multi_get"),
            vec![
                Some(Bytes::from_static(b"hello-idb-1")),
                None,
                Some(Bytes::from_static(b"hello-idb-2")),
            ]
        );
        let page1 = store2
            .scan_range(
                ns,
                KeyRange {
                    prefix: b"alpha/".to_vec(),
                },
                None,
                NonZeroU32::new(1).expect("nonzero"),
            )
            .await
            .expect("scan page 1");
        let (entries1, cursor1) = page1.into_parts();
        assert_eq!(
            entries1,
            vec![(b"alpha/1".to_vec(), Bytes::from_static(b"hello-idb-1"))]
        );
        assert!(cursor1.is_some());
        let page2 = store2
            .scan_range(
                ns,
                KeyRange {
                    prefix: b"alpha/".to_vec(),
                },
                cursor1,
                NonZeroU32::new(4).expect("nonzero"),
            )
            .await
            .expect("scan page 2");
        let (entries2, cursor2) = page2.into_parts();
        assert_eq!(
            entries2,
            vec![(b"alpha/2".to_vec(), Bytes::from_static(b"hello-idb-2"))]
        );
        assert!(cursor2.is_none());

        // Cursor strictly beyond prefix returns empty without IDB DataError.
        let past_prefix = store2
            .scan_range(
                ns,
                KeyRange {
                    prefix: b"alpha/".to_vec(),
                },
                Some(PageCursor(b"zeta".to_vec())),
                NonZeroU32::new(4).expect("nonzero"),
            )
            .await
            .expect("past prefix");
        assert!(past_prefix.into_parts().0.is_empty());

        // Backward range scan via IDB openCursor(range, "prev") paginates cleanly in descending order.
        let bpage1 = store2
            .scan_range_dir(
                ns,
                KeyRange {
                    prefix: b"alpha/".to_vec(),
                },
                ScanDirection::Backward,
                None,
                NonZeroU32::new(1).expect("nonzero"),
            )
            .await
            .expect("backward scan page 1");
        let (bentries1, bcursor1) = bpage1.into_parts();
        assert_eq!(
            bentries1,
            vec![(b"alpha/2".to_vec(), Bytes::from_static(b"hello-idb-2"))]
        );
        assert!(bcursor1.is_some());
        let bpage2 = store2
            .scan_range_dir(
                ns,
                KeyRange {
                    prefix: b"alpha/".to_vec(),
                },
                ScanDirection::Backward,
                bcursor1,
                NonZeroU32::new(4).expect("nonzero"),
            )
            .await
            .expect("backward scan page 2");
        let (bentries2, bcursor2) = bpage2.into_parts();
        assert_eq!(
            bentries2,
            vec![(b"alpha/1".to_vec(), Bytes::from_static(b"hello-idb-1"))]
        );
        assert!(bcursor2.is_none());
        let before_prefix = store2
            .scan_range_dir(
                ns,
                KeyRange {
                    prefix: b"alpha/".to_vec(),
                },
                ScanDirection::Backward,
                Some(PageCursor(b"a".to_vec())),
                NonZeroU32::new(4).expect("nonzero"),
            )
            .await
            .expect("backward before prefix");
        assert!(before_prefix.into_parts().0.is_empty());

        assert_eq!(
            store2
                .has_blob_chunks(&[chunk_id, BlobChunkId::from_bytes([0x99; 32])])
                .await
                .expect("has_blob_chunks"),
            BTreeSet::from([chunk_id])
        );
        assert_eq!(
            store2.list_blob_chunk_ids().await.expect("list ids"),
            vec![chunk_id]
        );
        assert_eq!(
            store2.list_blob_chunk_sizes().await.expect("list sizes"),
            vec![(chunk_id, chunk_bytes.len() as u64)]
        );
        assert!(store2.has_any_blob_chunks().await.expect("has_any"));
        let blob_page = store2
            .list_blob_chunks_page(None, NonZeroU32::new(4).expect("nonzero"))
            .await
            .expect("list_blob_chunks_page");
        assert_eq!(
            blob_page.into_parts(),
            (vec![(chunk_id, chunk_bytes.len() as u64)], None)
        );
        assert_eq!(
            store2.get_blob_chunk(chunk_id).await.expect("get blob"),
            Some(chunk_bytes)
        );
        store2
            .delete_blob_chunks(&[chunk_id])
            .await
            .expect("delete blob");
        assert_eq!(
            store2.get_blob_chunk(chunk_id).await.expect("deleted"),
            None
        );
        assert!(!store2.has_any_blob_chunks().await.expect("has_any empty"));
        assert!(
            store2
                .list_blob_chunk_sizes()
                .await
                .expect("sizes empty")
                .is_empty()
        );
    }

    #[wasm_bindgen_test]
    async fn wasm_idb_raw_store_delete_range_bounds_isolation_and_reopen() {
        if !has_browser_indexed_db() {
            return;
        }
        let ns_name = "driver-storage-delete-range-test-v1";
        destroy_namespace(ns_name).await.expect("cleanup 2");
        let store1 = WasmIdbRawStore::open(ns_name).await.expect("open 1");
        let ns_wal = KvNamespace::Kernel(1);
        let ns_cold = KvNamespace::Kernel(5);
        let k1 = 1u64.to_be_bytes().to_vec();
        let k2 = 2u64.to_be_bytes().to_vec();
        let k3 = 3u64.to_be_bytes().to_vec();
        let k4 = 4u64.to_be_bytes().to_vec();
        store1
            .commit_batch(vec![
                KvWriteOp::Put {
                    ns: ns_wal,
                    key: k1.clone(),
                    value: Bytes::from_static(b"wal-1"),
                },
                KvWriteOp::Put {
                    ns: ns_wal,
                    key: k2.clone(),
                    value: Bytes::from_static(b"wal-2"),
                },
                KvWriteOp::Put {
                    ns: ns_wal,
                    key: k3.clone(),
                    value: Bytes::from_static(b"wal-3"),
                },
                KvWriteOp::Put {
                    ns: ns_wal,
                    key: k4.clone(),
                    value: Bytes::from_static(b"wal-4"),
                },
                KvWriteOp::Put {
                    ns: ns_cold,
                    key: k2.clone(),
                    value: Bytes::from_static(b"cold-2"),
                },
            ])
            .await
            .expect("seed");
        // Inverted range is a 0-delete no-op.
        assert_eq!(
            store1
                .delete_range(ns_wal, k3.clone(), k2.clone())
                .await
                .expect("inverted"),
            0
        );
        // Inclusive range [k1..=k3] deletes exactly 3 WAL rows without touching k4 or ns_cold.
        assert_eq!(
            store1
                .delete_range(ns_wal, k1.clone(), k3.clone())
                .await
                .expect("range"),
            3
        );
        store1.flush_durable().await.expect("flush");
        drop(store1);

        let store2 = WasmIdbRawStore::open(ns_name).await.expect("reopen");
        assert_eq!(store2.get(ns_wal, &k1).await.expect("g1"), None);
        assert_eq!(store2.get(ns_wal, &k2).await.expect("g2"), None);
        assert_eq!(store2.get(ns_wal, &k3).await.expect("g3"), None);
        assert_eq!(
            store2.get(ns_wal, &k4).await.expect("g4"),
            Some(Bytes::from_static(b"wal-4"))
        );
        assert_eq!(
            store2.get(ns_cold, &k2).await.expect("cold"),
            Some(Bytes::from_static(b"cold-2"))
        );
    }
}
