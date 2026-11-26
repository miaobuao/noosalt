//! Web (`wasm32`) strict-durability IndexedDB implementation of [`RawStorePort`].
//!
//! Durability, concurrency, and WASM lifecycle guarantees:
//! - RAII `Drop` guards unconditionally clear JS event handlers and abort unfinished transactions
//!   (zero WASM Closure UAF on error or cancellation) and close `IdbDatabase` on drop.
//! - Verifies `tx.durability === "strict"` on every write transaction (fail closed if unsupported).
//! - `hydrate_mirror` queues readonly KV + blob-key-index requests synchronously on one transaction
//!   BEFORE awaiting any of them, awaits `tx.oncomplete`, and fails closed on corrupt rows or length
//!   mismatch. Blob chunk payloads are NEVER hydrated into WASM linear memory at boot; `get_blob_chunk`
//!   reads individual chunks on-demand from IndexedDB `blob_chunks`.
//! - Serializes all IDB writes + mirror updates under an async `write_gate` (strict Persist-Before-Commit,
//!   preventing concurrent `LocalNode`/`FabricKv` write reordering divergence).
//! - Uses `BTreeMap::range` for `O(log N + K)` `scan_range`.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::ops::Bound;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use bytes::Bytes;
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use node_substrate::hal::{
    BlobChunkId, HalError, HalFuture, KeyRange, KvNamespace, KvPage, KvWriteOp, PageCursor,
    RawStorePort,
};
use send_wrapper::SendWrapper;
use tokio::sync::Mutex as AsyncMutex;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use web_sys::{
    Event, IdbDatabase, IdbFactory, IdbOpenDbRequest, IdbRequest, IdbTransaction,
    IdbTransactionMode,
};

const DB_PREFIX: &str = "noosalt-rawstore-v1:";
const LOCK_PREFIX: &str = "noosalt-rawstore-writer-v1:";
const REGISTRY_DB_PREFIX: &str = "noosalt-registry-v1:";
const REGISTRY_LOCK_PREFIX: &str = "noosalt-registry-lock-v1:";
const STORE_KV: &str = "kv_store";
const STORE_BLOBS: &str = "blob_chunks";
const STORE_REGISTRY: &str = "registry";
const REGISTRY_KEY: &str = "accounts_v1";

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
                && let Some(Ok(releaser)) = g.value.take()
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
    releaser: Option<Function>,
    _request: Promise,
}

impl Drop for WebExclusiveLock {
    fn drop(&mut self) {
        if let Some(releaser) = self.releaser.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate Web Locks releaser JS exceptions"
            )]
            let _ = releaser.call0(&JsValue::UNDEFINED);
        }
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
        releaser: Some(releaser),
        _request: lock_promise,
    })
}

#[derive(Default)]
struct MemoryMirror {
    kv: BTreeMap<(KvNamespace, Vec<u8>), Bytes>,
    /// Key-only index of persisted blob chunk IDs (32 bytes each; payloads stay in IndexedDB).
    blob_ids: BTreeSet<BlobChunkId>,
}

/// Web IndexedDB (`durability: "strict"`) domain-agnostic [`RawStorePort`].
/// Acquires an exclusive Web Lock per namespace, closes cleanly on `versionchange`,
/// hydrates on `open(namespace)`, and serializes every batch/blob through strict IDB transactions.
pub struct WasmIdbRawStore {
    db: SendWrapper<IdbDatabase>,
    _on_versionchange: SendWrapper<Closure<dyn FnMut(Event)>>,
    _lock: SendWrapper<WebExclusiveLock>,
    write_gate: AsyncMutex<()>,
    mirror: Arc<Mutex<MemoryMirror>>,
}

impl Drop for WasmIdbRawStore {
    fn drop(&mut self) {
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

impl WasmIdbRawStore {
    /// Opens or creates the IndexedDB store for `namespace` under an exclusive Web Lock
    /// and hydrates its ordered read mirror.
    pub async fn open(namespace: &str) -> Result<Self, HalError> {
        let lock_name = format!("{LOCK_PREFIX}{namespace}");
        let lock = acquire_web_lock_with_microtask_retry(&lock_name).await?;
        let name = format!("{DB_PREFIX}{namespace}");
        let db = open_idb(&name).await?;
        let db_for_vc = db.clone();
        let on_versionchange = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
            db_for_vc.close();
        });
        db.set_onversionchange(Some(on_versionchange.as_ref().unchecked_ref()));
        let mirror = match hydrate_mirror(&db).await {
            Ok(m) => m,
            Err(e) => {
                db.set_onversionchange(None);
                db.close();
                return Err(e);
            }
        };
        Ok(Self {
            db: SendWrapper::new(db),
            _on_versionchange: SendWrapper::new(on_versionchange),
            _lock: SendWrapper::new(lock),
            write_gate: AsyncMutex::new(()),
            mirror: Arc::new(Mutex::new(mirror)),
        })
    }
}

struct DeleteReqGuard {
    req: IdbOpenDbRequest,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
    _on_blocked: Closure<dyn FnMut(Event)>,
}

impl Drop for DeleteReqGuard {
    fn drop(&mut self) {
        self.req.set_onsuccess(None);
        self.req.set_onerror(None);
        self.req.set_onblocked(None);
    }
}

/// Deletes the IndexedDB database backing `namespace` under an exclusive Web Lock.
pub async fn destroy_namespace(namespace: &str) -> Result<(), HalError> {
    let lock_name = format!("{LOCK_PREFIX}{namespace}");
    let _lock = acquire_web_lock_with_microtask_retry(&lock_name).await?;
    let factory = idb_factory()?;
    let db_name = format!("{DB_PREFIX}{namespace}");
    let req: IdbOpenDbRequest = factory
        .delete_database(&db_name)
        .map_err(|_| HalError::Store("indexedDB deleteDatabase failed".into()))?;
    let (slot, fut) = oneshot_pair::<()>();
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
    let on_blocked = Closure::<dyn FnMut(Event)>::new(move |_| {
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
    };
    fut.await
}

async fn open_registry_idb(root_key: &str) -> Result<IdbDatabase, HalError> {
    let factory = idb_factory()?;
    let name = format!("{REGISTRY_DB_PREFIX}{root_key}");
    let request: IdbOpenDbRequest = factory
        .open_with_u32(&name, 1)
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
    let slot_err = Rc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(
            &slot_err,
            Err(HalError::Store("registry indexedDB open error".into())),
        );
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    let _guard = OpenReqGuard {
        req: request,
        _on_upgrade: on_upgrade,
        _on_success: on_success,
        _on_error: on_error,
    };
    fut.await
}

/// Reads opaque workspace registry bytes from strict IndexedDB under a Web Lock.
pub async fn read_web_registry(root_key: &str) -> Result<Option<Vec<u8>>, HalError> {
    let lock_name = format!("{REGISTRY_LOCK_PREFIX}{root_key}");
    let _lock = acquire_web_lock(&lock_name, false).await?;
    let db = open_registry_idb(root_key).await?;
    let tx = db
        .transaction_with_str_and_mode(STORE_REGISTRY, IdbTransactionMode::Readonly)
        .map_err(|_| {
            db.close();
            HalError::Store("registry readonly tx failed".into())
        })?;
    let (mut tx_guard, tx_done) = observe_tx(tx);
    let store = tx_guard
        .tx
        .object_store(STORE_REGISTRY)
        .map_err(|_| HalError::Store("registry store missing".into()))?;
    let (_req_guard, req_fut) = observe_request(
        store
            .get(&JsValue::from_str(REGISTRY_KEY))
            .map_err(|_| HalError::Store("registry get failed".into()))?,
    );
    let val = req_fut.await;
    let tx_res = tx_done.await;
    tx_guard.finished = true;
    db.close();
    tx_res?;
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
    let db = open_registry_idb(root_key).await?;
    let owned = bytes.to_vec();
    let res = run_strict_write_tx(&db, STORE_REGISTRY, move |tx| {
        let store = tx.object_store(STORE_REGISTRY)?;
        let k = JsValue::from_str(REGISTRY_KEY);
        let v = Uint8Array::from(owned.as_slice());
        let _req = store.put_with_key(&v.into(), &k)?;
        Ok(())
    })
    .await;
    db.close();
    res
}

fn encode_kv_idb_key(ns: KvNamespace, key: &[u8]) -> String {
    match ns {
        KvNamespace::Kernel(b) => format!("k:{b:02x}:{}", hex::encode(key)),
        KvNamespace::Fabric(b) => format!("f:{b:02x}:{}", hex::encode(key)),
    }
}

fn decode_kv_idb_key(raw: &str) -> Result<(KvNamespace, Vec<u8>), HalError> {
    let mut parts = raw.splitn(3, ':');
    let kind = parts
        .next()
        .ok_or_else(|| HalError::Store("missing kv key kind".into()))?;
    let bucket_hex = parts
        .next()
        .ok_or_else(|| HalError::Store("missing kv key bucket".into()))?;
    let key_hex = parts
        .next()
        .ok_or_else(|| HalError::Store("missing kv key body".into()))?;
    let bucket = u8::from_str_radix(bucket_hex, 16)
        .map_err(|_| HalError::Store("invalid kv bucket hex".into()))?;
    let ns = match kind {
        "k" => KvNamespace::Kernel(bucket),
        "f" => KvNamespace::Fabric(bucket),
        _ => return Err(HalError::Store("unknown kv namespace prefix".into())),
    };
    let key = hex::decode(key_hex).map_err(|_| HalError::Store("invalid kv key hex".into()))?;
    Ok((ns, key))
}

struct OpenReqGuard {
    req: IdbOpenDbRequest,
    _on_upgrade: Closure<dyn FnMut(Event)>,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
}

impl Drop for OpenReqGuard {
    fn drop(&mut self) {
        self.req.set_onupgradeneeded(None);
        self.req.set_onsuccess(None);
        self.req.set_onerror(None);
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

struct TxGuard {
    tx: IdbTransaction,
    finished: bool,
    _on_complete: Closure<dyn FnMut(Event)>,
    _on_abort: Closure<dyn FnMut(Event)>,
}

impl Drop for TxGuard {
    fn drop(&mut self) {
        self.tx.set_oncomplete(None);
        self.tx.set_onabort(None);
        if !self.finished {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "idb abort throws if transaction already settled"
            )]
            let _ = self.tx.abort();
        }
    }
}

struct OneshotState<T> {
    value: Option<Result<T, HalError>>,
    waker: Option<Waker>,
}

fn oneshot_pair<T>() -> (
    Rc<RefCell<OneshotState<T>>>,
    impl std::future::Future<Output = Result<T, HalError>>,
) {
    let slot = Rc::new(RefCell::new(OneshotState {
        value: None,
        waker: None,
    }));
    let reader = Rc::clone(&slot);
    let fut = poll_fn(move |cx| {
        let mut guard = reader.borrow_mut();
        if let Some(val) = guard.value.take() {
            Poll::Ready(val)
        } else {
            guard.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    });
    (slot, fut)
}

fn resolve_oneshot<T>(slot: &Rc<RefCell<OneshotState<T>>>, val: Result<T, HalError>) {
    let waker = {
        let mut guard = slot.borrow_mut();
        if guard.value.is_none() {
            guard.value = Some(val);
        }
        guard.waker.take()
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
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot_err, Err(HalError::Store("idb request error".into())));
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

fn observe_tx(
    tx: IdbTransaction,
) -> (
    TxGuard,
    impl std::future::Future<Output = Result<(), HalError>>,
) {
    let (slot, fut) = oneshot_pair::<()>();
    let slot_ok = Rc::clone(&slot);
    let on_complete = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot_ok, Ok(()));
    });
    let slot_err = Rc::clone(&slot);
    let on_abort = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot_err, Err(HalError::Store("idb tx aborted".into())));
    });
    tx.set_oncomplete(Some(on_complete.as_ref().unchecked_ref()));
    tx.set_onabort(Some(on_abort.as_ref().unchecked_ref()));
    (
        TxGuard {
            tx,
            finished: false,
            _on_complete: on_complete,
            _on_abort: on_abort,
        },
        fut,
    )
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
        .open_with_u32(name, 1)
        .map_err(|_| HalError::Store("indexedDB open failed".into()))?;

    let req_up = request.clone();
    let on_upgrade = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if let Ok(res) = req_up.result()
            && let Ok(db) = res.dyn_into::<IdbDatabase>()
        {
            let existing = db.object_store_names();
            for s in [STORE_KV, STORE_BLOBS] {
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
    let slot_err = Rc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(
            &slot_err,
            Err(HalError::Store("indexedDB open error".into())),
        );
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));

    let _guard = OpenReqGuard {
        req: request,
        _on_upgrade: on_upgrade,
        _on_success: on_success,
        _on_error: on_error,
    };
    fut.await
}

async fn run_strict_write_tx(
    db: &IdbDatabase,
    store_name: &str,
    submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
) -> Result<(), HalError> {
    let stores = Array::of1(&JsValue::from_str(store_name));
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

    let (mut guard, terminal) = observe_tx(tx);
    let submit_failed = !is_strict || submit(&guard.tx).is_err();
    if submit_failed {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "idb abort may throw if transaction already terminated"
        )]
        let _ = guard.tx.abort();
    }
    let res = terminal.await;
    guard.finished = true;
    if !is_strict {
        Err(HalError::Store(
            "browser IndexedDB does not support strict durability".into(),
        ))
    } else if submit_failed {
        Err(HalError::Store("idb tx request submission failed".into()))
    } else {
        res
    }
}

async fn hydrate_mirror(db: &IdbDatabase) -> Result<MemoryMirror, HalError> {
    let mut mirror = MemoryMirror::default();
    let tx = db
        .transaction_with_str_sequence_and_mode(
            &Array::of2(
                &JsValue::from_str(STORE_KV),
                &JsValue::from_str(STORE_BLOBS),
            ),
            IdbTransactionMode::Readonly,
        )
        .map_err(|_| HalError::Store("idb readonly hydrate tx failed".into()))?;
    let (mut tx_guard, tx_done) = observe_tx(tx);

    // Queue ALL 3 readonly requests synchronously on `tx` BEFORE awaiting any of them (prevents IDB
    // auto-commit `TransactionInactiveError` in real browsers!). Only blob keys (not payloads) are
    // indexed in RAM so large files never OOM WASM linear memory on boot.
    let kv_store = tx_guard
        .tx
        .object_store(STORE_KV)
        .map_err(|_| HalError::Store("kv_store missing".into()))?;
    let blob_store = tx_guard
        .tx
        .object_store(STORE_BLOBS)
        .map_err(|_| HalError::Store("blob_chunks missing".into()))?;

    let (_g1, kv_keys_fut) = observe_request(
        kv_store
            .get_all_keys()
            .map_err(|_| HalError::Store("kv get_all_keys failed".into()))?,
    );
    let (_g2, kv_vals_fut) = observe_request(
        kv_store
            .get_all()
            .map_err(|_| HalError::Store("kv get_all failed".into()))?,
    );
    let (_g3, blob_keys_fut) = observe_request(
        blob_store
            .get_all_keys()
            .map_err(|_| HalError::Store("blob get_all_keys failed".into()))?,
    );

    let kv_keys_val = kv_keys_fut.await?;
    let kv_vals_val = kv_vals_fut.await?;
    let blob_keys_val = blob_keys_fut.await?;
    let tx_res = tx_done.await;
    tx_guard.finished = true;
    tx_res?;

    let kv_keys = Array::from(&kv_keys_val);
    let kv_vals = Array::from(&kv_vals_val);
    if kv_keys.length() != kv_vals.length() {
        return Err(HalError::Store(
            "corrupt IDB kv_store key/value count mismatch".into(),
        ));
    }
    for i in 0..kv_keys.length() {
        let k_str = kv_keys
            .get(i)
            .as_string()
            .ok_or_else(|| HalError::Store("corrupt non-string key in IDB kv_store".into()))?;
        let (ns, key) = decode_kv_idb_key(&k_str)?;
        let arr = kv_vals
            .get(i)
            .dyn_into::<Uint8Array>()
            .map_err(|_| HalError::Store("corrupt non-Uint8Array value in IDB kv_store".into()))?;
        mirror.kv.insert((ns, key), Bytes::from(arr.to_vec()));
    }

    let blob_keys = Array::from(&blob_keys_val);
    for i in 0..blob_keys.length() {
        let k_str = blob_keys
            .get(i)
            .as_string()
            .ok_or_else(|| HalError::Store("corrupt non-string key in IDB blob_chunks".into()))?;
        let raw = hex::decode(&k_str).map_err(|_| HalError::Store("invalid blob id hex".into()))?;
        let arr32: [u8; 32] = raw
            .try_into()
            .map_err(|_| HalError::Store("invalid blob id len".into()))?;
        mirror.blob_ids.insert(BlobChunkId::from_bytes(arr32));
    }
    Ok(mirror)
}

async fn read_blob_chunk_from_idb(
    db: &IdbDatabase,
    id: BlobChunkId,
) -> Result<Option<Bytes>, HalError> {
    let tx = db
        .transaction_with_str_and_mode(STORE_BLOBS, IdbTransactionMode::Readonly)
        .map_err(|_| HalError::Store("idb readonly blob tx failed".into()))?;
    let (mut tx_guard, tx_done) = observe_tx(tx);
    let store = tx_guard
        .tx
        .object_store(STORE_BLOBS)
        .map_err(|_| HalError::Store("blob_chunks missing".into()))?;
    let k = JsValue::from_str(&hex::encode(id.as_bytes()));
    let (_g, req_fut) = observe_request(
        store
            .get(&k)
            .map_err(|_| HalError::Store("blob get failed".into()))?,
    );
    let val = req_fut.await?;
    let tx_res = tx_done.await;
    tx_guard.finished = true;
    tx_res?;
    if val.is_null() || val.is_undefined() {
        return Ok(None);
    }
    let u8arr = val
        .dyn_into::<Uint8Array>()
        .map_err(|_| HalError::Store("corrupt non-Uint8Array value in IDB blob_chunks".into()))?;
    Ok(Some(Bytes::from(u8arr.to_vec())))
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
            if ops.is_empty() {
                return Ok(());
            }
            let _write_guard = self.write_gate.lock().await;
            let ops_clone = ops.clone();
            run_strict_write_tx(&self.db, STORE_KV, move |tx| {
                let store = tx.object_store(STORE_KV)?;
                for op in ops_clone {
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
            .await?;

            // Persist-Before-Commit: update serialized mirror ONLY after strict IDB commit!
            let mut guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            for op in ops {
                match op {
                    KvWriteOp::Put { ns, key, value } => {
                        guard.kv.insert((ns, key), value);
                    }
                    KvWriteOp::Delete { ns, key } => {
                        guard.kv.remove(&(ns, key));
                    }
                }
            }
            Ok(())
        });
        Box::pin(fut)
    }

    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        // Every write already completes a serialized IndexedDB `durability: "strict"` transaction.
        Box::pin(async move {
            let _write_guard = self.write_gate.lock().await;
            Ok(())
        })
    }

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let key_owned = key.to_vec();
        Box::pin(async move {
            let guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            Ok(guard.kv.get(&(ns, key_owned)).cloned())
        })
    }

    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        let keys_owned = keys.to_vec();
        Box::pin(async move {
            let guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            Ok(keys_owned
                .into_iter()
                .map(|k| guard.kv.get(&(ns, k)).cloned())
                .collect())
        })
    }

    fn scan_range(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        cursor: Option<PageCursor>,
        limit: u32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        Box::pin(async move {
            let lim = usize::try_from(limit.max(1)).unwrap_or(1);
            let guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            let start = match &cursor {
                Some(c) if c.0.as_slice() >= range.prefix.as_slice() => {
                    Bound::Excluded((ns, c.0.clone()))
                }
                _ => Bound::Included((ns, range.prefix.clone())),
            };
            let mut entries = Vec::new();
            let mut has_more = false;
            for ((item_ns, k), v) in guard.kv.range((start, Bound::Unbounded)) {
                if *item_ns != ns || !k.starts_with(&range.prefix) {
                    break;
                }
                if entries.len() == lim {
                    has_more = true;
                    break;
                }
                entries.push((k.clone(), v.clone()));
            }
            let next_cursor = if has_more {
                entries.last().map(|(k, _)| PageCursor(k.clone()))
            } else {
                None
            };
            Ok(KvPage {
                entries,
                next_cursor,
            })
        })
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        let fut = SendWrapper::new(async move {
            let _write_guard = self.write_gate.lock().await;
            let bytes_clone = bytes.clone();
            run_strict_write_tx(&self.db, STORE_BLOBS, move |tx| {
                let store = tx.object_store(STORE_BLOBS)?;
                let k = JsValue::from_str(&hex::encode(id.as_bytes()));
                let v = Uint8Array::from(bytes_clone.as_ref());
                let _req = store.put_with_key(&v.into(), &k)?;
                Ok(())
            })
            .await?;
            let mut guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            guard.blob_ids.insert(id);
            Ok(())
        });
        Box::pin(fut)
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let fut = SendWrapper::new(async move {
            let exists = {
                let guard = self
                    .mirror
                    .lock()
                    .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
                guard.blob_ids.contains(&id)
            };
            if !exists {
                return Ok(None);
            }
            read_blob_chunk_from_idb(&self.db, id).await
        });
        Box::pin(fut)
    }

    fn has_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<Vec<bool>, HalError>> {
        let ids_owned = ids.to_vec();
        Box::pin(async move {
            let guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            Ok(ids_owned
                .into_iter()
                .map(|id| guard.blob_ids.contains(&id))
                .collect())
        })
    }

    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        let ids_owned = ids.to_vec();
        let fut = SendWrapper::new(async move {
            if ids_owned.is_empty() {
                return Ok(());
            }
            let _write_guard = self.write_gate.lock().await;
            let ids_clone = ids_owned.clone();
            run_strict_write_tx(&self.db, STORE_BLOBS, move |tx| {
                let store = tx.object_store(STORE_BLOBS)?;
                for id in ids_clone {
                    let k = JsValue::from_str(&hex::encode(id.as_bytes()));
                    let _req = store.delete(&k)?;
                }
                Ok(())
            })
            .await?;
            let mut guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            for id in ids_owned {
                guard.blob_ids.remove(&id);
            }
            Ok(())
        });
        Box::pin(fut)
    }

    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        Box::pin(async move {
            let guard = self
                .mirror
                .lock()
                .map_err(|_| HalError::Store("mirror lock poisoned".into()))?;
            Ok(guard.blob_ids.iter().copied().collect())
        })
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
    async fn wasm_idb_raw_store_persists_and_rehydrates_cleanly() {
        if !has_browser_indexed_db() {
            return;
        }
        let ns_name = "driver-storage-test-v1";
        let store1 = WasmIdbRawStore::open(ns_name).await.expect("open 1");
        let ns = KvNamespace::Kernel(3);
        let chunk_id = BlobChunkId::from_bytes([0x42; 32]);
        store1
            .commit_batch(vec![KvWriteOp::Put {
                ns,
                key: b"alpha".to_vec(),
                value: Bytes::from_static(b"hello-idb"),
            }])
            .await
            .expect("commit");
        store1
            .put_blob_chunk(chunk_id, Bytes::from_static(b"opaque-blob"))
            .await
            .expect("put blob");
        store1.flush_durable().await.expect("flush");
        drop(store1);

        let store2 = WasmIdbRawStore::open(ns_name).await.expect("reopen");
        assert_eq!(
            store2.get(ns, b"alpha").await.expect("get"),
            Some(Bytes::from_static(b"hello-idb"))
        );
        assert_eq!(
            store2
                .has_blob_chunks(&[chunk_id, BlobChunkId::from_bytes([0x99; 32])])
                .await
                .expect("has_blob_chunks"),
            vec![true, false]
        );
        assert_eq!(
            store2.list_blob_chunk_ids().await.expect("list ids"),
            vec![chunk_id]
        );
        assert_eq!(
            store2.get_blob_chunk(chunk_id).await.expect("get blob"),
            Some(Bytes::from_static(b"opaque-blob"))
        );
        store2
            .delete_blob_chunks(&[chunk_id])
            .await
            .expect("delete blob");
        assert_eq!(
            store2.get_blob_chunk(chunk_id).await.expect("deleted"),
            None
        );
    }
}
