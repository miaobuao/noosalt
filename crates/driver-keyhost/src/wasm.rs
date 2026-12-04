//! Web (`wasm32`) `SubtleCrypto` non-extractable AES-GCM wrapping key + strict IndexedDB [`KeyPort`].
//!
//! Security & durability guarantees:
//! - RAII `Drop` guards unconditionally clear JS event handlers & close `IdbDatabase` handles.
//! - Verifies `tx.durability === "strict"` on every write transaction (fail closed if unsupported).
//! - `VerifiedNonExtractableKek` witness guarantees `!kek.extractable()`, `AES-GCM` 256-bit, and
//!   exact `encrypt`/`decrypt` usages before any wrap/unwrap operation.
//! - Zeroes JS heap plaintext `Uint8Array` buffers immediately after copying.
//! - Serializes `load_or_create_master_key` & `wipe_master_key` under an async mutex and atomically wipes both sealed key and KEK.

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::rc::Rc;
use std::task::{Poll, Waker};

use js_sys::{Array, ArrayBuffer, Function, Object, Promise, Reflect, Uint8Array};
use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use send_wrapper::SendWrapper;
use tokio::sync::Mutex as AsyncMutex;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AesGcmParams, AesKeyGenParams, Crypto, CryptoKey, Event, IdbDatabase, IdbFactory,
    IdbOpenDbRequest, IdbRequest, IdbTransaction, IdbTransactionMode, SubtleCrypto,
};
use zeroize::Zeroizing;

use crate::generate_master_key;

const DB_PREFIX: &str = "spacekernel-keyhost:";
const LOCK_PREFIX: &str = "spacekernel-keyhost-lock:";
const IDB_BLOCKED_TIMEOUT_MS: i32 = 15_000;
const STORE_KEK: &str = "wrapping_keys";
const STORE_SEALED: &str = "sealed_master_keys";
const KEK_KEY_ID: &str = "kek-v1";
const MASTER_KEY_ID: &str = "master-v1";
const AAD_DOMAIN_PREFIX: &[u8] = b"spacekernel-web-master-key-v1:";
const GCM_IV_LEN: usize = 12;

fn namespace_aad(namespace: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_PREFIX.len() + namespace.len());
    aad.extend_from_slice(AAD_DOMAIN_PREFIX);
    aad.extend_from_slice(namespace.as_bytes());
    aad
}

/// Proof-carrying wrapper around a `SubtleCrypto` `CryptoKey` verified to be non-extractable
/// AES-GCM-256 with exact `["encrypt", "decrypt"]` usages.
#[derive(Clone)]
struct VerifiedNonExtractableKek(CryptoKey);

impl VerifiedNonExtractableKek {
    fn verify(kek: CryptoKey) -> Result<Self, HalError> {
        if kek.extractable() {
            return Err(HalError::Key(
                "refusing extractable SubtleCrypto wrapping key".into(),
            ));
        }
        if kek.type_() != "secret" {
            return Err(HalError::Key(
                "SubtleCrypto wrapping key must have type 'secret'".into(),
            ));
        }
        let algo = kek
            .algorithm()
            .map_err(|_| HalError::Key("SubtleCrypto wrapping key algorithm unavailable".into()))?;
        let name = Reflect::get(&algo, &JsValue::from_str("name"))
            .ok()
            .and_then(|v| v.as_string());
        let length = Reflect::get(&algo, &JsValue::from_str("length"))
            .ok()
            .and_then(|v| v.as_f64());
        if name.as_deref() != Some("AES-GCM") || length != Some(256.0) {
            return Err(HalError::Key(
                "unexpected SubtleCrypto wrapping key algorithm/length".into(),
            ));
        }
        let usages = Array::from(&kek.usages());
        let mut has_enc = false;
        let mut has_dec = false;
        for i in 0..usages.length() {
            match usages.get(i).as_string().as_deref() {
                Some("encrypt") => has_enc = true,
                Some("decrypt") => has_dec = true,
                _ => {
                    return Err(HalError::Key(
                        "SubtleCrypto wrapping key has unexpected usage".into(),
                    ));
                }
            }
        }
        if usages.length() != 2 || !has_enc || !has_dec {
            return Err(HalError::Key(
                "SubtleCrypto wrapping key missing exact encrypt/decrypt usages".into(),
            ));
        }
        Ok(Self(kek))
    }

    fn as_crypto_key(&self) -> &CryptoKey {
        &self.0
    }
}

/// Web Crypto non-extractable AES-GCM-256 wrapping key + IndexedDB strict persistence [`KeyPort`].
pub struct WebSubtleKeyPort {
    namespace: String,
    gate: AsyncMutex<()>,
}

impl WebSubtleKeyPort {
    pub fn new(namespace: impl Into<String>) -> Result<Self, HalError> {
        let ns = namespace.into();
        if ns.trim().is_empty() {
            return Err(HalError::Key(
                "WebSubtleKeyPort namespace must not be empty".into(),
            ));
        }
        Ok(Self {
            namespace: ns,
            gate: AsyncMutex::new(()),
        })
    }
}

struct DbCloseGuard(IdbDatabase);
impl Drop for DbCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

type BlockedTimerSlot = Rc<RefCell<Option<(JsValue, Closure<dyn FnMut()>)>>>;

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
        let taken = self
            .blocked_timer
            .try_borrow_mut()
            .ok()
            .and_then(|mut g| g.take());
        if let Some((timer_id, _cb)) = taken {
            clear_js_timeout(&timer_id);
        }
    }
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

fn clear_js_timeout(timer_id: &JsValue) {
    let global = js_sys::global();
    if let Ok(clear_val) = Reflect::get(&global, &JsValue::from_str("clearTimeout"))
        && let Ok(clear_fn) = clear_val.dyn_into::<Function>()
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort clearTimeout during guard cleanup"
        )]
        let _ = clear_fn.call1(&global, timer_id);
    }
}

fn schedule_js_timeout(ms: i32, cb: &Closure<dyn FnMut()>) -> Option<JsValue> {
    let global = js_sys::global();
    let set_fn = Reflect::get(&global, &JsValue::from_str("setTimeout"))
        .ok()
        .and_then(|v| v.dyn_into::<Function>().ok())?;
    set_fn
        .call2(
            &global,
            cb.as_ref().unchecked_ref(),
            &JsValue::from_f64(f64::from(ms)),
        )
        .ok()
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

struct PendingLockClosures {
    _on_grant: Closure<dyn FnMut(JsValue) -> Promise>,
    _on_reject: Closure<dyn FnMut(JsValue)>,
}

struct WebKeyhostLock {
    releaser: Function,
    _request: Promise,
}

impl Drop for WebKeyhostLock {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate Web Locks releaser JS exceptions"
        )]
        let _ = self.releaser.call0(&JsValue::UNDEFINED);
    }
}

async fn acquire_keyhost_web_lock(namespace: &str) -> Result<Option<WebKeyhostLock>, HalError> {
    let global = js_sys::global();
    let Ok(navigator) = Reflect::get(&global, &JsValue::from_str("navigator")) else {
        return Ok(None);
    };
    let Ok(locks) = Reflect::get(&navigator, &JsValue::from_str("locks")) else {
        return Ok(None);
    };
    if locks.is_null() || locks.is_undefined() {
        return Ok(None);
    }
    let Ok(request_fn) =
        Reflect::get(&locks, &JsValue::from_str("request")).and_then(|v| v.dyn_into::<Function>())
    else {
        return Ok(None);
    };
    let options = Object::new();
    Reflect::set(
        &options,
        &JsValue::from_str("mode"),
        &JsValue::from_str("exclusive"),
    )
    .map_err(|_| HalError::Key("web keyhost lock options failed".into()))?;
    let lock_name = format!("{LOCK_PREFIX}{namespace}");
    let (slot, fut) = oneshot_pair::<Function>();
    let cancelled = Rc::new(Cell::new(false));
    let mut cancel_guard = WebLockCancelGuard {
        cancelled: Rc::clone(&cancelled),
        slot: Rc::clone(&slot),
        armed: true,
    };

    let cb_slot = Rc::clone(&slot);
    let cb_cancelled = Rc::clone(&cancelled);
    let callback = Closure::once(move |_lock: JsValue| -> Promise {
        if cb_cancelled.get() {
            return Promise::resolve(&JsValue::UNDEFINED);
        }
        Promise::new(&mut |resolve: Function, _reject: Function| {
            resolve_oneshot(&cb_slot, Ok(resolve));
        })
    });
    let lock_promise: Promise = request_fn
        .call3(
            &locks,
            &JsValue::from_str(&lock_name),
            &options,
            callback.as_ref().unchecked_ref(),
        )
        .and_then(|v| v.dyn_into::<Promise>())
        .map_err(|_| HalError::Key("navigator.locks.request failed".into()))?;
    let rej_slot = Rc::clone(&slot);
    let on_reject = Closure::once(move |_err: JsValue| {
        resolve_oneshot(
            &rej_slot,
            Err(HalError::Key("web keyhost lock rejected".into())),
        );
    });
    let settled = lock_promise.catch(&on_reject);

    // Keep both closures alive until `settled` finishes even if this future is cancelled/dropped
    // early, avoiding WASM closure-dropped traps when `navigator.locks` settles later.
    let closures = PendingLockClosures {
        _on_grant: callback,
        _on_reject: on_reject,
    };
    wasm_bindgen_futures::spawn_local(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "background waiter only keeps JS lock callbacks alive until settlement"
        )]
        let _ = JsFuture::from(settled).await;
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
    Ok(Some(WebKeyhostLock {
        releaser,
        _request: lock_promise,
    }))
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

/// Unified RAII transaction observer: aborts on drop unless `finish()` completes.
struct ObservedTx {
    tx: IdbTransaction,
    settled: bool,
    slot: Rc<RefCell<OneshotState<()>>>,
    _on_complete: Closure<dyn FnMut(Event)>,
    _on_abort: Closure<dyn FnMut(Event)>,
}

impl ObservedTx {
    fn new(tx: IdbTransaction) -> Self {
        let slot = Rc::new(RefCell::new(OneshotState::Pending(None)));
        let slot_ok = Rc::clone(&slot);
        let on_complete =
            Closure::<dyn FnMut(Event)>::new(move |_| resolve_oneshot(&slot_ok, Ok(())));
        let slot_err = Rc::clone(&slot);
        let on_abort = Closure::<dyn FnMut(Event)>::new(move |_| {
            resolve_oneshot(&slot_err, Err(HalError::Key("idb tx aborted".into())));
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
                reason = "IDB abort throws if transaction already terminated"
            )]
            let _ = self.tx.abort();
        }
    }
}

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
            OneshotState::Consumed => {
                Poll::Ready(Err(HalError::Key("oneshot polled after completion".into())))
            }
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

fn web_subtle() -> Result<SubtleCrypto, HalError> {
    let global = js_sys::global();
    let crypto = Reflect::get(&global, &JsValue::from_str("crypto"))
        .and_then(|v| v.dyn_into::<Crypto>())
        .map_err(|_| HalError::Key("web crypto unavailable".into()))?;
    Reflect::get(&crypto, &JsValue::from_str("subtle"))
        .and_then(|v| v.dyn_into::<SubtleCrypto>())
        .map_err(|_| HalError::Key("SubtleCrypto unavailable".into()))
}

async fn open_keyhost_idb(namespace: &str) -> Result<DbCloseGuard, HalError> {
    let global = js_sys::global();
    let factory = Reflect::get(&global, &JsValue::from_str("indexedDB"))
        .and_then(|v| v.dyn_into::<IdbFactory>())
        .map_err(|_| HalError::Key("indexedDB unavailable".into()))?;
    let name = format!("{DB_PREFIX}{namespace}");
    let request: IdbOpenDbRequest = factory
        .open_with_u32(&name, 1)
        .map_err(|_| HalError::Key("idb open failed".into()))?;
    let req_up = request.clone();
    let on_upgrade = Closure::<dyn FnMut(Event)>::new(move |_| {
        if let Ok(res) = req_up.result()
            && let Ok(db) = res.dyn_into::<IdbDatabase>()
        {
            let existing = db.object_store_names();
            for s in [STORE_KEK, STORE_SEALED] {
                if !existing.contains(s) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "IDB onupgradeneeded callback returns ()"
                    )]
                    let _ = db.create_object_store(s);
                }
            }
        }
    });
    request.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));

    let (slot, fut) = oneshot_pair::<IdbDatabase>();
    let blocked_timer: BlockedTimerSlot = Rc::new(RefCell::new(None));
    let req_ok = request.clone();
    let slot_ok = Rc::clone(&slot);
    let timer_ok = Rc::clone(&blocked_timer);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        let taken = timer_ok.try_borrow_mut().ok().and_then(|mut g| g.take());
        if let Some((tid, _)) = taken {
            clear_js_timeout(&tid);
        }
        let res = req_ok
            .result()
            .and_then(|v| v.dyn_into::<IdbDatabase>())
            .map_err(|_| HalError::Key("idb open invalid result".into()));
        resolve_oneshot(&slot_ok, res);
    });
    let req_err = request.clone();
    let slot_err = Rc::clone(&slot);
    let timer_err = Rc::clone(&blocked_timer);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        let taken = timer_err.try_borrow_mut().ok().and_then(|mut g| g.take());
        if let Some((tid, _)) = taken {
            clear_js_timeout(&tid);
        }
        let err = match dom_error_name(req_err.as_ref()).as_deref() {
            Some("VersionError") => HalError::VersionTooNew {
                found: std::num::NonZeroU64::new(2),
                supported: node_substrate::hal::STORAGE_VERSION_V1,
            },
            Some("QuotaExceededError") => {
                HalError::DiskFull("browser storage quota exceeded during keyhost open".into())
            }
            Some(name) => HalError::Key(format!("idb open error: {name}")),
            None => HalError::Key("idb open error".into()),
        };
        resolve_oneshot(&slot_err, Err(err));
    });
    let slot_blocked = Rc::clone(&slot);
    let timer_blocked = Rc::clone(&blocked_timer);
    let on_blocked = Closure::<dyn FnMut(Event)>::new(move |_| {
        let already_armed = timer_blocked
            .try_borrow()
            .map(|g| g.is_some())
            .unwrap_or(true);
        if already_armed {
            return;
        }
        let s = Rc::clone(&slot_blocked);
        let cb = Closure::<dyn FnMut()>::new(move || {
            resolve_oneshot(
                &s,
                Err(HalError::Busy(
                    "keyhost IndexedDB open blocked by another tab".into(),
                )),
            );
        });
        if let Some(tid) = schedule_js_timeout(IDB_BLOCKED_TIMEOUT_MS, &cb) {
            if let Ok(mut guard) = timer_blocked.try_borrow_mut()
                && guard.is_none()
            {
                *guard = Some((tid, cb));
                return;
            }
            clear_js_timeout(&tid);
        } else {
            resolve_oneshot(
                &slot_blocked,
                Err(HalError::Busy(
                    "keyhost IndexedDB open blocked by another tab".into(),
                )),
            );
        }
    });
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
    let db = fut.await?;
    Ok(DbCloseGuard(db))
}

async fn await_req(req: IdbRequest) -> Result<JsValue, HalError> {
    let (slot, fut) = oneshot_pair::<JsValue>();
    let req_ok = req.clone();
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(
            &slot_ok,
            req_ok
                .result()
                .map_err(|_| HalError::Key("idb req result error".into())),
        );
    });
    let slot_err = Rc::clone(&slot);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot_err, Err(HalError::Key("idb req error".into())));
    });
    req.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    req.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    let _guard = ReqGuard {
        req,
        _on_success: on_success,
        _on_error: on_error,
    };
    fut.await
}

enum StrictSubmitOutcome {
    NotStrict,
    SubmitFailed,
    Submitted,
}

async fn strict_write_stores(
    db: &IdbDatabase,
    store_names: &[&str],
    submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
) -> Result<(), HalError> {
    let stores = Array::new();
    for s in store_names {
        stores.push(&JsValue::from_str(s));
    }
    let tx_fn = Reflect::get(db, &JsValue::from_str("transaction"))
        .and_then(|v| v.dyn_into::<Function>())
        .map_err(|_| HalError::Key("idb tx fn missing".into()))?;
    let opts = Object::new();
    Reflect::set(
        &opts,
        &JsValue::from_str("durability"),
        &JsValue::from_str("strict"),
    )
    .map_err(|_| HalError::Key("idb opts failed".into()))?;
    let tx = tx_fn
        .call3(db, &stores, &JsValue::from_str("readwrite"), &opts)
        .and_then(|v| v.dyn_into::<IdbTransaction>())
        .map_err(|_| HalError::Key("idb strict tx failed".into()))?;
    let is_strict = Reflect::get(&tx, &JsValue::from_str("durability"))
        .ok()
        .and_then(|v| v.as_string())
        .as_deref()
        == Some("strict");

    let observed = ObservedTx::new(tx);
    let outcome = if !is_strict {
        StrictSubmitOutcome::NotStrict
    } else if submit(observed.tx()).is_err() {
        StrictSubmitOutcome::SubmitFailed
    } else {
        StrictSubmitOutcome::Submitted
    };
    if !matches!(outcome, StrictSubmitOutcome::Submitted) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "idb abort may throw on already-settled transaction"
        )]
        let _ = observed.tx().abort();
    }
    let res = observed.finish().await;
    match outcome {
        StrictSubmitOutcome::NotStrict => Err(HalError::Key(
            "browser IndexedDB does not support strict durability".into(),
        )),
        StrictSubmitOutcome::SubmitFailed => Err(HalError::Key("idb submit failed".into())),
        StrictSubmitOutcome::Submitted => res,
    }
}

async fn load_or_create_kek(
    db: &IdbDatabase,
    subtle: &SubtleCrypto,
) -> Result<VerifiedNonExtractableKek, HalError> {
    let tx = db
        .transaction_with_str_and_mode(STORE_KEK, IdbTransactionMode::Readonly)
        .map_err(|_| HalError::Key("idb kek readonly tx failed".into()))?;
    let store = tx
        .object_store(STORE_KEK)
        .map_err(|_| HalError::Key("idb kek store missing".into()))?;
    let existing = await_req(
        store
            .get(&JsValue::from_str(KEK_KEY_ID))
            .map_err(|_| HalError::Key("idb kek get failed".into()))?,
    )
    .await?;
    if !existing.is_undefined() && !existing.is_null() {
        let kek = existing
            .dyn_into::<CryptoKey>()
            .map_err(|_| HalError::Key("stored kek is not CryptoKey".into()))?;
        return VerifiedNonExtractableKek::verify(kek);
    }
    let algo = AesKeyGenParams::new("AES-GCM", 256);
    let usages = Array::of2(&JsValue::from_str("encrypt"), &JsValue::from_str("decrypt"));
    let promise = subtle
        .generate_key_with_object(&algo, false, &usages)
        .map_err(|_| HalError::Key("SubtleCrypto generateKey failed".into()))?;
    let raw_kek = JsFuture::from(promise)
        .await
        .and_then(|v| v.dyn_into::<CryptoKey>())
        .map_err(|_| HalError::Key("SubtleCrypto generateKey result invalid".into()))?;
    let kek = VerifiedNonExtractableKek::verify(raw_kek)?;

    let kek_clone = kek.as_crypto_key().clone();
    // Use `add_with_key` (insert-only, never overwrite) so concurrent tabs racing on
    // first boot cannot clobber each other's non-extractable KEK.
    if strict_write_stores(db, &[STORE_KEK], move |tx| {
        let s = tx.object_store(STORE_KEK)?;
        let _r = s.add_with_key(&kek_clone.into(), &JsValue::from_str(KEK_KEY_ID))?;
        Ok(())
    })
    .await
    .is_err()
    {
        let tx = db
            .transaction_with_str_and_mode(STORE_KEK, IdbTransactionMode::Readonly)
            .map_err(|_| HalError::Key("idb kek re-read tx failed".into()))?;
        let store = tx
            .object_store(STORE_KEK)
            .map_err(|_| HalError::Key("idb kek store missing".into()))?;
        let existing = await_req(
            store
                .get(&JsValue::from_str(KEK_KEY_ID))
                .map_err(|_| HalError::Key("idb kek re-read failed".into()))?,
        )
        .await?;
        let won = existing.dyn_into::<CryptoKey>().map_err(|_| {
            HalError::Key("concurrent kek write failed and no stored kek found".into())
        })?;
        return VerifiedNonExtractableKek::verify(won);
    }
    Ok(kek)
}

struct DeleteReqGuard {
    req: IdbOpenDbRequest,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
    _on_blocked: Closure<dyn FnMut(Event)>,
    blocked_timer: BlockedTimerSlot,
}

impl Drop for DeleteReqGuard {
    fn drop(&mut self) {
        self.req.set_onsuccess(None);
        self.req.set_onerror(None);
        self.req.set_onblocked(None);
        let taken = self
            .blocked_timer
            .try_borrow_mut()
            .ok()
            .and_then(|mut g| g.take());
        if let Some((timer_id, _cb)) = taken {
            clear_js_timeout(&timer_id);
        }
    }
}

async fn delete_keyhost_idb(namespace: &str) -> Result<(), HalError> {
    let global = js_sys::global();
    let factory = Reflect::get(&global, &JsValue::from_str("indexedDB"))
        .and_then(|v| v.dyn_into::<IdbFactory>())
        .map_err(|_| HalError::Key("indexedDB unavailable".into()))?;
    let name = format!("{DB_PREFIX}{namespace}");
    let request: IdbOpenDbRequest = factory
        .delete_database(&name)
        .map_err(|_| HalError::Key("idb deleteDatabase failed".into()))?;

    let (slot, fut) = oneshot_pair::<()>();
    let blocked_timer: BlockedTimerSlot = Rc::new(RefCell::new(None));
    let slot_ok = Rc::clone(&slot);
    let timer_ok = Rc::clone(&blocked_timer);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        let taken = timer_ok.try_borrow_mut().ok().and_then(|mut g| g.take());
        if let Some((tid, _)) = taken {
            clear_js_timeout(&tid);
        }
        resolve_oneshot(&slot_ok, Ok(()));
    });
    let req_err = request.clone();
    let slot_err = Rc::clone(&slot);
    let timer_err = Rc::clone(&blocked_timer);
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        let taken = timer_err.try_borrow_mut().ok().and_then(|mut g| g.take());
        if let Some((tid, _)) = taken {
            clear_js_timeout(&tid);
        }
        let err = match dom_error_name(req_err.as_ref()).as_deref() {
            Some(name) => HalError::Key(format!("idb deleteDatabase error: {name}")),
            None => HalError::Key("idb deleteDatabase error".into()),
        };
        resolve_oneshot(&slot_err, Err(err));
    });
    let slot_blocked = Rc::clone(&slot);
    let timer_blocked = Rc::clone(&blocked_timer);
    let on_blocked = Closure::<dyn FnMut(Event)>::new(move |_| {
        let already_armed = timer_blocked
            .try_borrow()
            .map(|g| g.is_some())
            .unwrap_or(true);
        if already_armed {
            return;
        }
        let s = Rc::clone(&slot_blocked);
        let cb = Closure::<dyn FnMut()>::new(move || {
            resolve_oneshot(
                &s,
                Err(HalError::Busy(
                    "keyhost IndexedDB deleteDatabase blocked by another tab".into(),
                )),
            );
        });
        if let Some(tid) = schedule_js_timeout(IDB_BLOCKED_TIMEOUT_MS, &cb) {
            if let Ok(mut guard) = timer_blocked.try_borrow_mut()
                && guard.is_none()
            {
                *guard = Some((tid, cb));
                return;
            }
            clear_js_timeout(&tid);
        } else {
            resolve_oneshot(
                &slot_blocked,
                Err(HalError::Busy(
                    "keyhost IndexedDB deleteDatabase blocked by another tab".into(),
                )),
            );
        }
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    request.set_onblocked(Some(on_blocked.as_ref().unchecked_ref()));

    let _guard = DeleteReqGuard {
        req: request,
        _on_success: on_success,
        _on_error: on_error,
        _on_blocked: on_blocked,
        blocked_timer,
    };
    fut.await
}

async fn read_and_unseal_master_key(
    db: &IdbDatabase,
    subtle: &SubtleCrypto,
    kek: &VerifiedNonExtractableKek,
    aad_bytes: &[u8],
) -> Result<Option<Zeroizing<[u8; 32]>>, HalError> {
    let tx = db
        .transaction_with_str_and_mode(STORE_SEALED, IdbTransactionMode::Readonly)
        .map_err(|_| HalError::Key("idb sealed readonly tx failed".into()))?;
    let store = tx
        .object_store(STORE_SEALED)
        .map_err(|_| HalError::Key("idb sealed store missing".into()))?;
    let existing = await_req(
        store
            .get(&JsValue::from_str(MASTER_KEY_ID))
            .map_err(|_| HalError::Key("idb sealed get failed".into()))?,
    )
    .await?;

    if existing.is_undefined() || existing.is_null() {
        return Ok(None);
    }
    let blob = existing
        .dyn_into::<Uint8Array>()
        .map_err(|_| HalError::Key("sealed master key invalid type".into()))?
        .to_vec();
    if blob.len() <= GCM_IV_LEN {
        return Err(HalError::Key("sealed master key truncated".into()));
    }
    let iv = Uint8Array::from(&blob[..GCM_IV_LEN]);
    let ct = Uint8Array::from(&blob[GCM_IV_LEN..]);
    let aad = Uint8Array::from(aad_bytes);
    let params = AesGcmParams::new("AES-GCM", &iv);
    params.set_additional_data(&aad);
    let dec_promise = subtle
        .decrypt_with_object_and_buffer_source(&params, kek.as_crypto_key(), &ct)
        .map_err(|_| HalError::Key("SubtleCrypto decrypt call failed".into()))?;
    let plain_buf = JsFuture::from(dec_promise)
        .await
        .and_then(|v| v.dyn_into::<ArrayBuffer>())
        .map_err(|_| HalError::Key("SubtleCrypto decrypt failed".into()))?;
    let plain_u8 = Uint8Array::new(&plain_buf);
    let plain_vec = Zeroizing::new(plain_u8.to_vec());
    // Wipe JS heap plaintext immediately after copying into Zeroizing buffer.
    let _ = plain_u8.fill(0, 0, plain_u8.length());
    let arr: [u8; 32] = plain_vec
        .as_slice()
        .try_into()
        .map_err(|_| HalError::Key("unsealed master key must be 32B".into()))?;
    Ok(Some(Zeroizing::new(arr)))
}

impl KeyPort for WebSubtleKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::BrowserSubtleCrypto
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        let ns = self.namespace.clone();
        let fut = SendWrapper::new(async move {
            let _gate = self.gate.lock().await;
            let _web_lock = acquire_keyhost_web_lock(&ns).await?;
            let subtle = web_subtle()?;
            let db_guard = open_keyhost_idb(&ns).await?;
            let kek = load_or_create_kek(&db_guard.0, &subtle).await?;
            let aad_bytes = namespace_aad(&ns);

            if let Some(existing) =
                read_and_unseal_master_key(&db_guard.0, &subtle, &kek, &aad_bytes).await?
            {
                return Ok(existing);
            }

            let key = generate_master_key()?;
            let mut iv_bytes = [0u8; GCM_IV_LEN];
            getrandom::fill(&mut iv_bytes)
                .map_err(|e| HalError::Key(format!("iv csprng failed: {e}")))?;
            let iv = Uint8Array::from(&iv_bytes[..]);
            let pt = Uint8Array::from(&key[..]);
            let aad = Uint8Array::from(aad_bytes.as_slice());
            let params = AesGcmParams::new("AES-GCM", &iv);
            params.set_additional_data(&aad);
            let enc_promise = subtle
                .encrypt_with_object_and_buffer_source(&params, kek.as_crypto_key(), &pt)
                .map_err(|_| HalError::Key("SubtleCrypto encrypt call failed".into()));
            // Wipe JS heap plaintext immediately regardless of encrypt outcome.
            let _ = pt.fill(0, 0, pt.length());
            let ct_buf = JsFuture::from(enc_promise?)
                .await
                .and_then(|v| v.dyn_into::<ArrayBuffer>())
                .map_err(|_| HalError::Key("SubtleCrypto encrypt failed".into()))?;
            let ct_vec = Uint8Array::new(&ct_buf).to_vec();
            let mut combined = Vec::with_capacity(GCM_IV_LEN + ct_vec.len());
            combined.extend_from_slice(&iv_bytes);
            combined.extend_from_slice(&ct_vec);

            match strict_write_stores(&db_guard.0, &[STORE_SEALED], move |tx| {
                let s = tx.object_store(STORE_SEALED)?;
                let v = Uint8Array::from(combined.as_slice());
                let _r = s.add_with_key(&v.into(), &JsValue::from_str(MASTER_KEY_ID))?;
                Ok(())
            })
            .await
            {
                Ok(()) => Ok(key),
                Err(write_err) => {
                    // Converge cleanly on concurrent duplicate-creation `ConstraintError` by
                    // re-reading and unsealing the winning sealed master key if present.
                    if let Some(winner) =
                        read_and_unseal_master_key(&db_guard.0, &subtle, &kek, &aad_bytes).await?
                    {
                        Ok(winner)
                    } else {
                        Err(write_err)
                    }
                }
            }
        });
        Box::pin(fut)
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        let ns = self.namespace.clone();
        let fut = SendWrapper::new(async move {
            let _gate = self.gate.lock().await;
            let _web_lock = acquire_keyhost_web_lock(&ns).await?;
            delete_keyhost_idb(&ns).await?;
            Ok(())
        });
        Box::pin(fut)
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;

    #[wasm_bindgen_test]
    fn web_subtle_key_port_rejects_empty_namespace_and_oneshot_resolves_once() {
        assert!(WebSubtleKeyPort::new("").is_err());
        assert!(WebSubtleKeyPort::new("   ").is_err());
        assert!(WebSubtleKeyPort::new("acct-1").is_ok());

        let (slot, _fut) = oneshot_pair::<u32>();
        resolve_oneshot(&slot, Ok(7));
        resolve_oneshot(&slot, Ok(9));
        let state = std::mem::replace(&mut *slot.borrow_mut(), OneshotState::Consumed);
        assert!(matches!(state, OneshotState::Ready(Ok(7))));
    }
}
