//! Independent Web key storage. The caller owns and serializes the namespace:
//! it must retain its exclusive lease and drive every started operation to its
//! terminal result, even if the original caller is cancelled. After an error,
//! abandon that session and reopen under a new lease instead of replaying keys.
//! A persistent-storage request is best effort and is not a durability or
//! eviction guarantee; key writes separately require strict transactions.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Poll, Waker};

use js_sys::{Array, ArrayBuffer, Function, Object, Reflect, Uint8Array};
use protocol_crypto::{
    EntropySource, KeyHostError, KeyHostInteraction, LocalStoreKey, ProtectedStoreKey, StoreKeyHost,
};
use protocol_types::LocalStoreId;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AesGcmParams, AesKeyGenParams, Crypto, CryptoKey, Event, IdbDatabase, IdbFactory,
    IdbOpenDbRequest, IdbRequest, IdbTransaction, IdbTransactionMode, StorageManager, SubtleCrypto,
};
use zeroize::Zeroizing;

use crate::secret;

const KEYHOST_DB_PREFIX: &str = "noosalt-keyhost-v1:";
const STORE_WRAPPING_KEYS: &str = "wrapping_keys";
const STORE_SEALED_KEYS: &str = "sealed_store_keys";
const ALL_KEYHOST_STORES: [&str; 2] = [STORE_WRAPPING_KEYS, STORE_SEALED_KEYS];
const WRAPPING_KEY_ID: &str = "kek-v1";
const AAD_DOMAIN: &[u8] = b"noosalt-web-store-key-v1";
const GCM_IV_LEN: usize = 12;

#[derive(Default)]
struct SharedWebKeyHostState {
    opened: bool,
    unwrapped: BTreeMap<LocalStoreId, Zeroizing<Vec<u8>>>,
    pending_seal: BTreeMap<LocalStoreId, Zeroizing<Vec<u8>>>,
}

static KEYHOST_STATES: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<SharedWebKeyHostState>>>>> =
    OnceLock::new();

thread_local! {
    static KEYHOST_IDB_HANDLES: RefCell<BTreeMap<String, IdbDatabase>> =
        const { RefCell::new(BTreeMap::new()) };
    static KEYHOST_WRAPPING_KEYS: RefCell<BTreeMap<String, CryptoKey>> =
        const { RefCell::new(BTreeMap::new()) };
}

fn states_map() -> &'static Mutex<BTreeMap<String, Arc<Mutex<SharedWebKeyHostState>>>> {
    KEYHOST_STATES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn shared_state(namespace: &str) -> Result<Arc<Mutex<SharedWebKeyHostState>>, KeyHostError> {
    let mut guard = states_map().lock().map_err(|_| KeyHostError::Unavailable)?;
    Ok(guard
        .entry(namespace.to_owned())
        .or_insert_with(|| Arc::new(Mutex::new(SharedWebKeyHostState::default())))
        .clone())
}

struct KeyHostActivity {
    namespace: String,
    state: Arc<Mutex<SharedWebKeyHostState>>,
    completed: bool,
}

impl KeyHostActivity {
    fn begin(namespace: &str) -> Result<Self, KeyHostError> {
        Ok(Self {
            namespace: namespace.to_owned(),
            state: shared_state(namespace)?,
            completed: false,
        })
    }

    fn invalidate(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.opened = false;
            guard.unwrapped.clear();
            guard.pending_seal.clear();
        }
        KEYHOST_WRAPPING_KEYS.with(|map| {
            map.borrow_mut().remove(&self.namespace);
        });
    }

    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for KeyHostActivity {
    fn drop(&mut self) {
        if !self.completed {
            // Never replay keys derived from a failed or cancelled working view.
            self.invalidate();
        }
    }
}

fn keyhost_db_name(namespace: &str) -> String {
    format!("{KEYHOST_DB_PREFIX}{namespace}")
}

fn store_record_key(store: LocalStoreId) -> String {
    format!("store:{}", hex::encode(store.as_bytes()))
}

fn parse_store_record_key(key: &str) -> Result<LocalStoreId, KeyHostError> {
    let hex_str = key.strip_prefix("store:").ok_or(KeyHostError::InvalidKey)?;
    let raw = hex::decode(hex_str).map_err(|_| KeyHostError::InvalidKey)?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| KeyHostError::InvalidKey)?;
    Ok(LocalStoreId::from_bytes(arr))
}

fn indexed_db_factory() -> Result<IdbFactory, KeyHostError> {
    let global = js_sys::global();
    let val = Reflect::get(&global, &JsValue::from_str("indexedDB"))
        .map_err(|_| KeyHostError::Unavailable)?;
    if val.is_null() || val.is_undefined() {
        return Err(KeyHostError::Unavailable);
    }
    val.dyn_into::<IdbFactory>()
        .map_err(|_| KeyHostError::Unavailable)
}

fn web_crypto() -> Result<(Crypto, SubtleCrypto), KeyHostError> {
    let global = js_sys::global();
    let crypto_val = Reflect::get(&global, &JsValue::from_str("crypto"))
        .map_err(|_| KeyHostError::Unavailable)?;
    if crypto_val.is_null() || crypto_val.is_undefined() {
        return Err(KeyHostError::Unavailable);
    }
    let crypto = crypto_val
        .dyn_into::<Crypto>()
        .map_err(|_| KeyHostError::Unavailable)?;
    let subtle_val = Reflect::get(&crypto, &JsValue::from_str("subtle"))
        .map_err(|_| KeyHostError::Unavailable)?;
    if subtle_val.is_null() || subtle_val.is_undefined() {
        return Err(KeyHostError::Unavailable);
    }
    let subtle = subtle_val
        .dyn_into::<SubtleCrypto>()
        .map_err(|_| KeyHostError::Unavailable)?;
    Ok((crypto, subtle))
}

async fn request_persistent_storage_best_effort() {
    let global = js_sys::global();
    let Ok(nav) = Reflect::get(&global, &JsValue::from_str("navigator")) else {
        return;
    };
    if nav.is_null() || nav.is_undefined() {
        return;
    }
    let Ok(storage_val) = Reflect::get(&nav, &JsValue::from_str("storage")) else {
        return;
    };
    let Ok(storage) = storage_val.dyn_into::<StorageManager>() else {
        return;
    };
    if let Ok(promise) = storage.persist() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "StorageManager.persist() is an advisory browser durability request"
        )]
        let _ = JsFuture::from(promise).await;
    }
}

struct OneshotState<T> {
    value: Option<Result<T, KeyHostError>>,
    waker: Option<Waker>,
}

fn oneshot_pair<T>() -> (
    Rc<RefCell<OneshotState<T>>>,
    impl Future<Output = Result<T, KeyHostError>>,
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

fn resolve_oneshot<T>(slot: &Rc<RefCell<OneshotState<T>>>, value: Result<T, KeyHostError>) {
    let waker = {
        let mut guard = slot.borrow_mut();
        if guard.value.is_none() {
            guard.value = Some(value);
        }
        guard.waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

struct RequestCallbacks {
    request: IdbRequest,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
}

impl Drop for RequestCallbacks {
    fn drop(&mut self) {
        self.request.set_onsuccess(None);
        self.request.set_onerror(None);
    }
}

fn observe_request(
    request: IdbRequest,
) -> (
    RequestCallbacks,
    impl Future<Output = Result<JsValue, KeyHostError>>,
) {
    let (slot, fut) = oneshot_pair();
    let req_ok = request.clone();
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(
            &slot_ok,
            req_ok.result().map_err(|_| KeyHostError::Unavailable),
        );
    });
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot, Err(KeyHostError::OutcomeUnknown));
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    (
        RequestCallbacks {
            request,
            _on_success: on_success,
            _on_error: on_error,
        },
        fut,
    )
}

struct TransactionCallbacks {
    tx: IdbTransaction,
    finished: bool,
    _on_complete: Closure<dyn FnMut(Event)>,
    _on_abort: Closure<dyn FnMut(Event)>,
}

fn abort_tx_best_effort(tx: &IdbTransaction) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "IDB abort throws InvalidStateError if the transaction has already entered its terminal state"
    )]
    let _ = tx.abort();
}

impl Drop for TransactionCallbacks {
    fn drop(&mut self) {
        if !self.finished {
            // This is only a best-effort safeguard for a dropped bare future;
            // the namespace owner must still retain the lease until termination.
            abort_tx_best_effort(&self.tx);
        }
        self.tx.set_oncomplete(None);
        self.tx.set_onabort(None);
    }
}

fn observe_transaction(
    tx: IdbTransaction,
) -> (
    TransactionCallbacks,
    impl Future<Output = Result<(), KeyHostError>>,
) {
    let (slot, fut) = oneshot_pair();
    let slot_ok = Rc::clone(&slot);
    let on_complete = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot_ok, Ok(()));
    });
    let on_abort = Closure::<dyn FnMut(Event)>::new(move |_| {
        resolve_oneshot(&slot, Err(KeyHostError::OutcomeUnknown));
    });
    tx.set_oncomplete(Some(on_complete.as_ref().unchecked_ref()));
    tx.set_onabort(Some(on_abort.as_ref().unchecked_ref()));
    (
        TransactionCallbacks {
            tx,
            finished: false,
            _on_complete: on_complete,
            _on_abort: on_abort,
        },
        fut,
    )
}

fn strict_write_transaction(db: &IdbDatabase) -> Result<(IdbTransaction, bool), JsValue> {
    // The IndexedDB options overload is not exposed by stable web-sys.
    let method = Reflect::get(db, &JsValue::from_str("transaction"))?.dyn_into::<Function>()?;
    let options = Object::new();
    if !Reflect::set(
        &options,
        &JsValue::from_str("durability"),
        &JsValue::from_str("strict"),
    )? {
        return Err(JsValue::from_str("cannot set transaction durability"));
    }
    let tx = method
        .call3(
            db,
            &stores_array(),
            &JsValue::from_str("readwrite"),
            &options,
        )?
        .dyn_into::<IdbTransaction>()?;
    let strict = Reflect::get(&tx, &JsValue::from_str("durability"))
        .ok()
        .and_then(|value| value.as_string())
        .as_deref()
        == Some("strict");
    Ok((tx, strict))
}

async fn write_transaction(
    db: &IdbDatabase,
    submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
) -> Result<(), KeyHostError> {
    let (tx, strict) = strict_write_transaction(db).map_err(|_| KeyHostError::OutcomeUnknown)?;
    // Install terminal handlers before even the first request can be queued.
    let (mut transaction, terminal) = observe_transaction(tx);
    let submit_failed = !strict || submit(&transaction.tx).is_err();
    if submit_failed {
        // A previous request may already be queued. Even if abort throws, wait
        // for the transaction's actual abort or completion before returning.
        abort_tx_best_effort(&transaction.tx);
    }
    // Request errors bubble before abort and are not transaction terminal events.
    let result = terminal.await;
    transaction.finished = true;
    if submit_failed {
        Err(KeyHostError::OutcomeUnknown)
    } else {
        result
    }
}

fn stores_array() -> Array {
    let arr = Array::new();
    for s in ALL_KEYHOST_STORES {
        arr.push(&JsValue::from_str(s));
    }
    arr
}

struct OpenRequestCallbacks {
    request: IdbOpenDbRequest,
    _on_upgrade: Closure<dyn FnMut(Event)>,
    _on_success: Closure<dyn FnMut(Event)>,
    _on_error: Closure<dyn FnMut(Event)>,
}

impl Drop for OpenRequestCallbacks {
    fn drop(&mut self) {
        self.request.set_onupgradeneeded(None);
        self.request.set_onsuccess(None);
        self.request.set_onerror(None);
    }
}

async fn open_keyhost_idb(namespace: &str) -> Result<IdbDatabase, KeyHostError> {
    if let Some(existing) = KEYHOST_IDB_HANDLES.with(|map| map.borrow().get(namespace).cloned()) {
        return Ok(existing);
    }
    let factory = indexed_db_factory()?;
    let request: IdbOpenDbRequest = factory
        .open_with_u32(&keyhost_db_name(namespace), 1)
        .map_err(|_| KeyHostError::Unavailable)?;

    let req_upgrade = request.clone();
    let on_upgrade = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if let Ok(res) = req_upgrade.result()
            && let Ok(db) = res.dyn_into::<IdbDatabase>()
        {
            let existing = db.object_store_names();
            for store_name in ALL_KEYHOST_STORES {
                if !existing.contains(store_name) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "IDB onupgradeneeded JS callback returns (); missing stores surface when opening transactions"
                    )]
                    let _ = db.create_object_store(store_name);
                }
            }
        }
    });
    request.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));

    let (slot, fut) = oneshot_pair::<IdbDatabase>();
    let req_ok = request.clone();
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let parsed = req_ok
            .result()
            .and_then(|v| v.dyn_into::<IdbDatabase>())
            .map_err(|_| KeyHostError::Unavailable);
        resolve_oneshot(&slot_ok, parsed);
    });
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        resolve_oneshot(&slot, Err(KeyHostError::Unavailable));
    });

    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    // A blocked open can still upgrade or succeed later; it is not terminal.
    let callbacks = OpenRequestCallbacks {
        request,
        _on_upgrade: on_upgrade,
        _on_success: on_success,
        _on_error: on_error,
    };
    let result = fut.await;
    drop(callbacks);
    let db = result?;

    KEYHOST_IDB_HANDLES.with(|map| {
        map.borrow_mut().insert(namespace.to_owned(), db.clone());
    });
    Ok(db)
}

fn js_byte_from_f64(raw: f64) -> Option<u8> {
    if !raw.is_finite() || !(0.0..=255.0).contains(&raw) {
        return None;
    }
    let rounded = raw.round();
    if !(0.0..=255.0).contains(&rounded) {
        return None;
    }
    let bits = rounded.to_bits();
    let exp = u32::try_from((bits >> 52) & 0x7ff).ok()?;
    let Some(shift) = exp.checked_sub(1023) else {
        return Some(0);
    };
    if shift >= 8 {
        return None;
    }
    let mantissa = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
    u8::try_from(mantissa >> (52 - shift)).ok()
}

fn read_uint8_vec(val: &JsValue) -> Result<Vec<u8>, KeyHostError> {
    if let Ok(arr) = val.clone().dyn_into::<Uint8Array>() {
        return Ok(arr.to_vec());
    }
    if let Ok(js_arr) = val.clone().dyn_into::<Array>() {
        let mut out = Vec::with_capacity(usize::try_from(js_arr.length()).unwrap_or(0));
        for item in js_arr.iter() {
            let raw = item.as_f64().ok_or(KeyHostError::InvalidKey)?;
            let byte = js_byte_from_f64(raw).ok_or(KeyHostError::InvalidKey)?;
            out.push(byte);
        }
        return Ok(out);
    }
    Err(KeyHostError::InvalidKey)
}

async fn read_keyhost_records(
    db: &IdbDatabase,
) -> Result<(JsValue, Vec<(String, Vec<u8>)>), KeyHostError> {
    let tx = db
        .transaction_with_str_sequence_and_mode(&stores_array(), IdbTransactionMode::Readonly)
        .map_err(|_| KeyHostError::Unavailable)?;
    let (mut transaction, terminal) = observe_transaction(tx);
    let submitted = (|| {
        let wrapping = transaction.tx.object_store(STORE_WRAPPING_KEYS)?;
        let sealed = transaction.tx.object_store(STORE_SEALED_KEYS)?;
        Ok::<_, JsValue>((
            wrapping.get(&JsValue::from_str(WRAPPING_KEY_ID))?,
            sealed.get_all_keys()?,
            sealed.get_all()?,
        ))
    })();
    let records = match submitted {
        Ok((kek, keys, values)) => {
            // Register all request callbacks before awaiting any of them.
            let (_kek_callbacks, kek) = observe_request(kek);
            let (_key_callbacks, keys) = observe_request(keys);
            let (_value_callbacks, values) = observe_request(values);
            async { Ok((kek.await?, keys.await?, values.await?)) }.await
        }
        Err(_) => {
            abort_tx_best_effort(&transaction.tx);
            Err(KeyHostError::Unavailable)
        }
    };
    // A request failure is not the end of its enclosing transaction either.
    let end = terminal.await;
    transaction.finished = true;
    let (kek, keys_js, vals_js) = records?;
    end?;

    let keys_arr = Array::from(&keys_js);
    let vals_arr = Array::from(&vals_js);
    if keys_arr.length() != vals_arr.length() {
        return Err(KeyHostError::InvalidKey);
    }
    let mut pairs = Vec::with_capacity(usize::try_from(keys_arr.length()).unwrap_or(0));
    for i in 0..keys_arr.length() {
        let key = keys_arr
            .get(i)
            .as_string()
            .ok_or(KeyHostError::InvalidKey)?;
        let bytes = read_uint8_vec(&vals_arr.get(i))?;
        pairs.push((key, bytes));
    }
    Ok((kek, pairs))
}

/// What can be proven about a key host before creating an installation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyHostInitializationState {
    Empty,
    PreparedWrappingKey,
    /// Sealed records or in-memory keys exist; their validity is not implied.
    StoreKeyEvidence,
}

fn validate_initialization_kek(value: &JsValue) -> Result<(), KeyHostError> {
    let key = value
        .clone()
        .dyn_into::<CryptoKey>()
        .map_err(|_| KeyHostError::InvalidKey)?;
    if key.extractable() {
        return Err(KeyHostError::UnsupportedProtection);
    }
    let algorithm = key.algorithm().map_err(|_| KeyHostError::InvalidKey)?;
    let name = Reflect::get(&algorithm, &JsValue::from_str("name"))
        .map_err(|_| KeyHostError::InvalidKey)?;
    let length = Reflect::get(&algorithm, &JsValue::from_str("length"))
        .map_err(|_| KeyHostError::InvalidKey)?;
    let usages = key.usages();
    if key.type_() != "secret"
        || name.as_string().as_deref() != Some("AES-GCM")
        || length.as_f64() != Some(256.0)
        || usages.length() != 2
        || !usages
            .iter()
            .any(|usage| usage.as_string().as_deref() == Some("encrypt"))
        || !usages
            .iter()
            .any(|usage| usage.as_string().as_deref() == Some("decrypt"))
    {
        return Err(KeyHostError::InvalidKey);
    }
    Ok(())
}

/// Read only the evidence needed to decide whether initialization may start.
/// Opening a missing database can create its empty schema, but this never
/// creates a key or changes existing records. The caller must hold the same
/// exclusive lease and cancellation fence as [`open_store_key_host`].
pub async fn inspect_store_key_host_for_initialization(
    namespace: &str,
) -> Result<KeyHostInitializationState, KeyHostError> {
    let state = shared_state(namespace)?;
    let db = open_keyhost_idb(namespace).await?;
    let names = db.object_store_names();
    if names.length() as usize != ALL_KEYHOST_STORES.len()
        || !ALL_KEYHOST_STORES.iter().all(|name| names.contains(name))
    {
        return Err(KeyHostError::InvalidKey);
    }

    let tx = db
        .transaction_with_str_sequence_and_mode(&stores_array(), IdbTransactionMode::Readonly)
        .map_err(|_| KeyHostError::Unavailable)?;
    let (mut transaction, terminal) = observe_transaction(tx);
    let submitted = (|| {
        let wrapping = transaction.tx.object_store(STORE_WRAPPING_KEYS)?;
        let sealed = transaction.tx.object_store(STORE_SEALED_KEYS)?;
        if [&wrapping, &sealed].into_iter().any(|store| {
            !store.key_path().is_ok_and(|path| path.is_null())
                || store.auto_increment()
                || store.index_names().length() != 0
        }) {
            return Ok(None);
        }
        Ok::<_, JsValue>(Some((
            wrapping.get_all_keys()?,
            wrapping.get(&JsValue::from_str(WRAPPING_KEY_ID))?,
            sealed.get_all_keys()?,
        )))
    })();
    let inventory = match submitted {
        Ok(Some((wrapping, kek, sealed))) => {
            // All callbacks and the transaction terminal observer are installed
            // before awaiting any request.
            let (_wrapping_callbacks, wrapping) = observe_request(wrapping);
            let (_kek_callbacks, kek) = observe_request(kek);
            let (_sealed_callbacks, sealed) = observe_request(sealed);
            async { Ok((wrapping.await?, kek.await?, sealed.await?)) }.await
        }
        Ok(None) => Err(KeyHostError::InvalidKey),
        Err(_) => {
            abort_tx_best_effort(&transaction.tx);
            Err(KeyHostError::Unavailable)
        }
    };
    let end = terminal.await;
    transaction.finished = true;
    let (wrapping_js, kek, sealed_js) = inventory?;
    end?;

    let wrapping = Array::from(&wrapping_js);
    let has_kek = match wrapping.length() {
        0 => false,
        1 if wrapping.get(0).as_string().as_deref() == Some(WRAPPING_KEY_ID) => true,
        _ => return Err(KeyHostError::InvalidKey),
    };
    let sealed = Array::from(&sealed_js);
    for record in sealed.iter() {
        let name = record.as_string().ok_or(KeyHostError::InvalidKey)?;
        parse_store_record_key(&name)?;
    }
    if has_kek {
        validate_initialization_kek(&kek)?;
    } else {
        if !kek.is_undefined() {
            return Err(KeyHostError::InvalidKey);
        }
        if sealed.length() != 0 {
            return Err(KeyHostError::UnknownKey);
        }
    }

    // An earlier interrupted owner can still hold the only copy of a key in
    // memory. Do not let opening a fresh host discard it as a presumed blank.
    let (opened, has_cached_store_keys) = {
        let guard = state.lock().map_err(|_| KeyHostError::Unavailable)?;
        (
            guard.opened,
            !guard.unwrapped.is_empty() || !guard.pending_seal.is_empty(),
        )
    };
    if sealed.length() != 0 || has_cached_store_keys {
        return Ok(KeyHostInitializationState::StoreKeyEvidence);
    }
    let cached_kek = KEYHOST_WRAPPING_KEYS.with(|map| map.borrow().get(namespace).cloned());
    if opened != cached_kek.is_some() || (cached_kek.is_some() && !has_kek) {
        return Err(KeyHostError::OutcomeUnknown);
    }
    if let Some(cached_kek) = cached_kek {
        // CryptoKey clones are not object-identical. Authenticate a transient
        // marker instead of discarding a different, possibly sole cached KEK.
        validate_initialization_kek(cached_kek.as_ref())?;
        let durable_kek = kek
            .dyn_into::<CryptoKey>()
            .map_err(|_| KeyHostError::InvalidKey)?;
        let (crypto, subtle) = web_crypto()?;
        let marker = b"keyhost preparation check";
        let probe_store = LocalStoreId::from_bytes([0; 32]);
        let wrapped = aes_gcm_wrap(&crypto, &subtle, &cached_kek, probe_store, marker).await?;
        if aes_gcm_unwrap(&subtle, &durable_kek, probe_store, &wrapped)
            .await?
            .as_slice()
            != marker
        {
            return Err(KeyHostError::InvalidKey);
        }
    }
    if has_kek {
        Ok(KeyHostInitializationState::PreparedWrappingKey)
    } else {
        Ok(KeyHostInitializationState::Empty)
    }
}

async fn generate_non_extractable_kek(subtle: &SubtleCrypto) -> Result<CryptoKey, KeyHostError> {
    let params = AesKeyGenParams::new("AES-GCM", 256);
    let usages = Array::of2(&JsValue::from_str("encrypt"), &JsValue::from_str("decrypt"));
    let promise = subtle
        .generate_key_with_object(&params, false, &usages)
        .map_err(|_| KeyHostError::Unavailable)?;
    let js_key = JsFuture::from(promise)
        .await
        .map_err(|_| KeyHostError::Unavailable)?;
    let kek = js_key
        .dyn_into::<CryptoKey>()
        .map_err(|_| KeyHostError::Unavailable)?;
    if kek.extractable() {
        return Err(KeyHostError::UnsupportedProtection);
    }
    Ok(kek)
}

fn build_aad(store: LocalStoreId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 32);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(store.as_bytes());
    aad
}

async fn aes_gcm_wrap(
    crypto: &Crypto,
    subtle: &SubtleCrypto,
    kek: &CryptoKey,
    store: LocalStoreId,
    plaintext: &[u8],
) -> Result<Vec<u8>, KeyHostError> {
    let mut iv = [0_u8; GCM_IV_LEN];
    crypto
        .get_random_values_with_u8_array(&mut iv)
        .map_err(|_| KeyHostError::EntropyUnavailable)?;
    let iv_arr = Uint8Array::from(iv.as_slice());
    let params = AesGcmParams::new("AES-GCM", iv_arr.as_ref());
    let aad = build_aad(store);
    let aad_arr = Uint8Array::from(aad.as_slice());
    params.set_additional_data_u8_array(&aad_arr);

    let plain = Zeroizing::new(plaintext.to_vec());
    let promise = subtle
        .encrypt_with_object_and_u8_array(&params, kek, &plain)
        .map_err(|_| KeyHostError::Unavailable)?;
    let ct_js = JsFuture::from(promise)
        .await
        .map_err(|_| KeyHostError::Unavailable)?;
    let ct_buf = ct_js
        .dyn_into::<ArrayBuffer>()
        .map_err(|_| KeyHostError::Unavailable)?;
    let ct = Uint8Array::new(&ct_buf).to_vec();

    let mut out = Vec::with_capacity(GCM_IV_LEN + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

async fn aes_gcm_unwrap(
    subtle: &SubtleCrypto,
    kek: &CryptoKey,
    store: LocalStoreId,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyHostError> {
    if blob.len() <= GCM_IV_LEN {
        return Err(KeyHostError::InvalidKey);
    }
    let iv_arr = Uint8Array::from(&blob[..GCM_IV_LEN]);
    let params = AesGcmParams::new("AES-GCM", iv_arr.as_ref());
    let aad = build_aad(store);
    let aad_arr = Uint8Array::from(aad.as_slice());
    params.set_additional_data_u8_array(&aad_arr);

    let ct = &blob[GCM_IV_LEN..];
    let promise = subtle
        .decrypt_with_object_and_u8_array(&params, kek, ct)
        .map_err(|_| KeyHostError::InvalidKey)?;
    let pt_js = JsFuture::from(promise)
        .await
        .map_err(|_| KeyHostError::InvalidKey)?;
    let pt_buf = pt_js
        .dyn_into::<ArrayBuffer>()
        .map_err(|_| KeyHostError::InvalidKey)?;
    let pt_view = Uint8Array::new(&pt_buf);
    let plain = Zeroizing::new(pt_view.to_vec());
    pt_view.fill(0, 0, pt_view.length());
    Ok(plain)
}

/// Initializes the isolated IndexedDB store `noosalt-keyhost-v1:{namespace}`,
/// ensures a non-extractable WebCrypto AES-256-GCM wrapping key exists, and
/// unwraps any sealed store keys into `Zeroizing` memory.
///
/// The caller must hold and serialize an exclusive namespace lease, and keep
/// this operation alive to its terminal result even when its waiter cancels.
/// After an error, abandon the session instead of replaying its pending keys.
pub async fn open_store_key_host(namespace: &str) -> Result<(), KeyHostError> {
    let activity = KeyHostActivity::begin(namespace)?;
    // A new owner reloads only the durable view, never a previous pending one.
    activity.invalidate();
    let (_crypto, subtle) = web_crypto()?;
    let db = open_keyhost_idb(namespace).await?;
    request_persistent_storage_best_effort().await;
    let (kek_val, sealed_pairs) = read_keyhost_records(&db).await?;

    let kek = if kek_val.is_null() || kek_val.is_undefined() {
        if !sealed_pairs.is_empty() {
            return Err(KeyHostError::UnknownKey);
        }
        let generated = generate_non_extractable_kek(&subtle).await?;
        write_transaction(&db, |tx| {
            tx.object_store(STORE_WRAPPING_KEYS)?
                .put_with_key(generated.as_ref(), &JsValue::from_str(WRAPPING_KEY_ID))?;
            Ok(())
        })
        .await?;
        generated
    } else {
        let key = kek_val
            .dyn_into::<CryptoKey>()
            .map_err(|_| KeyHostError::InvalidKey)?;
        if key.extractable() {
            return Err(KeyHostError::UnsupportedProtection);
        }
        key
    };

    let mut unwrapped = BTreeMap::new();
    for (record_key, blob) in sealed_pairs {
        let store_id = parse_store_record_key(&record_key)?;
        let plain = aes_gcm_unwrap(&subtle, &kek, store_id, &blob).await?;
        let _ = secret::decode(store_id, &plain)?;
        unwrapped.insert(store_id, plain);
    }

    KEYHOST_WRAPPING_KEYS.with(|map| {
        map.borrow_mut().insert(namespace.to_owned(), kek);
    });
    let mut guard = activity
        .state
        .lock()
        .map_err(|_| KeyHostError::Unavailable)?;
    guard.opened = true;
    guard.unwrapped = unwrapped;
    guard.pending_seal.clear();
    drop(guard);
    activity.complete();
    Ok(())
}

/// Seals all newly provisioned store keys with the non-extractable WebCrypto
/// wrapping key and persists them atomically into `noosalt-keyhost-v1:{namespace}`.
/// The ownership and cancellation contract of [`open_store_key_host`] applies.
pub async fn flush_store_key_host(namespace: &str) -> Result<(), KeyHostError> {
    let activity = KeyHostActivity::begin(namespace)?;
    let (crypto, subtle) = web_crypto()?;
    let pending: Vec<(LocalStoreId, Zeroizing<Vec<u8>>)> = {
        let guard = activity
            .state
            .lock()
            .map_err(|_| KeyHostError::Unavailable)?;
        if !guard.opened {
            return Err(KeyHostError::Unavailable);
        }
        guard
            .pending_seal
            .iter()
            .map(|(k, v)| (*k, Zeroizing::new(v.to_vec())))
            .collect()
    };
    if pending.is_empty() {
        activity.complete();
        return Ok(());
    }

    let kek = KEYHOST_WRAPPING_KEYS
        .with(|map| map.borrow().get(namespace).cloned())
        .ok_or(KeyHostError::Unavailable)?;
    if kek.extractable() {
        return Err(KeyHostError::UnsupportedProtection);
    }

    let mut wrapped = Vec::with_capacity(pending.len());
    for (store_id, plain) in &pending {
        let blob = aes_gcm_wrap(&crypto, &subtle, &kek, *store_id, plain).await?;
        wrapped.push((*store_id, store_record_key(*store_id), blob));
    }

    let db = open_keyhost_idb(namespace).await?;
    write_transaction(&db, |tx| {
        let store = tx.object_store(STORE_SEALED_KEYS)?;
        for (_, key_name, blob) in &wrapped {
            let arr = Uint8Array::from(blob.as_slice());
            store.put_with_key(arr.as_ref(), &JsValue::from_str(key_name))?;
        }
        Ok(())
    })
    .await?;

    let mut guard = activity
        .state
        .lock()
        .map_err(|_| KeyHostError::Unavailable)?;
    for (store_id, _) in pending {
        guard.pending_seal.remove(&store_id);
    }
    drop(guard);
    activity.complete();
    Ok(())
}

/// Clears and deletes the IndexedDB database `noosalt-keyhost-v1:{namespace}`
/// along with all in-memory wrapping/sealed keys for `namespace`.
/// The ownership and cancellation contract of [`open_store_key_host`] applies.
pub async fn delete_store_key_host(namespace: &str) -> Result<(), KeyHostError> {
    let activity = KeyHostActivity::begin(namespace)?;
    activity.invalidate();
    let db = open_keyhost_idb(namespace).await?;
    write_transaction(&db, |tx| {
        for name in ALL_KEYHOST_STORES {
            tx.object_store(name)?.clear()?;
        }
        Ok(())
    })
    .await?;
    db.close();
    KEYHOST_IDB_HANDLES.with(|map| {
        map.borrow_mut().remove(namespace);
    });
    delete_keyhost_idb(namespace).await?;
    if let Ok(mut guard) = states_map().lock() {
        guard.remove(namespace);
    }
    activity.complete();
    Ok(())
}

async fn delete_keyhost_idb(namespace: &str) -> Result<(), KeyHostError> {
    let factory = indexed_db_factory()?;
    let request: IdbOpenDbRequest = factory
        .delete_database(&keyhost_db_name(namespace))
        .map_err(|_| KeyHostError::Unavailable)?;
    let (slot, fut) = oneshot_pair::<()>();
    let slot_ok = Rc::clone(&slot);
    let on_success = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        resolve_oneshot(&slot_ok, Ok(()));
    });
    let on_error = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        resolve_oneshot(&slot, Err(KeyHostError::OutcomeUnknown));
    });
    request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
    request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    let result = fut.await;
    request.set_onsuccess(None);
    request.set_onerror(None);
    drop(on_success);
    drop(on_error);
    result
}

/// WebCrypto + isolated IndexedDB store-key adapter for `wasm32` runtimes.
pub struct WebStoreKeyHost {
    namespace: String,
}

impl WebStoreKeyHost {
    pub fn open(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
        }
    }
}

impl StoreKeyHost for WebStoreKeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        let state = shared_state(&self.namespace)?;
        let mut guard = state.lock().map_err(|_| KeyHostError::Unavailable)?;
        if !guard.opened {
            return Err(KeyHostError::Unavailable);
        }
        if let Some(existing) = guard
            .unwrapped
            .get(&store)
            .or_else(|| guard.pending_seal.get(&store))
        {
            let key = secret::decode(store, existing)?;
            return Ok(ProtectedStoreKey::system_software(store, key));
        }
        if interaction == KeyHostInteraction::NonInteractive {
            return Err(KeyHostError::InteractionRequired);
        }
        let key = LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
        let payload = Zeroizing::new(secret::encode(store, &key).to_vec());
        let restored = secret::decode(store, &payload)?;
        if !secret::same(&key, &restored) {
            return Err(KeyHostError::InvalidKey);
        }
        guard
            .unwrapped
            .insert(store, Zeroizing::new(payload.to_vec()));
        guard.pending_seal.insert(store, payload);
        Ok(ProtectedStoreKey::system_software(store, restored))
    }

    fn unseal(
        &mut self,
        store: LocalStoreId,
        _interaction: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        let state = shared_state(&self.namespace)?;
        let guard = state.lock().map_err(|_| KeyHostError::Unavailable)?;
        if !guard.opened {
            return Err(KeyHostError::Unavailable);
        }
        let Some(existing) = guard
            .unwrapped
            .get(&store)
            .or_else(|| guard.pending_seal.get(&store))
        else {
            return Err(KeyHostError::UnknownKey);
        };
        let key = secret::decode(store, existing)?;
        Ok(ProtectedStoreKey::system_software(store, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use js_sys::Promise;
    use std::task::Context;
    use wasm_bindgen_test::*;

    struct MethodOverride {
        target: JsValue,
        key: JsValue,
        original: JsValue,
        had_own: bool,
    }

    impl MethodOverride {
        fn install(target: &JsValue, name: &str, method: &Function) -> Self {
            let key = JsValue::from_str(name);
            let target = target.clone();
            let had_own = Object::has_own(target.unchecked_ref::<Object>(), &key);
            let original = Reflect::get(&target, &key).unwrap();
            assert!(Reflect::set(&target, &key, method).unwrap());
            Self {
                target,
                key,
                original,
                had_own,
            }
        }
    }

    impl Drop for MethodOverride {
        fn drop(&mut self) {
            if self.had_own {
                let _ = Reflect::set(&self.target, &self.key, &self.original);
            } else {
                let _ = Reflect::delete_property(self.target.unchecked_ref::<Object>(), &self.key);
            }
        }
    }

    fn has_web_keyhost() -> bool {
        let available = indexed_db_factory().is_ok() && web_crypto().is_ok();
        assert!(
            available || option_env!("WASM_BINDGEN_USE_BROWSER").is_none(),
            "browser tests require IndexedDB and WebCrypto"
        );
        available
    }

    fn ignore_strict(db: &IdbDatabase) -> MethodOverride {
        let method = Function::new_with_args(
            "stores, mode, options",
            r#"
            const tx = IDBDatabase.prototype.transaction.call(this, stores, mode);
            if (mode === 'readwrite') {
                tx.addEventListener('abort', () => {
                    this.__keyhostAborts = (this.__keyhostAborts || 0) + 1;
                });
            }
            return tx;
            "#,
        );
        MethodOverride::install(db.as_ref(), "transaction", &method)
    }

    fn abort_count(db: &IdbDatabase) -> f64 {
        Reflect::get(db, &JsValue::from_str("__keyhostAborts"))
            .unwrap()
            .as_f64()
            .unwrap_or_default()
    }

    struct DeterministicEntropy(u8);
    impl EntropySource for DeterministicEntropy {
        fn fill_256_bits(
            &mut self,
            dest: &mut [u8; 32],
        ) -> Result<(), protocol_crypto::EntropyUnavailable> {
            for b in dest {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[wasm_bindgen_test]
    async fn web_keyhost_seals_with_non_extractable_kek_and_fails_closed_without_webcrypto() {
        let ns = "wasm-keyhost-unit-v1";
        let store = LocalStoreId::from_bytes([0x42; 32]);

        if indexed_db_factory().is_err() || web_crypto().is_err() {
            assert_eq!(
                open_store_key_host(ns).await,
                Err(KeyHostError::Unavailable)
            );
            return;
        }

        delete_store_key_host(ns).await.unwrap();
        open_store_key_host(ns).await.unwrap();
        let kek_extractable = KEYHOST_WRAPPING_KEYS.with(|map| {
            map.borrow()
                .get(ns)
                .map(|k| k.extractable())
                .expect("KEK must exist")
        });
        assert!(!kek_extractable);

        let mut host = WebStoreKeyHost::open(ns);
        let provisioned = host
            .provision(
                store,
                KeyHostInteraction::UserInitiated,
                &mut DeterministicEntropy(7),
            )
            .unwrap();
        assert_eq!(provisioned.store_id(), store);
        flush_store_key_host(ns).await.unwrap();

        // Simulate reload: clear memory cache, keep IDB wrapping key & sealed store key.
        if let Ok(state) = shared_state(ns)
            && let Ok(mut guard) = state.lock()
        {
            guard.opened = false;
            guard.unwrapped.clear();
            guard.pending_seal.clear();
        }
        KEYHOST_WRAPPING_KEYS.with(|map| {
            map.borrow_mut().remove(ns);
        });
        open_store_key_host(ns).await.unwrap();
        let unsealed = host
            .unseal(store, KeyHostInteraction::NonInteractive)
            .unwrap();
        assert_eq!(unsealed.store_id(), store);
        delete_store_key_host(ns).await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn initialization_inventory_preserves_keys_and_rejects_unknown_preparation() {
        if !has_web_keyhost() {
            return;
        }
        let ns = "wasm-keyhost-initialization-evidence-v1";
        delete_store_key_host(ns).await.unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::Empty)
        );
        let db = open_keyhost_idb(ns).await.unwrap();
        let (kek, records) = read_keyhost_records(&db).await.unwrap();
        assert!(kek.is_undefined());
        assert!(records.is_empty());

        open_store_key_host(ns).await.unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::PreparedWrappingKey)
        );
        let (original_kek, _) = read_keyhost_records(&db).await.unwrap();
        let original_kek = original_kek.dyn_into::<CryptoKey>().unwrap();
        let (crypto, subtle) = web_crypto().unwrap();
        let store = LocalStoreId::from_bytes([0x71; 32]);
        let wrapped = aes_gcm_wrap(&crypto, &subtle, &original_kek, store, b"same wrapping key")
            .await
            .unwrap();
        // Reopening a prepared host must reuse the actual KEK, not merely
        // leave behind another non-extractable key under the same record name.
        open_store_key_host(ns).await.unwrap();
        let (reopened_kek, _) = read_keyhost_records(&db).await.unwrap();
        let reopened_kek = reopened_kek.dyn_into::<CryptoKey>().unwrap();
        assert_eq!(
            aes_gcm_unwrap(&subtle, &reopened_kek, store, &wrapped)
                .await
                .unwrap()
                .as_slice(),
            b"same wrapping key"
        );
        let abort_probe = Function::new_with_args(
            "stores, mode, options",
            r#"
            const tx = IDBDatabase.prototype.transaction.call(this, stores, mode, options);
            if (mode === 'readonly') {
                tx.addEventListener('abort', () => { this.__probeAbortFinished = true; });
                const objectStore = tx.objectStore.bind(tx);
                tx.objectStore = name => {
                    const store = objectStore(name);
                    if (name === 'sealed_store_keys') {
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
        let patch = MethodOverride::install(db.as_ref(), "transaction", &abort_probe);
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Err(KeyHostError::OutcomeUnknown)
        );
        assert_eq!(
            Reflect::get(&db, &JsValue::from_str("__probeAbortFinished"))
                .unwrap()
                .as_bool(),
            Some(true)
        );
        drop(patch);
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::PreparedWrappingKey)
        );
        let replacement = generate_non_extractable_kek(&subtle).await.unwrap();
        write_transaction(&db, |tx| {
            tx.object_store(STORE_WRAPPING_KEYS)?
                .put_with_key(replacement.as_ref(), &JsValue::from_str(WRAPPING_KEY_ID))?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Err(KeyHostError::InvalidKey),
            "a different durable KEK must not discard the cached original"
        );
        assert!(KEYHOST_WRAPPING_KEYS.with(|map| map.borrow().contains_key(ns)));
        assert!(!read_keyhost_records(&db).await.unwrap().0.is_undefined());
        write_transaction(&db, |tx| {
            tx.object_store(STORE_WRAPPING_KEYS)?
                .delete(&JsValue::from_str(WRAPPING_KEY_ID))?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Err(KeyHostError::OutcomeUnknown),
            "a cached-only KEK must not be silently replaced"
        );
        assert!(KEYHOST_WRAPPING_KEYS.with(|map| map.borrow().contains_key(ns)));
        write_transaction(&db, |tx| {
            tx.object_store(STORE_WRAPPING_KEYS)?
                .put_with_key(original_kek.as_ref(), &JsValue::from_str(WRAPPING_KEY_ID))?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::PreparedWrappingKey)
        );

        let mut host = WebStoreKeyHost::open(ns);
        host.provision(
            store,
            KeyHostInteraction::UserInitiated,
            &mut DeterministicEntropy(11),
        )
        .unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::StoreKeyEvidence),
            "an unflushed in-memory key is not an empty host"
        );
        let original_key = {
            let state = shared_state(ns).unwrap();
            let guard = state.lock().unwrap();
            secret::decode(store, guard.unwrapped.get(&store).unwrap()).unwrap()
        };
        flush_store_key_host(ns).await.unwrap();
        let (_, before) = read_keyhost_records(&db).await.unwrap();
        let activity = KeyHostActivity::begin(ns).unwrap();
        activity.invalidate(); // simulate a new page after the durable flush
        activity.complete();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::StoreKeyEvidence)
        );
        assert_eq!(read_keyhost_records(&db).await.unwrap().1, before);
        open_store_key_host(ns).await.unwrap();
        assert_eq!(
            host.unseal(store, KeyHostInteraction::NonInteractive)
                .unwrap()
                .store_id(),
            store
        );
        let recovered_key = {
            let state = shared_state(ns).unwrap();
            let guard = state.lock().unwrap();
            secret::decode(store, guard.unwrapped.get(&store).unwrap()).unwrap()
        };
        assert!(secret::same(&original_key, &recovered_key));

        write_transaction(&db, |tx| {
            tx.object_store(STORE_WRAPPING_KEYS)?.put_with_key(
                Uint8Array::from(&[9_u8, 8][..]).as_ref(),
                &JsValue::from_str("legacy"),
            )?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Err(KeyHostError::InvalidKey)
        );
        // Failed inspection must not clear even the in-memory key copy.
        assert!(
            host.unseal(store, KeyHostInteraction::NonInteractive)
                .is_ok()
        );
        assert_eq!(read_keyhost_records(&db).await.unwrap().1, before);
        let tx = db
            .transaction_with_str_and_mode(STORE_WRAPPING_KEYS, IdbTransactionMode::Readonly)
            .unwrap();
        let (mut transaction, terminal) = observe_transaction(tx);
        let (_callbacks, value) = observe_request(
            transaction
                .tx
                .object_store(STORE_WRAPPING_KEYS)
                .unwrap()
                .get(&JsValue::from_str("legacy"))
                .unwrap(),
        );
        assert_eq!(read_uint8_vec(&value.await.unwrap()).unwrap(), vec![9, 8]);
        terminal.await.unwrap();
        transaction.finished = true;

        // A sealed key without its KEK is a partial/damaged state, not empty.
        write_transaction(&db, |tx| {
            let wrapping = tx.object_store(STORE_WRAPPING_KEYS)?;
            wrapping.delete(&JsValue::from_str("legacy"))?;
            wrapping.delete(&JsValue::from_str(WRAPPING_KEY_ID))?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Err(KeyHostError::UnknownKey)
        );
        assert_eq!(read_keyhost_records(&db).await.unwrap().1, before);
        assert!(
            host.unseal(store, KeyHostInteraction::NonInteractive)
                .is_ok()
        );
        delete_store_key_host(ns).await.unwrap();

        let db = open_keyhost_idb(ns).await.unwrap();
        write_transaction(&db, |tx| {
            tx.object_store(STORE_WRAPPING_KEYS)?.put_with_key(
                Uint8Array::from(&[1_u8, 2][..]).as_ref(),
                &JsValue::from_str(WRAPPING_KEY_ID),
            )?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Err(KeyHostError::InvalidKey)
        );
        assert_eq!(
            read_uint8_vec(&read_keyhost_records(&db).await.unwrap().0).unwrap(),
            vec![1, 2]
        );
        for (bits, extractable, usages, expected) in [
            (
                128,
                false,
                Array::of2(&JsValue::from_str("encrypt"), &JsValue::from_str("decrypt")),
                KeyHostError::InvalidKey,
            ),
            (
                256,
                true,
                Array::of2(&JsValue::from_str("encrypt"), &JsValue::from_str("decrypt")),
                KeyHostError::UnsupportedProtection,
            ),
            (
                256,
                false,
                Array::of1(&JsValue::from_str("encrypt")),
                KeyHostError::InvalidKey,
            ),
        ] {
            let key = JsFuture::from(
                subtle
                    .generate_key_with_object(
                        &AesKeyGenParams::new("AES-GCM", bits),
                        extractable,
                        &usages,
                    )
                    .unwrap(),
            )
            .await
            .unwrap();
            write_transaction(&db, |tx| {
                tx.object_store(STORE_WRAPPING_KEYS)?
                    .put_with_key(&key, &JsValue::from_str(WRAPPING_KEY_ID))?;
                Ok(())
            })
            .await
            .unwrap();
            assert_eq!(
                inspect_store_key_host_for_initialization(ns).await,
                Err(expected)
            );
        }
        delete_store_key_host(ns).await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn failed_seal_batch_waits_for_abort_and_discards_pending_keys() {
        if !has_web_keyhost() {
            return;
        }
        let ns = "wasm-keyhost-partial-batch-v1";
        delete_store_key_host(ns).await.unwrap();
        open_store_key_host(ns).await.unwrap();
        let first = LocalStoreId::from_bytes([0x31; 32]);
        let second = LocalStoreId::from_bytes([0x32; 32]);
        let mut host = WebStoreKeyHost::open(ns);
        for store in [first, second] {
            host.provision(
                store,
                KeyHostInteraction::UserInitiated,
                &mut DeterministicEntropy(4),
            )
            .unwrap();
        }

        let db = open_keyhost_idb(ns).await.unwrap();
        let fail_second_put = Function::new_with_args(
            "stores, mode, options",
            r#"
            const tx = IDBDatabase.prototype.transaction.call(this, stores, mode, options);
            if (mode === 'readwrite') {
                tx.addEventListener('abort', () => { this.__keyhostAborted = true; });
                const objectStore = tx.objectStore.bind(tx);
                tx.objectStore = (name) => {
                    const store = objectStore(name);
                    if (name === 'sealed_store_keys') {
                        const put = store.put.bind(store);
                        let count = 0;
                        store.put = (...args) => {
                            this.__keyhostPuts = ++count;
                            if (count === 2) throw new DOMException('injected', 'DataError');
                            return put(...args);
                        };
                    }
                    return store;
                };
            }
            return tx;
            "#,
        );
        let patch = MethodOverride::install(db.as_ref(), "transaction", &fail_second_put);
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::OutcomeUnknown)
        );
        assert_eq!(
            Reflect::get(&db, &JsValue::from_str("__keyhostPuts"))
                .unwrap()
                .as_f64(),
            Some(2.0)
        );
        assert_eq!(
            Reflect::get(&db, &JsValue::from_str("__keyhostAborted"))
                .unwrap()
                .as_bool(),
            Some(true),
            "the write must not return before the abort event"
        );
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::Unavailable)
        );
        assert!(matches!(
            host.unseal(first, KeyHostInteraction::NonInteractive),
            Err(KeyHostError::Unavailable)
        ));
        drop(patch);
        let (_, records) = read_keyhost_records(&db).await.unwrap();
        assert!(records.is_empty(), "the first put must also roll back");

        // A new owner reloads durable records, not the failed pending batch.
        open_store_key_host(ns).await.unwrap();
        for store in [first, second] {
            assert!(matches!(
                host.unseal(store, KeyHostInteraction::NonInteractive),
                Err(KeyHostError::UnknownKey)
            ));
        }
        delete_store_key_host(ns).await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn bubbling_request_error_is_not_a_transaction_terminal_event() {
        if !has_web_keyhost() {
            return;
        }
        let ns = "wasm-keyhost-request-error-v1";
        delete_store_key_host(ns).await.unwrap();
        let db = open_keyhost_idb(ns).await.unwrap();
        write_transaction(&db, |tx| {
            let value = Uint8Array::from(&[1_u8][..]);
            tx.object_store(STORE_SEALED_KEYS)?
                .put_with_key(value.as_ref(), &JsValue::from_str("existing"))?;
            Ok(())
        })
        .await
        .unwrap();

        let observe_events = Function::new_with_args(
            "stores, mode, options",
            r#"
            const tx = IDBDatabase.prototype.transaction.call(this, stores, mode, options);
            tx.addEventListener('error', () => { this.__keyhostErrorSeen = true; });
            tx.addEventListener('abort', () => { this.__keyhostAbortSeen = true; });
            return tx;
            "#,
        );
        let patch = MethodOverride::install(db.as_ref(), "transaction", &observe_events);
        let mut write = Box::pin(write_transaction(&db, |tx| {
            let store = tx.object_store(STORE_SEALED_KEYS)?;
            let value = Uint8Array::from(&[2_u8][..]);
            store.put_with_key(value.as_ref(), &JsValue::from_str("draft"))?;
            // The duplicate add fails asynchronously and bubbles an error.
            store.add_with_key(value.as_ref(), &JsValue::from_str("existing"))?;
            Ok(())
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(write.as_mut().poll(&mut cx).is_pending());
        assert!(
            Reflect::get(&db, &JsValue::from_str("__keyhostAbortSeen"))
                .unwrap()
                .is_undefined()
        );
        assert_eq!(write.await, Err(KeyHostError::OutcomeUnknown));
        for name in ["__keyhostErrorSeen", "__keyhostAbortSeen"] {
            assert_eq!(
                Reflect::get(&db, &JsValue::from_str(name))
                    .unwrap()
                    .as_bool(),
                Some(true)
            );
        }
        drop(patch);
        let (_, records) = read_keyhost_records(&db).await.unwrap();
        assert_eq!(records, vec![("existing".to_owned(), vec![1])]);
        delete_store_key_host(ns).await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn strict_durability_is_required_for_create_flush_and_delete() {
        if !has_web_keyhost() {
            return;
        }
        let ns = "wasm-keyhost-strict-v1";
        delete_store_key_host(ns).await.unwrap();
        let db = open_keyhost_idb(ns).await.unwrap();

        let patch = ignore_strict(&db);
        assert_eq!(
            open_store_key_host(ns).await,
            Err(KeyHostError::OutcomeUnknown)
        );
        assert_eq!(abort_count(&db), 1.0);
        let (kek, records) = read_keyhost_records(&db).await.unwrap();
        assert!(kek.is_undefined());
        assert!(records.is_empty());
        drop(patch);

        open_store_key_host(ns).await.unwrap();
        let saved = LocalStoreId::from_bytes([0x41; 32]);
        let pending = LocalStoreId::from_bytes([0x42; 32]);
        let mut host = WebStoreKeyHost::open(ns);
        host.provision(
            saved,
            KeyHostInteraction::UserInitiated,
            &mut DeterministicEntropy(8),
        )
        .unwrap();
        flush_store_key_host(ns).await.unwrap();
        host.provision(
            pending,
            KeyHostInteraction::UserInitiated,
            &mut DeterministicEntropy(9),
        )
        .unwrap();

        let patch = ignore_strict(&db);
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::OutcomeUnknown)
        );
        assert_eq!(abort_count(&db), 2.0);
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::Unavailable)
        );
        let (_, records) = read_keyhost_records(&db).await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, store_record_key(saved));
        drop(patch);

        open_store_key_host(ns).await.unwrap();
        assert!(
            host.unseal(saved, KeyHostInteraction::NonInteractive)
                .is_ok()
        );
        assert!(matches!(
            host.unseal(pending, KeyHostInteraction::NonInteractive),
            Err(KeyHostError::UnknownKey)
        ));
        let patch = ignore_strict(&db);
        assert_eq!(
            delete_store_key_host(ns).await,
            Err(KeyHostError::OutcomeUnknown)
        );
        assert_eq!(abort_count(&db), 3.0);
        let (kek, records) = read_keyhost_records(&db).await.unwrap();
        assert!(!kek.is_undefined());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, store_record_key(saved));
        drop(patch);
        open_store_key_host(ns).await.unwrap();
        assert!(
            host.unseal(saved, KeyHostInteraction::NonInteractive)
                .is_ok()
        );

        // A later synchronous failure must also roll back an earlier clear.
        let fail_second_clear = Function::new_with_args(
            "stores, mode, options",
            r#"
            const tx = IDBDatabase.prototype.transaction.call(this, stores, mode, options);
            if (mode === 'readwrite') {
                tx.addEventListener('abort', () => { this.__deleteAborted = true; });
                const objectStore = tx.objectStore.bind(tx);
                tx.objectStore = (name) => {
                    if (name === 'sealed_store_keys') {
                        throw new DOMException('injected', 'NotFoundError');
                    }
                    const store = objectStore(name);
                    const clear = store.clear.bind(store);
                    store.clear = () => {
                        const request = clear();
                        this.__firstClearQueued = true;
                        return request;
                    };
                    return store;
                };
            }
            return tx;
            "#,
        );
        let patch = MethodOverride::install(db.as_ref(), "transaction", &fail_second_clear);
        assert_eq!(
            delete_store_key_host(ns).await,
            Err(KeyHostError::OutcomeUnknown)
        );
        for name in ["__firstClearQueued", "__deleteAborted"] {
            assert_eq!(
                Reflect::get(&db, &JsValue::from_str(name))
                    .unwrap()
                    .as_bool(),
                Some(true)
            );
        }
        drop(patch);
        let (kek, records) = read_keyhost_records(&db).await.unwrap();
        assert!(!kek.is_undefined());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, store_record_key(saved));
        open_store_key_host(ns).await.unwrap();
        assert!(
            host.unseal(saved, KeyHostInteraction::NonInteractive)
                .is_ok()
        );
        delete_store_key_host(ns).await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn blocked_open_is_nonterminal_and_delete_reports_open_failure() {
        if !has_web_keyhost() {
            return;
        }
        let ns = "wasm-keyhost-open-boundary-v1";
        delete_store_key_host(ns).await.unwrap();
        let factory = indexed_db_factory().unwrap();
        let inject_blocked = Function::new_with_args(
            "name, version",
            r#"
            const request = IDBFactory.prototype.open.call(this, name, version);
            queueMicrotask(() => {
                this.__keyhostBlocked = true;
                request.dispatchEvent(new Event('blocked'));
            });
            return request;
            "#,
        );
        let patch = MethodOverride::install(factory.as_ref(), "open", &inject_blocked);
        let mut opening = Box::pin(open_keyhost_idb(ns));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(opening.as_mut().poll(&mut cx).is_pending());
        JsFuture::from(Promise::resolve(&JsValue::UNDEFINED))
            .await
            .unwrap();
        assert_eq!(
            Reflect::get(&factory, &JsValue::from_str("__keyhostBlocked"))
                .unwrap()
                .as_bool(),
            Some(true)
        );
        assert!(opening.as_mut().poll(&mut cx).is_pending());
        opening.await.unwrap();
        drop(patch);
        delete_store_key_host(ns).await.unwrap();

        let reject_open = Function::new_with_args(
            "name, version",
            "throw new DOMException('injected open failure', 'InvalidStateError');",
        );
        let patch = MethodOverride::install(factory.as_ref(), "open", &reject_open);
        assert_eq!(
            delete_store_key_host(ns).await,
            Err(KeyHostError::Unavailable)
        );
        drop(patch);
        delete_store_key_host(ns).await.unwrap();
    }

    #[wasm_bindgen_test]
    async fn webcrypto_faults_fail_closed_without_persisting_keys_or_corrupting_state() {
        if !has_web_keyhost() {
            return;
        }
        let ns = "wasm-keyhost-webcrypto-faults-v1";
        delete_store_key_host(ns).await.unwrap();

        let global = js_sys::global();
        let subtle_proto = Reflect::get(
            &Reflect::get(&global, &JsValue::from_str("SubtleCrypto")).unwrap(),
            &JsValue::from_str("prototype"),
        )
        .unwrap();
        let crypto_proto = Reflect::get(
            &Reflect::get(&global, &JsValue::from_str("Crypto")).unwrap(),
            &JsValue::from_str("prototype"),
        )
        .unwrap();

        // Fault A: SubtleCrypto.generateKey rejects during open.
        let reject_generate = Function::new_no_args(
            "return Promise.reject(new DOMException('injected generateKey failure', 'OperationError'));",
        );
        let patch = MethodOverride::install(&subtle_proto, "generateKey", &reject_generate);
        assert_eq!(
            open_store_key_host(ns).await,
            Err(KeyHostError::Unavailable)
        );
        drop(patch);
        assert!(KEYHOST_WRAPPING_KEYS.with(|map| !map.borrow().contains_key(ns)));
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::Empty)
        );

        // Fault B: SubtleCrypto.generateKey returns an extractable KEK.
        let orig_generate = Reflect::get(&subtle_proto, &JsValue::from_str("generateKey")).unwrap();
        let wrapper_factory = Function::new_with_args(
            "orig",
            "return function(algorithm, _extractable, keyUsages) { return orig.call(this, algorithm, true, keyUsages); };",
        );
        let force_extractable: Function = wrapper_factory
            .call1(&JsValue::UNDEFINED, &orig_generate)
            .unwrap()
            .dyn_into()
            .unwrap();
        let patch = MethodOverride::install(&subtle_proto, "generateKey", &force_extractable);
        assert_eq!(
            open_store_key_host(ns).await,
            Err(KeyHostError::UnsupportedProtection)
        );
        drop(patch);
        assert!(KEYHOST_WRAPPING_KEYS.with(|map| !map.borrow().contains_key(ns)));
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::Empty)
        );

        // Fault C: Crypto.getRandomValues throws during flush_store_key_host.
        open_store_key_host(ns).await.unwrap();
        let mut host = WebStoreKeyHost::open(ns);
        let store_c = LocalStoreId::from_bytes([0x51; 32]);
        host.provision(
            store_c,
            KeyHostInteraction::UserInitiated,
            &mut DeterministicEntropy(11),
        )
        .unwrap();
        let throw_rng =
            Function::new_no_args("throw new DOMException('entropy fault', 'OperationError');");
        let patch = MethodOverride::install(&crypto_proto, "getRandomValues", &throw_rng);
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::EntropyUnavailable)
        );
        drop(patch);
        {
            let state = shared_state(ns).unwrap();
            let guard = state.lock().unwrap();
            assert!(!guard.opened && guard.pending_seal.is_empty());
        }
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::Unavailable)
        );
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::PreparedWrappingKey)
        );

        // Fault D: SubtleCrypto.encrypt rejects during flush_store_key_host.
        open_store_key_host(ns).await.unwrap();
        let store_d = LocalStoreId::from_bytes([0x52; 32]);
        host.provision(
            store_d,
            KeyHostInteraction::UserInitiated,
            &mut DeterministicEntropy(12),
        )
        .unwrap();
        let reject_encrypt = Function::new_no_args(
            "return Promise.reject(new DOMException('encrypt fault', 'OperationError'));",
        );
        let patch = MethodOverride::install(&subtle_proto, "encrypt", &reject_encrypt);
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::Unavailable)
        );
        drop(patch);
        {
            let state = shared_state(ns).unwrap();
            let guard = state.lock().unwrap();
            assert!(!guard.opened && guard.pending_seal.is_empty());
        }
        assert_eq!(
            flush_store_key_host(ns).await,
            Err(KeyHostError::Unavailable)
        );
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::PreparedWrappingKey)
        );

        // Fault E: SubtleCrypto.decrypt rejects on reload without corrupting stored records.
        open_store_key_host(ns).await.unwrap();
        let store_e = LocalStoreId::from_bytes([0x53; 32]);
        host.provision(
            store_e,
            KeyHostInteraction::UserInitiated,
            &mut DeterministicEntropy(13),
        )
        .unwrap();
        flush_store_key_host(ns).await.unwrap();
        assert_eq!(
            inspect_store_key_host_for_initialization(ns).await,
            Ok(KeyHostInitializationState::StoreKeyEvidence)
        );
        if let Ok(state) = shared_state(ns)
            && let Ok(mut guard) = state.lock()
        {
            guard.opened = false;
            guard.unwrapped.clear();
            guard.pending_seal.clear();
        }
        KEYHOST_WRAPPING_KEYS.with(|map| {
            map.borrow_mut().remove(ns);
        });
        let reject_decrypt = Function::new_no_args(
            "return Promise.reject(new DOMException('decrypt fault', 'OperationError'));",
        );
        let patch = MethodOverride::install(&subtle_proto, "decrypt", &reject_decrypt);
        assert_eq!(open_store_key_host(ns).await, Err(KeyHostError::InvalidKey));
        assert!(matches!(
            host.unseal(store_e, KeyHostInteraction::NonInteractive),
            Err(KeyHostError::Unavailable)
        ));
        drop(patch);

        open_store_key_host(ns).await.unwrap();
        assert_eq!(
            host.unseal(store_e, KeyHostInteraction::NonInteractive)
                .unwrap()
                .store_id(),
            store_e
        );
        delete_store_key_host(ns).await.unwrap();
    }
}
