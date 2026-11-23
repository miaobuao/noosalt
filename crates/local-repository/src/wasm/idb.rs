use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use js_sys::{Array, Function, Object, Reflect, Uint8Array};
use protocol_types::codec::WireValue;
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use replica_kernel::repository::RepositoryError;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use web_sys::{
    Event, IdbDatabase, IdbFactory, IdbObjectStore, IdbOpenDbRequest, IdbRequest, IdbTransaction,
    IdbTransactionMode,
};

use super::state::{
    ALL_STORES, OneshotReceiver, STORE_META, STORE_OBJECTS, STORE_RECORDS, SharedNamespaceState,
    oneshot_pair, resolve_oneshot,
};

thread_local! {
    pub(super) static IDB_HANDLES: RefCell<BTreeMap<String, IdbDatabase>> = const { RefCell::new(BTreeMap::new()) };
}

pub(super) fn db_name(namespace: &str) -> String {
    format!("noosalt-v1:{namespace}")
}

pub(super) fn indexed_db_factory() -> Result<IdbFactory, RepositoryError> {
    let global = js_sys::global();
    let val = Reflect::get(&global, &JsValue::from_str("indexedDB"))
        .map_err(|_| RepositoryError::Unavailable)?;
    if val.is_null() || val.is_undefined() {
        return Err(RepositoryError::Unavailable);
    }
    val.dyn_into::<IdbFactory>()
        .map_err(|_| RepositoryError::Unavailable)
}

pub(super) async fn open_idb_with_stores(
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

pub(super) async fn open_idb(namespace: &str) -> Result<IdbDatabase, RepositoryError> {
    if let Some(existing) = IDB_HANDLES.with(|map| map.borrow().get(namespace).cloned()) {
        return Ok(existing);
    }
    let db = open_idb_with_stores(&db_name(namespace), &ALL_STORES).await?;
    IDB_HANDLES.with(|map| {
        map.borrow_mut().insert(namespace.to_owned(), db.clone());
    });
    Ok(db)
}

pub(super) async fn delete_idb_by_name(name: &str) -> Result<(), RepositoryError> {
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

pub(super) async fn await_request(request: IdbRequest) -> Result<JsValue, RepositoryError> {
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

pub(super) struct ObservedTransaction {
    pub(super) tx: IdbTransaction,
    pub(super) finished: bool,
    _on_complete: Closure<dyn FnMut(Event)>,
    _on_abort: Closure<dyn FnMut(Event)>,
}

pub(super) fn abort_tx_best_effort(tx: &IdbTransaction) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "IDB abort throws InvalidStateError if the transaction has already entered its terminal state"
    )]
    let _ = tx.abort();
}

impl Drop for ObservedTransaction {
    fn drop(&mut self) {
        self.tx.set_oncomplete(None);
        self.tx.set_onabort(None);
        if !self.finished {
            // A request may have been queued before a later request failed to
            // submit, or the caller may have dropped its future mid-transaction.
            abort_tx_best_effort(&self.tx);
        }
    }
}

pub(super) fn observe_transaction(
    tx: IdbTransaction,
) -> (ObservedTransaction, OneshotReceiver<()>) {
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
pub(super) struct TransactionCancellation {
    pub(super) cancelled: bool,
    pub(super) transaction: Option<IdbTransaction>,
}

pub(super) async fn write_transaction_for(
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
        abort_tx_best_effort(&transaction.tx);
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

pub(super) async fn write_transaction(
    db: &IdbDatabase,
    submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
    cancellation: Rc<RefCell<TransactionCancellation>>,
) -> Result<(), RepositoryError> {
    write_transaction_for(db, &store_names_array(), submit, cancellation).await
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

pub(super) fn read_uint8_vec(val: &JsValue) -> Result<Vec<u8>, RepositoryError> {
    if let Ok(arr) = val.clone().dyn_into::<Uint8Array>() {
        return Ok(arr.to_vec());
    }
    if let Ok(js_arr) = val.clone().dyn_into::<Array>() {
        let mut out = Vec::with_capacity(usize::try_from(js_arr.length()).unwrap_or(0));
        for item in js_arr.iter() {
            let raw = item.as_f64().ok_or(RepositoryError::Corrupt)?;
            let byte = js_byte_from_f64(raw).ok_or(RepositoryError::Corrupt)?;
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
    let mut pairs = Vec::with_capacity(usize::try_from(keys_arr.length()).unwrap_or(0));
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

pub(super) fn encode_stored_record(
    revision: RecordRevision,
    value: &EncryptedLocalRecordV1,
) -> Vec<u8> {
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

pub(super) async fn hydrate_from_idb(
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
        abort_tx_best_effort(&transaction.tx);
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
