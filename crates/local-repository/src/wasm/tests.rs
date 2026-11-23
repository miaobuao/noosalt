use std::cell::RefCell;
use std::future::poll_fn;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
use protocol_types::cipher::{
    CipherHeaderV1, CipherKind, CipherObjectV1, CipherProfile, ObjectNonce,
};
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use protocol_types::{
    AccessDomainId, CanonicalSet, LocalBootstrapPlanId, LocalRecordId, LocalStoreId, ObjectId,
};
use replica_kernel::repository::{
    InstallationDatabaseState, InstallationRepository, ObjectRepository, RecordWrite, Repository,
    RepositoryError, RepositoryTransaction,
};
use wasm_bindgen::{JsCast, JsValue};
use web_sys::IdbTransactionMode;

use super::idb::{
    TransactionCancellation, await_request, db_name, delete_idb_by_name, encode_stored_record,
    indexed_db_factory, observe_transaction, open_idb, read_uint8_vec, write_transaction,
};
use super::locks::{
    NAMESPACE_LOCKS, navigator_locks, request_exclusive_lock_if_available, wait_while_flushing,
};
use super::namespace::{clear_cached_state_for_test, flush_scheduled_background, registry_db_name};
use super::state::{
    META_BOOTSTRAP_COMPLETE, META_BOOTSTRAP_INTENT, META_BOOTSTRAP_PLAN, META_DB_PREPARED,
    META_INSTALLATION, META_OBJECT_STORE_ID, NamespaceActivity, NamespaceWaiter, STORE_META,
    STORE_OBJECTS, STORE_RECORDS, SharedNamespaceState, WRITER_LOCK_PREFIX, WaitKind, WebMutation,
    namespaces_map, oneshot_pair, resolve_oneshot, shared_state,
};
use super::*;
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
                prunable: false,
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
                    prunable: false,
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
        if let Err(_err) = fut.await {}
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
    if let Err(_err) = delete_idb_by_name(&registry_db_name(root)).await {}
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
