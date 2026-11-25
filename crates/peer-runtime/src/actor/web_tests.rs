use super::*;
use local_repository::wasm::{
    WebInstallationRepository, WebObjectRepository, flush_namespace, get_meta,
    namespace_generation, open_namespace, put_meta, reset_blank_namespace,
};
use std::cell::Cell;
use std::future::Future;
use std::task::{Context, Waker};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
async fn runtime_publication_and_fault_follow_the_real_namespace() {
    let namespace = "runtime-publication-boundary-v1";
    let mounted = open_namespace(namespace).await;
    if web_sys::window().is_some() {
        assert!(mounted.is_ok(), "browser requires IndexedDB and Web Locks");
    } else if mounted.is_err() {
        return;
    }
    let lease = mounted.unwrap();
    reset_blank_namespace(&lease.access()).await.unwrap();
    let generation = namespace_generation(namespace).unwrap();
    let endpoint = TransportEndpoint::bind(iroh::Endpoint::builder(iroh::endpoint::presets::N0))
        .await
        .unwrap();
    let memory_lookup = iroh::address_lookup::memory::MemoryLookup::new();
    let gossip = iroh_gossip::Gossip::builder().spawn(endpoint.net().inner().clone());
    let (gossip_tx, _gossip_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, _shutdown_rx) = watch::channel(false);
    let inner: Arc<RuntimeInner<WebInstallationRepository, WebObjectRepository>> =
        Arc::new(RuntimeInner {
            state: Mutex::new(RuntimeState {
                host: None,
                entropy: OsEntropy::open().unwrap(),
                events: EventLog::with_capacity(8),
                sync_state: SyncCoordinatorState::new(),
                sync_policy: SyncPolicy::default(),
                body_sync_policy: crate::BodySyncPolicy::default(),
                domain_areas: BTreeMap::new(),
                domain_sync_index_cache: BTreeMap::new(),
                gc_policy: crate::GcPolicy::default(),
                peer_addrs: BTreeMap::new(),
                peer_backoff: BTreeMap::new(),
                peer_idle: BTreeMap::new(),
                peer_hints: BTreeMap::new(),
                pending_space_roots: BTreeMap::new(),
                pending_invitation_domains: BTreeSet::new(),
                domain_sync_progress: BTreeMap::new(),
                last_progress_emit: BTreeMap::new(),
                sync_wake_seq: 0,
                memory_lookup: memory_lookup.clone(),
                verified_complete_bodies: BoundedBodyCache::new(),
                cached_authoritative_peers: None,
                anti_entropy_cursor: None,
                domain_anchors: BTreeMap::new(),
                replicated_resources: BTreeMap::new(),
                identity_profile: IdentityProfileId::from_bytes([1; 32]),
                protocol_profile: ProtocolProfileId::from_bytes([2; 32]),
                max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
                poll_interval: DEFAULT_POLL_INTERVAL,
                connect_timeout: DEFAULT_CONNECT_TIMEOUT,
                invitation_entrypoint_timeout: DEFAULT_INVITATION_ENTRYPOINT_TIMEOUT,
                invitation_retry_base: DEFAULT_INVITATION_RETRY_BASE,
                backoff_base: DEFAULT_BACKOFF_BASE,
                realtime_idle_timeout: DEFAULT_REALTIME_IDLE_TIMEOUT,
                storage_namespace: Some(namespace.to_owned()),
                storage_generation: Some(generation),
                local_storage_class: protocol_types::blind_mailbox::StorageClass::Ephemeral,
                peer_caps: BTreeMap::new(),
                blind_cursor_state: Default::default(),
                blind_cursor_hydrated: false,
                active_streaming_imports: BTreeMap::new(),
                aborted_streaming_imports: BTreeSet::new(),
                storage_fault: None,
                shutdown: false,
            }),
            endpoint,
            gossip,
            gossip_tx,
            event_notify: Notify::new(),
            work_notify: Notify::new(),
            shutdown_tx,
            handshake_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            peer_incoming_permits: Arc::new(Semaphore::new(MAX_ACTIVE_PEER_CONNS)),
            peer_incoming_cancels: Mutex::new(BTreeMap::new()),
            peer_conns: Mutex::new(BTreeMap::new()),
            peer_dial_locks: Mutex::new(BTreeMap::new()),
            gossip_topic_neighbors: Mutex::new(BTreeMap::new()),
            depot_hint_in_flight: Mutex::new(BTreeMap::new()),
            blind_mailbox: tokio::sync::Mutex::new(
                crate::blind_mailbox::BlindMailboxStore::open(
                    crate::blind_mailbox::BlindMailboxConfig::default(),
                    super::types::current_unix_secs().saturating_mul(1000),
                )
                .expect("open in-memory blind mailbox"),
            ),
            blind_outbox_flush_lock: tokio::sync::Mutex::new(()),
            enrollee_conn: tokio::sync::Mutex::new(None),
        });
    let mut cx = Context::from_waker(Waker::noop());
    let reads = Cell::new(0);
    put_meta(namespace, "ready", b"committed").unwrap();
    let mut read = Box::pin(inner.with_committed_state(|_| {
        reads.set(reads.get() + 1);
        Ok(get_meta(namespace, "ready")?)
    }));
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert_eq!(reads.get(), 0);
    flush_namespace(namespace).await.unwrap();
    assert_eq!(read.await.unwrap().as_deref(), Some(&b"committed"[..]));
    assert_eq!(reads.get(), 1);

    // Model an outbox rebase: the transition runs synchronously, but neither
    // its result nor a prepared send may escape while its write is tentative.
    let mut transition = Box::pin(inner.with_durable_transition(|_| {
        put_meta(namespace, "rebase", b"draft")?;
        Ok(())
    }));
    assert!(transition.as_mut().poll(&mut cx).is_pending());
    let sends = Cell::new(0);
    let mut send = Box::pin(inner.committed_transport(None, async {
        sends.set(sends.get() + 1);
        Ok(())
    }));
    assert!(send.as_mut().poll(&mut cx).is_pending());
    assert_eq!(sends.get(), 0);

    let mut watcher = Box::pin(watch_storage_failure(
        Arc::clone(&inner),
        namespace.to_owned(),
        generation,
    ));
    assert!(watcher.as_mut().poll(&mut cx).is_pending());
    // Make the actual IndexedDB transaction constructor fail, then restore it
    // before any subsequent mount. The repository's browser test separately
    // exercises an abort after an earlier request has already been queued.
    let constructor =
        js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("IDBDatabase")).unwrap();
    let prototype = js_sys::Reflect::get(&constructor, &JsValue::from_str("prototype")).unwrap();
    let name = JsValue::from_str("transaction");
    let original = js_sys::Reflect::get(&prototype, &name).unwrap();
    let throwing = js_sys::Function::new_no_args("throw new Error('injected IDB failure')");
    assert!(js_sys::Reflect::set(&prototype, &name, &throwing).unwrap());
    let failed_flush = flush_namespace(namespace).await;
    assert!(js_sys::Reflect::set(&prototype, &name, &original).unwrap());
    assert_eq!(failed_flush, Err(RepositoryError::OutcomeUnknown));
    assert!(matches!(
        transition.await,
        Err(RuntimeError::Repository(RepositoryError::OutcomeUnknown))
    ));
    assert!(matches!(
        send.await,
        Err(TransportError::Service(IntentError::Repository(
            RepositoryError::OutcomeUnknown
        )))
    ));
    assert_eq!(sends.get(), 0);
    watcher.await;
    assert!(matches!(
        inner.with_state(|_| Ok(())),
        Err(RuntimeError::Repository(RepositoryError::OutcomeUnknown))
    ));

    lease.release().await.unwrap();
    let lease = open_namespace(namespace).await.unwrap();
    assert_eq!(
        get_meta(namespace, "ready").unwrap().as_deref(),
        Some(&b"committed"[..])
    );
    assert_eq!(get_meta(namespace, "rebase").unwrap(), None);
    lease.release().await.unwrap();
}
