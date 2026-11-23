use super::*;
use crate::model::{PackageAvailabilityKind, TargetKindInfo, VfsWritePolicy};
use local_repository::wasm::{
    flush_namespace, get_meta, open_namespace, prefetch_objects, put_meta, reset_blank_namespace,
};
use peer_workflows::StoreKeyHost;
use platform_keyhost::{delete_store_key_host, flush_store_key_host, open_store_key_host};
use protocol_types::cipher::{CipherKind, ObjectNonce};
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use protocol_types::{CanonicalSet, LocalRecordId, LocalStoreId};
use replica_kernel::repository::{
    ObjectRepository, RecordWrite, Repository, RepositoryError, RepositoryTransaction,
};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Waker};
use wasm_bindgen_test::wasm_bindgen_test;

async fn require_browser_lease(namespace: &str) -> Option<NamespaceLease> {
    let result = open_namespace(namespace).await;
    if result
        .as_ref()
        .err()
        .is_some_and(|error| error.status() == RepositoryError::Unavailable)
    {
        assert!(
            option_env!("WASM_BINDGEN_USE_BROWSER").is_none(),
            "browser test requires IndexedDB and Web Locks"
        );
        return None;
    }
    Some(result.unwrap())
}

#[wasm_bindgen_test]
async fn init_open_close_and_failed_open_use_the_same_owner() {
    let namespace = "client-namespace-lifecycle-v1";
    let Some(probe) = require_browser_lease(namespace).await else {
        return;
    };
    // A valid transport key and an otherwise empty, prepared KEK must be
    // reused, not cleared as a supposedly blank installation.
    reset_blank_namespace(&probe.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    let endpoint = [0x42; 32];
    put_meta(namespace, "endpoint.key", &endpoint).unwrap();
    flush_namespace(namespace).await.unwrap();
    open_store_key_host(namespace).await.unwrap();
    assert_eq!(
        inspect_client_key_host_for_initialization(namespace).await,
        Ok(KeyHostInitializationState::PreparedWrappingKey)
    );
    probe.release().await.unwrap();

    let init_card = prepare_recovery_card().unwrap();
    let initialized = init_node(namespace.to_owned(), None, None, Some(init_card.card_bytes))
        .await
        .unwrap();
    assert_eq!(initialized.user_hex, init_card.user_hex);
    assert_eq!(
        initialized.endpoint_hex,
        hex::encode(iroh::SecretKey::from_bytes(&endpoint).public().as_bytes())
    );
    let probe = open_namespace(namespace).await.unwrap();
    assert_eq!(
        get_meta(namespace, "endpoint.key").unwrap(),
        Some(endpoint.to_vec())
    );
    probe.release().await.unwrap();
    let node = open_node(namespace.to_owned(), None, None, false)
        .await
        .unwrap();
    let status = node_status(node).await.unwrap();
    assert_eq!(status.store_hex, initialized.store_hex);
    assert_eq!(
        status.user_hex.as_deref(),
        Some(initialized.user_hex.as_str())
    );
    assert_eq!(
        open_node(namespace.to_owned(), None, None, false)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::StorageBusy
    );
    assert_eq!(
        init_node(
            namespace.to_owned(),
            None,
            None,
            Some(prepare_recovery_card().unwrap().card_bytes),
        )
        .await
        .unwrap_err()
        .code,
        ClientErrorCode::StorageBusy
    );
    // Ownership wins even when a competing open's options are invalid;
    // init_node rejects invalid recovery options before opening storage.
    assert_eq!(
        open_node(namespace.to_owned(), None, None, true)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::StorageBusy
    );
    assert_eq!(
        init_node(namespace.to_owned(), None, Some("unused".into()), None)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::InvalidInput
    );
    close_node(node).await.unwrap();
    assert_eq!(
        open_node(namespace.to_owned(), None, None, true)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::InvalidInput
    );
    assert_eq!(
        init_node(
            namespace.to_owned(),
            None,
            None,
            Some(prepare_recovery_card().unwrap().card_bytes),
        )
        .await
        .unwrap_err()
        .code,
        ClientErrorCode::AlreadyExists
    );
    let node = open_node(namespace.to_owned(), None, None, false)
        .await
        .unwrap();
    close_node(node).await.unwrap();

    // Exercise the other safe branch: no KEK and no installation data.
    let clean = "client-namespace-first-init-v1";
    let lease = open_namespace(clean).await.unwrap();
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(clean).await.unwrap();
    assert_eq!(
        inspect_client_key_host_for_initialization(clean).await,
        Ok(KeyHostInitializationState::Empty)
    );
    lease.release().await.unwrap();
    let clean_card = prepare_recovery_card().unwrap();
    let first = init_node(clean.to_owned(), None, None, Some(clean_card.card_bytes))
        .await
        .unwrap();
    assert_eq!(first.user_hex, clean_card.user_hex);
    let lease = open_namespace(clean).await.unwrap();
    assert!(get_meta(clean, "subject.bin").unwrap().is_some());
    assert_eq!(
        inspect_client_key_host_for_initialization(clean).await,
        Ok(KeyHostInitializationState::StoreKeyEvidence)
    );
    lease.release().await.unwrap();

    // A fresh open takes the blank-provisioning branch before registering its
    // runtime; both the installation and its original key must survive close.
    let blank_open = "client-namespace-first-open-v1";
    let lease = open_namespace(blank_open).await.unwrap();
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(blank_open).await.unwrap();
    lease.release().await.unwrap();
    let node = open_node(blank_open.to_owned(), None, None, false)
        .await
        .unwrap();
    let status = node_status(node).await.unwrap();
    close_node(node).await.unwrap();
    let lease = open_namespace(blank_open).await.unwrap();
    let store = {
        let mut repo = WebInstallationRepository::discover(blank_open).unwrap();
        repo.installation_id().unwrap().unwrap()
    };
    assert_eq!(hex::encode(store.as_bytes()), status.store_hex);
    open_store_key_host(blank_open).await.unwrap();
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(blank_open);
    assert_eq!(
        key_host
            .unseal(store, KeyHostInteraction::NonInteractive)
            .unwrap()
            .store_id(),
        store
    );
    lease.release().await.unwrap();

    // A failure after mounting but before binding a network endpoint must
    // await cleanup without deleting the existing bytes or retaining the lock.
    let broken = "client-namespace-open-error-v1";
    let lease = open_namespace(broken).await.unwrap();
    reset_blank_namespace(&lease.access()).await.unwrap();
    put_meta(broken, "endpoint.key", &[1]).unwrap();
    flush_namespace(broken).await.unwrap();
    lease.release().await.unwrap();
    assert_eq!(
        open_node(broken.to_owned(), None, None, false)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::StorageCorrupt
    );
    let lease = open_namespace(broken).await.unwrap();
    assert_eq!(get_meta(broken, "endpoint.key").unwrap(), Some(vec![1]));
    lease.release().await.unwrap();
}

#[wasm_bindgen_test]
async fn init_preserves_an_installation_and_ciphertext_without_a_subject_hint() {
    let namespace = "client-init-existing-no-hint-v1";
    let Some(lease) = require_browser_lease(namespace).await else {
        return;
    };
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    let endpoint = [0x31; 32];
    put_meta(namespace, "endpoint.key", &endpoint).unwrap();

    open_store_key_host(namespace).await.unwrap();
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    let mut entropy = OsEntropy::open().unwrap();
    let card = prepare_recovery_card().unwrap();
    let mut recovery =
        HandoverRecoveryMaterialHost::from_confirmed_bytes(Zeroizing::new(card.card_bytes))
            .unwrap();
    let setup = RecoverySetupRequest {
        target: recovery.target(),
        operation: recovery.operation(),
        profile: recovery.profile(),
    };
    let endpoint_id =
        EndpointId::from_bytes(*iroh::SecretKey::from_bytes(&endpoint).public().as_bytes());
    let host = Host::create_installation(
        WebInstallationRepository::discover(namespace).unwrap(),
        |store| WebObjectRepository::create(namespace, store),
        &mut key_host,
        &mut recovery,
        setup,
        endpoint_id,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let status = host.status();
    let store = status.store;
    let subject = status.subject.unwrap();
    assert_eq!(hex::encode(subject.user.as_bytes()), card.user_hex);
    drop(host);
    flush_store_key_host(namespace).await.unwrap();

    let record_id = LocalRecordId::from_bytes([0x24; 32]);
    let record = EncryptedLocalRecordV1 {
        nonce: ObjectNonce::from_bytes([0x25; 24]),
        ciphertext: vec![0x26; 24],
    };
    let sealed = protocol_crypto::seal_object(
        AccessDomainId::from_bytes([0x27; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(Vec::new()),
        b"existing ciphertext",
        &mut entropy,
    )
    .unwrap();
    let object_id;
    {
        let mut repo = WebInstallationRepository::discover(namespace).unwrap();
        repo.prepare_database().unwrap();
        repo.commit(&RepositoryTransaction {
            require_empty: false,
            writes: vec![RecordWrite {
                key: record_id,
                expected: None,
                value: record.clone(),
                prunable: false,
            }],
        })
        .unwrap();
        let mut objects = WebObjectRepository::open(namespace).unwrap();
        object_id = objects.publish(&sealed.object).unwrap();
    }
    flush_namespace(namespace).await.unwrap();
    let meta_keys = [
        "endpoint.key",
        "installation",
        "bootstrap.intent",
        "bootstrap.plan",
        "bootstrap.complete",
        "db_prepared",
        "object_store_id",
        "subject.bin",
    ];
    let before = meta_keys.map(|key| get_meta(namespace, key).unwrap());
    assert_eq!(before.last(), Some(&None));
    lease.release().await.unwrap();

    let error = init_node(
        namespace.to_owned(),
        None,
        None,
        Some(prepare_recovery_card().unwrap().card_bytes),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ClientErrorCode::AlreadyExists);
    assert!(error.message.contains("existing or unrecognized"));

    let lease = open_namespace(namespace).await.unwrap();
    assert_eq!(
        before,
        meta_keys.map(|key| get_meta(namespace, key).unwrap())
    );
    open_store_key_host(namespace).await.unwrap();
    let mut reopened = Host::open_existing(
        WebInstallationRepository::discover(namespace).unwrap(),
        |_| WebObjectRepository::open(namespace),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    reopened
        .unlock(
            subject,
            &mut key_host,
            KeyHostInteraction::UserInitiated,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(reopened.status().store, store);
    assert_eq!(reopened.status().subject, Some(subject));
    drop(reopened);
    {
        let mut repo = WebInstallationRepository::discover(namespace).unwrap();
        assert_eq!(repo.installation_id().unwrap(), Some(store));
        repo.prepare_database().unwrap();
        let loaded = repo.read(record_id).unwrap().unwrap();
        assert_eq!(loaded.revision, RecordRevision::FIRST);
        assert_eq!(loaded.value, record);
    }
    prefetch_objects(namespace, &[object_id]).await.unwrap();
    let objects = WebObjectRepository::open(namespace).unwrap();
    let object = objects.read(object_id).unwrap().unwrap();
    assert_eq!(object, sealed.object);
    let binding = protocol_crypto::ObjectBinding {
        object_id,
        domain_id: object.header.domain_id,
        kind: object.header.kind,
        plaintext_length: object.header.plaintext_length,
    };
    assert_eq!(
        protocol_crypto::open_object(&object, binding, &sealed.key)
            .unwrap()
            .as_bytes(),
        b"existing ciphertext"
    );
    drop(objects);
    assert_eq!(
        inspect_client_key_host_for_initialization(namespace).await,
        Ok(KeyHostInitializationState::StoreKeyEvidence)
    );
    lease.release().await.unwrap();

    // A completed blank device is an installation too, not a clean namespace.
    let blank = "client-init-existing-blank-device-v1";
    let lease = open_namespace(blank).await.unwrap();
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(blank).await.unwrap();
    open_store_key_host(blank).await.unwrap();
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(blank);
    let host = Host::create_blank_installation(
        WebInstallationRepository::discover(blank).unwrap(),
        |store| WebObjectRepository::create(blank, store),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let store = host.status().store;
    assert!(host.status().subject.is_none());
    drop(host);
    flush_store_key_host(blank).await.unwrap();
    flush_namespace(blank).await.unwrap();
    assert_eq!(get_meta(blank, "subject.bin").unwrap(), None);
    lease.release().await.unwrap();
    assert_eq!(
        init_node(
            blank.to_owned(),
            None,
            None,
            Some(prepare_recovery_card().unwrap().card_bytes),
        )
        .await
        .unwrap_err()
        .code,
        ClientErrorCode::AlreadyExists
    );
    let lease = open_namespace(blank).await.unwrap();
    open_store_key_host(blank).await.unwrap();
    let host = Host::open_existing(
        WebInstallationRepository::discover(blank).unwrap(),
        |_| WebObjectRepository::open(blank),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.status().store, store);
    assert!(host.status().subject.is_none());
    drop(host);
    lease.release().await.unwrap();
}

#[wasm_bindgen_test]
async fn init_rejects_key_only_and_unknown_or_damaged_preparation() {
    let namespace = "client-init-key-only-v1";
    let Some(lease) = require_browser_lease(namespace).await else {
        return;
    };
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    let endpoint = [0x51; 32];
    put_meta(namespace, "endpoint.key", &endpoint).unwrap();
    flush_namespace(namespace).await.unwrap();
    open_store_key_host(namespace).await.unwrap();
    let store = LocalStoreId::from_bytes([0x52; 32]);
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    key_host
        .provision(
            store,
            KeyHostInteraction::UserInitiated,
            &mut OsEntropy::open().unwrap(),
        )
        .unwrap();
    flush_store_key_host(namespace).await.unwrap();
    lease.release().await.unwrap();

    let error = init_node(
        namespace.to_owned(),
        None,
        None,
        Some(prepare_recovery_card().unwrap().card_bytes),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ClientErrorCode::AlreadyExists);
    assert!(error.message.contains("key host"));
    let lease = open_namespace(namespace).await.unwrap();
    assert_eq!(
        get_meta(namespace, "endpoint.key").unwrap(),
        Some(endpoint.to_vec())
    );
    assert_eq!(get_meta(namespace, "installation").unwrap(), None);
    assert_eq!(get_meta(namespace, "subject.bin").unwrap(), None);
    open_store_key_host(namespace).await.unwrap();
    assert_eq!(
        key_host
            .unseal(store, KeyHostInteraction::NonInteractive)
            .unwrap()
            .store_id(),
        store
    );
    lease.release().await.unwrap();

    let namespace = "client-init-unknown-preparation-v1";
    let mut lease = open_namespace(namespace).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    for key in ["bootstrap.intent", "legacy.opaque"] {
        reset_blank_namespace(&lease.access()).await.unwrap();
        put_meta(namespace, "endpoint.key", &endpoint).unwrap();
        put_meta(namespace, key, b"preserve unknown evidence").unwrap();
        flush_namespace(namespace).await.unwrap();
        lease.release().await.unwrap();
        let error = init_node(
            namespace.to_owned(),
            None,
            None,
            Some(prepare_recovery_card().unwrap().card_bytes),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, ClientErrorCode::AlreadyExists);
        lease = open_namespace(namespace).await.unwrap();
        assert_eq!(
            get_meta(namespace, key).unwrap(),
            Some(b"preserve unknown evidence".to_vec())
        );
    }

    reset_blank_namespace(&lease.access()).await.unwrap();
    put_meta(namespace, "endpoint.key", &[1, 2, 3]).unwrap();
    flush_namespace(namespace).await.unwrap();
    lease.release().await.unwrap();
    let error = init_node(
        namespace.to_owned(),
        None,
        None,
        Some(prepare_recovery_card().unwrap().card_bytes),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ClientErrorCode::StorageCorrupt);
    let lease = open_namespace(namespace).await.unwrap();
    assert_eq!(
        get_meta(namespace, "endpoint.key").unwrap(),
        Some(vec![1, 2, 3])
    );
    lease.release().await.unwrap();
}

async fn prepare_startup_fixture(namespace: &str) -> Option<NamespaceLease> {
    let lease = require_browser_lease(namespace).await?;
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    open_store_key_host(namespace).await.unwrap();
    Some(lease)
}

#[wasm_bindgen_test]
async fn startup_publication_orders_real_key_commit_and_discards_rejected_creation() {
    let namespace = "client-startup-publication-success-v1";
    let Some(lease) = prepare_startup_fixture(namespace).await else {
        return;
    };
    let directory = NodeDirectory::for_lease(&lease);
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    let mut entropy = OsEntropy::open().unwrap();
    let (sealed, wait_sealed) = tokio::sync::oneshot::channel();
    let (proceed, wait_proceed) = tokio::sync::oneshot::channel();
    let mut operation = Box::pin(coordinate_web_startup(
        &lease,
        &directory,
        || {
            let host = Host::create_blank_installation(
                WebInstallationRepository::discover(namespace).unwrap(),
                |store| WebObjectRepository::create(namespace, store),
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .map_err(|error| {
                ClientError::from_runtime(
                    "create blank installation",
                    &RuntimeError::Product(error),
                )
            })?;
            Ok(host.status().store)
        },
        async move {
            flush_client_key_host(namespace)
                .await
                .map_err(|error| ClientError::key_host("flush key host", &error))?;
            let _ = sealed.send(());
            wait_proceed
                .await
                .map_err(|_| ClientError::internal("test key-host release dropped"))?;
            Ok(())
        },
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    // The real strict key-host transaction has completed, but the same lease
    // has not yet returned its result to the startup coordinator.
    wait_sealed.await.unwrap();
    assert!(get_meta(namespace, "installation").unwrap().is_some());
    assert_eq!(flush_namespace(namespace).await, Err(RepositoryError::Busy));
    proceed.send(()).unwrap();
    let store = operation.await.unwrap();
    lease.release().await.unwrap();

    let lease = open_namespace(namespace).await.unwrap();
    open_store_key_host(namespace).await.unwrap(); // reloads the durable key
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    let host = Host::open_existing(
        WebInstallationRepository::discover(namespace).unwrap(),
        |_| WebObjectRepository::open(namespace),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.status().store, store);
    drop(host);
    lease.release().await.unwrap();

    // Reject the key-host operation after a complete init-style draft,
    // including the subject hint and encrypted identity records.
    let namespace = "client-startup-publication-rejected-v1";
    let lease = prepare_startup_fixture(namespace).await.unwrap();
    let directory = NodeDirectory::for_lease(&lease);
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    let created_store = Arc::new(Mutex::new(None));
    let captured_store = Arc::clone(&created_store);
    let expected = ClientError::new(
        ClientErrorCode::KeyHostUnavailable,
        "injected key-host rejection",
    );
    let rejected = expected.clone();
    let (started, wait_started) = tokio::sync::oneshot::channel();
    let (proceed, wait_proceed) = tokio::sync::oneshot::channel();
    let mut operation = Box::pin(coordinate_web_startup(
        &lease,
        &directory,
        || {
            let prepared = prepare_recovery_card().unwrap();
            let mut recovery = HandoverRecoveryMaterialHost::from_confirmed_bytes(Zeroizing::new(
                prepared.card_bytes,
            ))
            .unwrap();
            let setup = RecoverySetupRequest {
                target: recovery.target(),
                operation: recovery.operation(),
                profile: recovery.profile(),
            };
            let host = Host::create_installation(
                WebInstallationRepository::discover(namespace).unwrap(),
                |store| WebObjectRepository::create(namespace, store),
                &mut key_host,
                &mut recovery,
                setup,
                EndpointId::from_bytes([0x62; 32]),
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .map_err(|error| {
                ClientError::from_runtime("create installation", &RuntimeError::Product(error))
            })?;
            let status = host.status();
            *captured_store.lock().unwrap() = Some(status.store);
            save_subject_hint(namespace, status.subject.unwrap())?;
            Ok(status.store)
        },
        async move {
            let _ = started.send(());
            let _ = wait_proceed.await;
            Err(rejected)
        },
    ));
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    wait_started.await.unwrap();
    let store = created_store.lock().unwrap().unwrap();
    assert!(get_meta(namespace, "installation").unwrap().is_some());
    assert!(get_meta(namespace, "subject.bin").unwrap().is_some());
    assert_eq!(flush_namespace(namespace).await, Err(RepositoryError::Busy));
    proceed.send(()).unwrap();
    assert_eq!(operation.await, Err(expected.clone()));
    assert_eq!(directory.key_host_failure(), Err(expected));
    assert_eq!(
        directory.access.check(),
        Err(RepositoryError::OutcomeUnknown)
    );
    lease.release().await.unwrap();

    let lease = open_namespace(namespace).await.unwrap();
    assert!(local_repository::wasm::is_empty_for_initialization(&lease.access()).unwrap());
    assert_eq!(get_meta(namespace, "installation").unwrap(), None);
    assert_eq!(get_meta(namespace, "subject.bin").unwrap(), None);
    open_store_key_host(namespace).await.unwrap(); // discard the unsealed draft
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    assert_eq!(
        key_host
            .unseal(store, KeyHostInteraction::NonInteractive)
            .err(),
        Some(peer_workflows::KeyHostError::UnknownKey)
    );
    lease.release().await.unwrap();
}

#[wasm_bindgen_test]
async fn cancelled_startup_waits_for_key_host_and_preserves_key_only_evidence() {
    let namespace = "client-startup-publication-cancelled-v1";
    let Some(lease) = prepare_startup_fixture(namespace).await else {
        return;
    };
    let directory = NodeDirectory::for_lease(&lease);
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    let mut entropy = OsEntropy::open().unwrap();
    let created_store = Arc::new(Mutex::new(None));
    let captured_store = Arc::clone(&created_store);
    let (started, wait_started) = tokio::sync::oneshot::channel();
    let (proceed, wait_proceed) = tokio::sync::oneshot::channel();
    let mut operation = Box::pin(coordinate_web_startup(
        &lease,
        &directory,
        || {
            let host = Host::create_blank_installation(
                WebInstallationRepository::discover(namespace).unwrap(),
                |store| WebObjectRepository::create(namespace, store),
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .map_err(|error| {
                ClientError::from_runtime(
                    "create blank installation",
                    &RuntimeError::Product(error),
                )
            })?;
            let store = host.status().store;
            *captured_store.lock().unwrap() = Some(store);
            Ok(store)
        },
        async move {
            let _ = started.send(());
            wait_proceed
                .await
                .map_err(|_| ClientError::internal("test key-host release dropped"))?;
            flush_client_key_host(namespace)
                .await
                .map_err(|error| ClientError::key_host("flush key host", &error))
        },
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    wait_started.await.unwrap();
    let store = created_store.lock().unwrap().unwrap();
    assert_eq!(flush_namespace(namespace).await, Err(RepositoryError::Busy));
    drop(operation);
    assert_eq!(
        directory.access.check(),
        Err(RepositoryError::OutcomeUnknown)
    );

    let mut release = Box::pin(lease.release());
    assert!(release.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        open_namespace(namespace)
            .await
            .err()
            .map(|error| error.status()),
        Some(RepositoryError::Busy)
    );
    proceed.send(()).unwrap();
    release.await.unwrap();

    let lease = open_namespace(namespace).await.unwrap();
    assert!(local_repository::wasm::is_empty_for_initialization(&lease.access()).unwrap());
    assert_eq!(get_meta(namespace, "installation").unwrap(), None);
    open_store_key_host(namespace).await.unwrap(); // prove this key was sealed
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    assert_eq!(
        key_host
            .unseal(store, KeyHostInteraction::NonInteractive)
            .unwrap()
            .store_id(),
        store
    );
    lease.release().await.unwrap();
    assert_eq!(
        init_node(
            namespace.to_owned(),
            None,
            None,
            Some(prepare_recovery_card().unwrap().card_bytes),
        )
        .await
        .unwrap_err()
        .code,
        ClientErrorCode::AlreadyExists
    );

    // Cancel again after the real key-host commit, while the repository's
    // already-started publication is still awaiting its IndexedDB terminal.
    let namespace = "client-startup-publication-cancelled-repo-v1";
    let lease = prepare_startup_fixture(namespace).await.unwrap();
    let directory = NodeDirectory::for_lease(&lease);
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    let created_store = Arc::new(Mutex::new(None));
    let captured_store = Arc::clone(&created_store);
    let (sealed, wait_sealed) = tokio::sync::oneshot::channel();
    let mut operation = Box::pin(coordinate_web_startup(
        &lease,
        &directory,
        || {
            let host = Host::create_blank_installation(
                WebInstallationRepository::discover(namespace).unwrap(),
                |store| WebObjectRepository::create(namespace, store),
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .map_err(|error| {
                ClientError::from_runtime(
                    "create blank installation",
                    &RuntimeError::Product(error),
                )
            })?;
            let store = host.status().store;
            *captured_store.lock().unwrap() = Some(store);
            Ok(store)
        },
        async move {
            flush_client_key_host(namespace)
                .await
                .map_err(|error| ClientError::key_host("flush key host", &error))?;
            let _ = sealed.send(());
            Ok(())
        },
    ));
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    wait_sealed.await.unwrap();
    let store = created_store.lock().unwrap().unwrap();
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    let (yielded, wait_yielded) = tokio::sync::oneshot::channel();
    wasm_bindgen_futures::spawn_local(async move {
        let _ = yielded.send(());
    });
    wait_yielded.await.unwrap();
    drop(operation);
    assert_eq!(
        directory.access.check(),
        Err(RepositoryError::OutcomeUnknown)
    );
    lease.release().await.unwrap();

    let lease = open_namespace(namespace).await.unwrap();
    assert!(local_repository::wasm::is_empty_for_initialization(&lease.access()).unwrap());
    assert_eq!(get_meta(namespace, "installation").unwrap(), None);
    open_store_key_host(namespace).await.unwrap();
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(namespace);
    assert_eq!(
        key_host
            .unseal(store, KeyHostInteraction::NonInteractive)
            .unwrap()
            .store_id(),
        store
    );
    lease.release().await.unwrap();
}

#[wasm_bindgen_test]
async fn cancelled_key_host_work_finishes_before_release_without_replay() {
    let combined = map_namespace_open_error(NamespaceOpenError {
        cause: RepositoryError::Corrupt,
        cleanup: Some(RepositoryError::OutcomeUnknown),
    });
    assert_eq!(combined.code, ClientErrorCode::StorageError);
    assert!(combined.message.contains("Corrupt"));
    assert!(combined.message.contains("OutcomeUnknown"));

    let namespace = "client-key-host-cancellation-v1";
    let Some(lease) = require_browser_lease(namespace).await else {
        return;
    };
    let directory = NodeDirectory::for_lease(&lease);
    let failure = ClientError::new(ClientErrorCode::StorageCorrupt, "key host outcome unknown");
    let reported = failure.clone();
    let (started, wait_started) = tokio::sync::oneshot::channel();
    let (finish, wait_finish) = tokio::sync::oneshot::channel();
    let mut operation = Box::pin(directory.run_key_host(async move {
        let _ = started.send(());
        let _ = wait_finish.await;
        Err::<(), _>(reported)
    }));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    wait_started.await.unwrap();
    drop(operation);

    let replayed = Arc::new(AtomicBool::new(false));
    let replayed_by_task = Arc::clone(&replayed);
    let mut queued = Box::pin(directory.run_key_host(async move {
        replayed_by_task.store(true, Ordering::SeqCst);
        Ok(())
    }));
    assert!(queued.as_mut().poll(&mut cx).is_pending());
    drop(queued);

    let closing = lease.begin_close().unwrap();
    let mut wait = Box::pin(lease.wait_for_operations());
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        open_namespace(namespace)
            .await
            .err()
            .map(|error| error.status()),
        Some(RepositoryError::Busy)
    );
    finish.send(()).unwrap();
    wait.await.unwrap();
    assert!(!replayed.load(Ordering::SeqCst));
    assert_eq!(directory.key_host_failure(), Err(failure.clone()));
    let mut closing_directory = directory.clone();
    closing_directory.access = closing;
    assert_eq!(flush_if_web(&closing_directory).await, Err(failure));
    lease.release().await.unwrap();
    let lease = open_namespace(namespace).await.unwrap();
    lease.release().await.unwrap();
}

#[wasm_bindgen_test]
async fn preconfirmed_handover_open_key_only_guard_and_typed_fault_events() {
    let namespace = "client-handover-open-guard-v1";
    let Some(lease) = require_browser_lease(namespace).await else {
        return;
    };
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    lease.release().await.unwrap();

    // 1. prepare_recovery_card() must not create IndexedDB/keyhost state.
    let prepared = prepare_recovery_card().unwrap();
    assert!(!prepared.card_bytes.is_empty());

    // 2. init_node rejects missing, file-out, both, and invalid cards BEFORE
    // acquiring the namespace lock (so even while another lease holds it, it
    // returns InvalidInput rather than StorageBusy and touches nothing).
    let lease = open_namespace(namespace).await.unwrap();
    assert_eq!(
        init_node(namespace.to_owned(), None, None, None)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::InvalidInput
    );
    assert_eq!(
        init_node(namespace.to_owned(), None, Some("unused".into()), None)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::InvalidInput
    );
    assert_eq!(
        init_node(
            namespace.to_owned(),
            None,
            Some("unused".into()),
            Some(prepared.card_bytes.clone()),
        )
        .await
        .unwrap_err()
        .code,
        ClientErrorCode::InvalidInput
    );
    assert_eq!(
        init_node(
            namespace.to_owned(),
            None,
            None,
            Some(b"not-a-valid-card".to_vec()),
        )
        .await
        .unwrap_err()
        .code,
        ClientErrorCode::InvalidInput
    );
    assert!(local_repository::wasm::is_empty_for_initialization(&lease.access()).unwrap());
    assert_eq!(get_meta(namespace, "endpoint.key").unwrap(), None);
    assert_eq!(
        inspect_client_key_host_for_initialization(namespace).await,
        Ok(KeyHostInitializationState::Empty)
    );
    lease.release().await.unwrap();

    // 3. Confirmed handover card commits matching user_hex.
    let initialized = init_node(namespace.to_owned(), None, None, Some(prepared.card_bytes))
        .await
        .unwrap();
    assert_eq!(initialized.user_hex, prepared.user_hex);

    // 4. open_node on an Absent repo with existing key-only StoreKeyEvidence
    // fails closed with StorageCorrupt and preserves the sealed key intact.
    let key_only_ns = "client-open-key-only-guard-v1";
    let lease = open_namespace(key_only_ns).await.unwrap();
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(key_only_ns).await.unwrap();
    open_store_key_host(key_only_ns).await.unwrap();
    let orphan_store = LocalStoreId::from_bytes([0x77; 32]);
    let mut key_host = platform_keyhost::WebStoreKeyHost::open(key_only_ns);
    key_host
        .provision(
            orphan_store,
            KeyHostInteraction::UserInitiated,
            &mut OsEntropy::open().unwrap(),
        )
        .unwrap();
    flush_store_key_host(key_only_ns).await.unwrap();
    lease.release().await.unwrap();

    let open_err = open_node(key_only_ns.to_owned(), None, None, false)
        .await
        .unwrap_err();
    assert_eq!(open_err.code, ClientErrorCode::StorageCorrupt);
    let lease = open_namespace(key_only_ns).await.unwrap();
    assert!(local_repository::wasm::is_empty_for_initialization(&lease.access()).unwrap());
    assert_eq!(get_meta(key_only_ns, "endpoint.key").unwrap(), None);
    assert_eq!(get_meta(key_only_ns, "installation").unwrap(), None);
    open_store_key_host(key_only_ns).await.unwrap();
    assert_eq!(
        key_host
            .unseal(orphan_store, KeyHostInteraction::NonInteractive)
            .unwrap()
            .store_id(),
        orphan_store
    );
    lease.release().await.unwrap();

    // 5. subscribe_events delivers a typed WatchBatch fault when a mounted
    // runtime suffers a storage/keyhost flush failure.
    let fault_ns = "client-watch-batch-fault-v1";
    let lease = open_namespace(fault_ns).await.unwrap();
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(fault_ns).await.unwrap();
    lease.release().await.unwrap();

    let node = open_node(fault_ns.to_owned(), None, None, false)
        .await
        .unwrap();
    let cursor = latest_cursor(node).await.unwrap();
    let (fault_tx, fault_rx) = tokio::sync::oneshot::channel();
    let fault_slot = Arc::new(Mutex::new(Some(fault_tx)));
    subscribe_events(node, cursor, move |batch| {
        if let Some(fault) = batch.fault
            && let Some(tx) = fault_slot.lock().unwrap().take()
        {
            let _ = tx.send(fault);
            return false;
        }
        true
    })
    .unwrap();

    let (dir, _, handle) = get_node(node).unwrap();
    let injected = ClientError::new(
        ClientErrorCode::KeyHostUnavailable,
        "injected key-host flush fault",
    );
    let _ = dir
        .run_key_host(async move { Err::<(), _>(injected) })
        .await;
    let flush_err = flush_if_web_for_handle(&dir, &handle).await.unwrap_err();
    assert_eq!(flush_err.code, ClientErrorCode::KeyHostUnavailable);

    let batch_fault = fault_rx.await.unwrap();
    assert_eq!(batch_fault.code, ClientErrorCode::StorageError);
    let _ = close_node(node).await;
    let lease = open_namespace(fault_ns).await.unwrap();
    lease.release().await.unwrap();
}

#[wasm_bindgen_test]
async fn live_blank_node_reopens_and_initializes_user_identity() {
    let namespace = "client-blank-reopen-and-init-v1";
    let Some(lease) = require_browser_lease(namespace).await else {
        return;
    };
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    lease.release().await.unwrap();

    // Opening an empty namespace creates a committed blank installation.
    let node = open_node(namespace.to_owned(), None, None, false)
        .await
        .unwrap();
    let initial_status = node_status(node).await.unwrap();
    assert!(initial_status.user_hex.is_none());
    close_node(node).await.unwrap();

    // Reloading before identity creation or pairing safely reopens the blank installation.
    let node = open_node(namespace.to_owned(), None, None, false)
        .await
        .unwrap();
    let reopened_status = node_status(node).await.unwrap();
    assert_eq!(reopened_status.store_hex, initial_status.store_hex);
    assert!(reopened_status.user_hex.is_none());

    // Initializing an identity on the live blank node persists subject.bin and blocks re-init.
    let card = prepare_recovery_card().unwrap();
    let initialized = initialize_node_identity(node, card.card_bytes)
        .await
        .unwrap();
    assert_eq!(initialized.store_hex, initial_status.store_hex);
    assert_eq!(initialized.user_hex, card.user_hex);
    assert_eq!(
        node_status(node).await.unwrap().user_hex.as_deref(),
        Some(card.user_hex.as_str())
    );
    assert_eq!(
        initialize_node_identity(node, prepare_recovery_card().unwrap().card_bytes)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::AlreadyExists
    );
    close_node(node).await.unwrap();

    // Reopening after close unlocks the persisted user identity cleanly.
    let node = open_node(namespace.to_owned(), None, None, false)
        .await
        .unwrap();
    let unlocked_status = node_status(node).await.unwrap();
    assert_eq!(unlocked_status.store_hex, initial_status.store_hex);
    assert_eq!(
        unlocked_status.user_hex.as_deref(),
        Some(card.user_hex.as_str())
    );
    close_node(node).await.unwrap();
}

#[wasm_bindgen_test]
async fn encrypted_recovery_card_prep_inspect_and_init_on_web() {
    let namespace = "client-encrypted-recovery-prep-v1";
    let Some(lease) = require_browser_lease(namespace).await else {
        return;
    };
    reset_blank_namespace(&lease.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    lease.release().await.unwrap();

    let discarded = prepare_encrypted_recovery_card(
        "web-discard-pass-9".to_owned(),
        Some("discard hint".to_owned()),
    )
    .await
    .unwrap();
    discard_prepared_recovery_card(discarded.preparation_id.clone());

    let prepared = prepare_encrypted_recovery_card(
        "web-strong-pass-9".to_owned(),
        Some("blue notebook".to_owned()),
    )
    .await
    .unwrap();
    assert!(prepared.card_armor.starts_with("noosalt-recovery-v1:"));
    let bin_preview = inspect_recovery_card(prepared.card_bytes.clone()).unwrap();
    let armor_preview = inspect_recovery_card(prepared.card_armor.clone().into_bytes()).unwrap();
    assert_eq!(bin_preview.user_hex, prepared.user_hex);
    assert_eq!(armor_preview.user_hex, prepared.user_hex);
    assert_eq!(bin_preview.hint.as_deref(), Some("blue notebook"));
    assert_eq!(armor_preview.hint.as_deref(), Some("blue notebook"));

    let encrypted =
        EncryptedRecoveryCard::from_bytes_or_armor(prepared.card_armor.as_bytes()).unwrap();
    match encrypted.open("wrong-pass") {
        Err(err) => assert_eq!(err, identity_root::IdentityError::WrongRecoveryPassword),
        Ok(_) => panic!("wrong password must fail"),
    }
    let opened = encrypted.open("web-strong-pass-9").unwrap();
    assert_eq!(
        hex::encode(opened.binding().user.as_bytes()),
        prepared.user_hex
    );

    let node = open_node(namespace.to_owned(), None, None, false)
        .await
        .unwrap();
    assert_eq!(
        initialize_node_identity_from_prepared(node, discarded.preparation_id)
            .await
            .unwrap_err()
            .code,
        ClientErrorCode::NotFound
    );
    let initialized = initialize_node_identity_from_prepared(node, prepared.preparation_id)
        .await
        .unwrap();
    assert_eq!(initialized.user_hex, prepared.user_hex);
    close_node(node).await.unwrap();

    let reopened = open_node(namespace.to_owned(), None, None, false)
        .await
        .unwrap();
    assert_eq!(
        node_status(reopened).await.unwrap().user_hex.as_deref(),
        Some(prepared.user_hex.as_str())
    );
    close_node(reopened).await.unwrap();
}

#[wasm_bindgen_test]
async fn multi_account_workspace_isolation_duplicate_guard_and_purge_on_web() {
    let Some(probe) = require_browser_lease("web-multi-acct-probe-v1").await else {
        return;
    };
    probe.release().await.unwrap();
    let root = "web-multi-acct-test-v1";
    let ws = crate::accounts::open_accounts_workspace(root.to_owned(), None, None, false)
        .await
        .expect("open web multi-account workspace");
    assert_eq!(ws.accounts.len(), 1);
    assert_eq!(ws.preferences, crate::model::ClientPreferences::default());
    crate::accounts::update_client_preferences(
        root.to_owned(),
        crate::model::ClientPreferences {
            theme_mode: crate::model::ClientThemeMode::Dark,
            locale: crate::model::ClientLocale::ZhCn,
        },
    )
    .await
    .expect("update client preferences on web");
    let acct_a = ws.active_account_id.clone();
    let node_a = ws.accounts[0].node_id.expect("web node_a");

    let prep_a = prepare_encrypted_recovery_card("web-pass-alpha-123".to_owned(), None)
        .await
        .expect("prepare card A");
    let card_a_bytes = prep_a.card_bytes.clone();
    let init_a = initialize_node_identity_from_prepared(node_a, prep_a.preparation_id)
        .await
        .expect("init A on web");
    let space_a = create_space(node_a, "Web Alpha".to_owned())
        .await
        .expect("create Web Alpha space");

    let slot_b = crate::accounts::create_account_slot(
        root.to_owned(),
        None,
        None,
        false,
        Some("Work Web".to_owned()),
    )
    .await
    .expect("create web slot B");
    let acct_b = slot_b.account_id.clone();
    let node_b = slot_b.node_id.expect("web node_b");
    assert_ne!(acct_b, acct_a);
    let status_b = node_status(node_b).await.unwrap();
    assert_eq!(status_b.lock_state, LockState::Unlocked);
    assert_eq!(status_b.user_hex, None);
    assert_eq!(
        list_spaces(node_b).await.unwrap_err().code,
        ClientErrorCode::PermissionDenied
    );

    let offer_a = create_pairing_offer(node_a)
        .await
        .expect("create pairing offer A");
    let dup_pair = join_pairing(node_b, offer_a.bundle_hex).await.unwrap_err();
    assert_eq!(dup_pair.code, ClientErrorCode::DuplicateAccount);

    let assist_a = create_recovery_assist_bundle(node_a)
        .await
        .expect("create assist bundle A");
    let dup_rec = recover_node_identity(
        node_b,
        card_a_bytes,
        "web-pass-alpha-123".to_owned(),
        assist_a,
    )
    .await
    .unwrap_err();
    assert_eq!(dup_rec.code, ClientErrorCode::DuplicateAccount);

    let prep_b = prepare_encrypted_recovery_card("web-pass-beta-456".to_owned(), None)
        .await
        .expect("prepare card B");
    let init_b = initialize_node_identity_from_prepared(node_b, prep_b.preparation_id)
        .await
        .expect("init B on web");
    assert_ne!(init_b.user_hex, init_a.user_hex);

    crate::accounts::set_active_account(root.to_owned(), acct_b.clone())
        .await
        .expect("set active B");
    crate::accounts::close_accounts_workspace(root.to_owned())
        .await
        .expect("close web workspace");

    let reopened = crate::accounts::open_accounts_workspace(root.to_owned(), None, None, false)
        .await
        .expect("reopen web workspace");
    assert_eq!(reopened.active_account_id, acct_b);
    assert_eq!(reopened.accounts.len(), 2);
    let a_re = reopened
        .accounts
        .iter()
        .find(|s| s.account_id == acct_a)
        .unwrap();
    let b_re = reopened
        .accounts
        .iter()
        .find(|s| s.account_id == acct_b)
        .unwrap();
    assert_eq!(a_re.user_hex.as_deref(), Some(init_a.user_hex.as_str()));
    assert_eq!(b_re.label.as_deref(), Some("Work Web"));
    let a_re_spaces = list_spaces(a_re.node_id.unwrap()).await.unwrap();
    assert_eq!(a_re_spaces.len(), 2);
    assert!(a_re_spaces[0].is_personal);
    assert!(
        a_re_spaces
            .iter()
            .any(|s| s.name == space_a.name && !s.is_personal)
    );
    let b_re_spaces = list_spaces(b_re.node_id.unwrap()).await.unwrap();
    assert_eq!(b_re_spaces.len(), 1);
    assert!(b_re_spaces[0].is_personal);

    let ws_after_b = crate::accounts::remove_account(root.to_owned(), acct_b, None, None, false)
        .await
        .expect("remove web B");
    assert_eq!(ws_after_b.accounts.len(), 1);
    assert_eq!(ws_after_b.active_account_id, acct_a);

    let ws_after_a =
        crate::accounts::remove_account(root.to_owned(), acct_a.clone(), None, None, false)
            .await
            .expect("remove last web account A");
    assert_eq!(ws_after_a.accounts.len(), 1);
    assert_ne!(ws_after_a.accounts[0].account_id, acct_a);
    assert_eq!(ws_after_a.accounts[0].user_hex, None);
    assert!(ws_after_a.accounts[0].node_id.is_some());
    assert_eq!(
        ws_after_a.preferences,
        crate::model::ClientPreferences {
            theme_mode: crate::model::ClientThemeMode::Dark,
            locale: crate::model::ClientLocale::ZhCn,
        }
    );

    crate::accounts::close_accounts_workspace(root.to_owned())
        .await
        .expect("close web workspace final");
}

#[wasm_bindgen_test]
async fn installed_space_package_offloads_to_objects_and_survives_cold_reopen_on_web() {
    let namespace = "web-lazy-pkg-objects-v1";
    let Some(probe) = require_browser_lease(namespace).await else {
        return;
    };
    reset_blank_namespace(&probe.access()).await.unwrap();
    delete_store_key_host(namespace).await.unwrap();
    probe.release().await.unwrap();

    let init_card = prepare_recovery_card().unwrap();
    init_node(namespace.to_owned(), None, None, Some(init_card.card_bytes))
        .await
        .expect("init lazy pkg test node");
    let node = open_node(namespace.to_owned(), None, None, false)
        .await
        .expect("open lazy pkg test node");
    let space = create_space(node, "Lazy Web Space".to_owned())
        .await
        .expect("create space");

    let desk = proc_spawn_desktop(
        node,
        space.space_hex.clone(),
        TargetKindInfo::SpaceGraphical,
    )
    .await
    .expect("spawn desktop");
    let files = proc_spawn_app(node, desk.pid, "com.noosalt.files".to_owned(), None)
        .await
        .expect("spawn files");
    let store_app = proc_spawn_app(node, desk.pid, "com.noosalt.app-store".to_owned(), None)
        .await
        .expect("spawn app store");

    vfs_mkdir(
        node,
        files.pid,
        "/space/apps".to_owned(),
        Some(VfsWritePolicy::ManagersOnly),
    )
    .await
    .expect("mkdir /space/apps");
    vfs_mkdir(node, files.pid, "/space/apps/u.web.lazy".to_owned(), None)
        .await
        .expect("mkdir app dir");
    vfs_mkdir(
        node,
        files.pid,
        "/space/apps/u.web.lazy/assets".to_owned(),
        None,
    )
    .await
    .expect("mkdir assets dir");

    let manifest_bytes = br#"{"schema_version":1,"id":"u.web.lazy","name":"Lazy Web App","version":"1.0.0","entry":"index.html"}"#
        .to_vec();
    let entry_html = b"<!doctype html><html><body><h1>Lazy Web App</h1><script src=\"assets/bundle.js\"></script></body></html>"
        .to_vec();
    let mut bundle_js = b"export const payload = '".to_vec();
    bundle_js.resize(16 * 1024, b'x');
    bundle_js.extend_from_slice(b"';\n");

    vfs_write(
        node,
        files.pid,
        "/space/apps/u.web.lazy/manifest.json".to_owned(),
        manifest_bytes,
    )
    .await
    .expect("write manifest");
    vfs_write(
        node,
        files.pid,
        "/space/apps/u.web.lazy/index.html".to_owned(),
        entry_html.clone(),
    )
    .await
    .expect("write index.html");
    vfs_write(
        node,
        files.pid,
        "/space/apps/u.web.lazy/assets/bundle.js".to_owned(),
        bundle_js.clone(),
    )
    .await
    .expect("write bundle.js");

    pkg_install_or_update(
        node,
        store_app.pid,
        None,
        "u.web.lazy".to_owned(),
        vec![],
        vec![],
        PackageAvailabilityKind::SpaceScoped,
        1000,
    )
    .await
    .expect("install u.web.lazy");

    close_node(node)
        .await
        .expect("close node before cold reopen");

    // Cold reopen: STORE_RECORDS + STORE_OBJECTS keys hydrate into RAM, while
    // object bodies stay unhydrated in IDB STORE_OBJECTS until lazily prefetched.
    let reopened = open_node(namespace.to_owned(), None, None, false)
        .await
        .expect("cold reopen node");
    let desk2 = proc_spawn_desktop(
        reopened,
        space.space_hex.clone(),
        TargetKindInfo::SpaceGraphical,
    )
    .await
    .expect("spawn desktop after reopen");

    let installed = pkg_list_installed(reopened, desk2.pid)
        .await
        .expect("list installed after reopen");
    assert!(installed.iter().any(|p| p.app_id == "u.web.lazy"));

    let launched = proc_spawn_app(reopened, desk2.pid, "u.web.lazy".to_owned(), None)
        .await
        .expect("spawn u.web.lazy after cold reopen");
    assert_eq!(
        launched.entry_html.as_bytes(),
        entry_html.as_slice(),
        "entry_html must survive cold reopen via lazy object prefetch"
    );
    let loaded_bundle = launched
        .app_files
        .iter()
        .find(|f| f.path == "assets/bundle.js")
        .expect("bundle.js present in launched app_files");
    assert_eq!(loaded_bundle.bytes, bundle_js);

    close_node(reopened).await.expect("close reopened node");
}
