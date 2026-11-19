#![cfg(not(target_arch = "wasm32"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iroh::RelayMode;
use iroh::endpoint::presets;
use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
use peer_runtime::{
    ObservationBatch, ObserveScope, OsEntropy, ProductEvent, RuntimeConfig, RuntimeCursor,
    RuntimeError, RuntimeHandle, SyncPolicy,
};
use peer_transport::TransportEndpoint;
use peer_workflows::{
    Host, IntentError, KeyHostInteraction, ProductError, RecoveryMaterialHost, RecoverySetupRequest,
};
use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
use protocol_crypto::EntropySource;
use protocol_types::{
    AccessDomainId, EntryName, FileImportId, IdentityProfileId, IntentNonce, OperationId,
    ProtocolProfileId, ResourceId, ResourceRef, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::{ControlStatus, RuleError, Subject};

const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd1; 32]);
const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc1; 32]);

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("noosalt-rt-e2e-{}-{tag}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn rand_32(entropy: &mut OsEntropy) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    entropy.fill_256_bits(&mut bytes).unwrap();
    bytes
}

async fn bind_loopback_endpoint() -> (TransportEndpoint, Vec<SocketAddr>) {
    let builder = iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .unwrap();
    let endpoint = TransportEndpoint::bind(builder).await.unwrap();
    let addrs = endpoint.addr().ip_addrs().copied().collect();
    (endpoint, addrs)
}

async fn spawn_initialized_node(
    tag: &str,
    event_log_capacity: usize,
) -> (
    ScratchDir,
    Subject,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    let dir = ScratchDir::new(tag);
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let recovery_path = dir.path.join("recovery.card");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let mut rec_host = FileRecoveryMaterialHost::approve_target(&recovery_path).unwrap();
    let (endpoint, addrs) = bind_loopback_endpoint().await;
    let repo = SqliteRepository::discover(&db_path)
        .unwrap()
        .into_repository();
    let setup = RecoverySetupRequest {
        target: rec_host.target(),
        operation: OperationId::from_bytes(rand_32(&mut entropy)),
        profile: ID_PROFILE,
    };
    let host = Host::create_installation(
        repo,
        |store| FileObjectRepository::create(&obj_path, store),
        &mut key_host,
        &mut rec_host,
        setup,
        endpoint.id(),
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let subject = host.status().subject.unwrap();
    let mut config = RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE);
    config.event_log_capacity = event_log_capacity;
    config.poll_interval = Duration::from_millis(50);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (dir, subject, handle, addrs)
}

async fn spawn_blank_node(
    tag: &str,
    event_log_capacity: usize,
) -> (
    ScratchDir,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    let dir = ScratchDir::new(tag);
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let (endpoint, addrs) = bind_loopback_endpoint().await;
    let repo = SqliteRepository::discover(&db_path)
        .unwrap()
        .into_repository();
    let host = Host::create_blank_installation(
        repo,
        |store| FileObjectRepository::create(&obj_path, store),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let mut config = RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE);
    config.event_log_capacity = event_log_capacity;
    config.poll_interval = Duration::from_millis(50);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (dir, handle, addrs)
}

async fn poll_until<T>(label: &str, timeout: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = f() {
            return val;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for convergence: {label}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloned_handles_share_shutdown_and_release_the_writer() {
    let (dir, handle, _) = spawn_blank_node("shared-shutdown", 16).await;
    let clone = handle.clone();
    let observer = handle.clone();
    let cursor = handle.latest_cursor();
    let wait =
        tokio::spawn(async move { observer.wait_for_events(ObserveScope::All, cursor).await });
    clone.begin_shutdown();
    assert!(matches!(handle.status(), Err(RuntimeError::Shutdown)));

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(clone.shutdown(), handle.shutdown());
    })
    .await
    .expect("both shutdown callers must wait for the same tasks");
    assert!(matches!(wait.await.unwrap(), Err(RuntimeError::Shutdown)));
    assert!(matches!(clone.status(), Err(RuntimeError::Shutdown)));
    assert!(matches!(handle.sync_now(), Err(RuntimeError::Shutdown)));
    assert!(matches!(
        handle.observe(ObserveScope::All, cursor),
        Err(RuntimeError::Shutdown)
    ));

    // Both writer locks must be gone even though old handle clones still exist.
    let repo = SqliteRepository::discover(dir.path.join("store.sqlite")).unwrap();
    let objects = FileObjectRepository::open(dir.path.join("objects")).unwrap();
    drop((repo, objects));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_hint_multi_device_space_discovery_and_cursor_lag() {
    let mut entropy = OsEntropy::open().unwrap();
    let (_d1, alice1_subj, alice1, alice1_addrs) = spawn_initialized_node("alice1", 2).await;
    let (_d2, alice2, _alice2_addrs) = spawn_blank_node("alice2", 16).await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    alice1
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("Studio").unwrap(),
        )
        .unwrap();

    let notes_ref = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice1
        .create_directory(OperationId::from_bytes(rand_32(&mut entropy)), notes_ref)
        .unwrap();
    alice1
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("notes").unwrap(),
            notes_ref,
        )
        .unwrap();

    let spec_ref = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice1
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            spec_ref,
            b"hello space",
        )
        .unwrap();
    alice1
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            notes_ref,
            EntryName::new("spec.txt").unwrap(),
            spec_ref,
        )
        .unwrap();

    // Node 1 has event_log_capacity = 2 and has appended >2 events.
    let batch = alice1
        .observe(ObserveScope::All, RuntimeCursor::START)
        .unwrap();
    let resumed_at = match batch {
        ObservationBatch::Lagged {
            skipped_through,
            resumed_at,
        } => {
            assert_eq!(skipped_through, resumed_at);
            assert!(resumed_at.0 > 0);
            resumed_at
        }
        other => panic!("expected Lagged from capacity-2 EventLog, got {other:?}"),
    };
    let tail = alice1.observe(ObserveScope::All, resumed_at).unwrap();
    match tail {
        ObservationBatch::Events {
            events,
            next_cursor,
        } => {
            assert_eq!(events.len(), 2);
            assert!(next_cursor > resumed_at);
        }
        other => panic!("expected Events from resumed cursor, got {other:?}"),
    }

    // Pair blank Alice Node 2 without giving it any SpaceId, AccessDomainId, or ResourceRef.
    let offer = alice1.create_pairing_offer().unwrap();
    let ceremony = offer.ceremony;
    alice2.join_pairing(offer, alice1_addrs).await.unwrap();
    poll_until("approver verified", Duration::from_secs(10), || {
        alice1
            .list_approver_pairings()
            .ok()?
            .into_iter()
            .find(|p| p.ceremony == ceremony && p.verified)
    })
    .await;
    alice1.approve_pairing(ceremony).unwrap();

    let discovered_space = poll_until(
        "alice2 discover Studio space",
        Duration::from_secs(15),
        || {
            let status = alice2.status().ok()?;
            let _ = status.subject?;
            assert_eq!(status.subject.unwrap().user, alice1_subj.user);
            let spaces = alice2.list_spaces().ok()?;
            spaces
                .into_iter()
                .find(|s| s.names.iter().any(|n| n.name.as_str() == "Studio"))
        },
    )
    .await;

    let discovered_notes = poll_until("alice2 discover notes dir", Duration::from_secs(15), || {
        let root_listing = alice2
            .list_directory(discovered_space.space.root_ref())
            .ok()?;
        root_listing
            .entries
            .into_iter()
            .find(|e| !e.is_removed() && e.names.iter().any(|n| n.name.as_str() == "notes"))
            .map(|e| e.target)
    })
    .await;

    let discovered_spec = poll_until("alice2 discover spec.txt", Duration::from_secs(15), || {
        let notes_listing = alice2.list_directory(discovered_notes).ok()?;
        notes_listing
            .entries
            .into_iter()
            .find(|e| !e.is_removed() && e.names.iter().any(|n| n.name.as_str() == "spec.txt"))
            .map(|e| e.target)
    })
    .await;

    let read = poll_until("alice2 read spec.txt", Duration::from_secs(15), || {
        alice2.read_file(discovered_spec).ok()
    })
    .await;
    assert_eq!(read.bytes, b"hello space");

    alice2.shutdown().await;
    alice1.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_only_admission_and_sparse_seal_proof_persistence() {
    let mut entropy = OsEntropy::open().unwrap();
    let (_d_a, _alice_subj, alice, alice_addrs) = spawn_initialized_node("alice", 128).await;
    let (d_b, bob_subj, bob, _bob_addrs) = spawn_initialized_node("bob", 128).await;

    // 1a. !include_history must fail closed on a Space (already seeded root directory).
    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("Private").unwrap(),
        )
        .unwrap();
    let err = alice
        .create_space_invitation(space_id, Role::Editor, false, None)
        .unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Product(ProductError::Intent(IntentError::Rule(
            RuleError::InvalidChange
        )))
    ));

    // 1b. !include_history must fail closed on a non-empty domain with an unsealed fact.
    let d_nonempty = AccessDomainId::from_bytes(rand_32(&mut entropy));
    alice
        .create_domain(OperationId::from_bytes(rand_32(&mut entropy)), d_nonempty)
        .unwrap();
    alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            ResourceRef {
                domain: d_nonempty,
                resource: ResourceId::from_bytes(rand_32(&mut entropy)),
            },
            b"pre-existing",
        )
        .unwrap();
    let err = alice
        .create_domain_invitation(d_nonempty, Role::Viewer, false, None)
        .unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Product(ProductError::Intent(IntentError::Rule(
            RuleError::InvalidChange
        )))
    ));

    // 2. Clean domain D_collab admits Bob cleanly with include_history = false.
    let d_collab = AccessDomainId::from_bytes(rand_32(&mut entropy));
    alice
        .create_domain(OperationId::from_bytes(rand_32(&mut entropy)), d_collab)
        .unwrap();
    let inv = alice
        .create_domain_invitation(d_collab, Role::Editor, false, Some(bob_subj.user))
        .unwrap();
    let claim_status = bob
        .claim_invitation(inv, alice_addrs.clone())
        .await
        .unwrap();
    assert_eq!(claim_status.domain, d_collab);

    poll_until("bob admitted to d_collab", Duration::from_secs(10), || {
        let bob_view = bob.domain_summary(d_collab).ok()?;
        let alice_view = alice.domain_summary(d_collab).ok()?;
        if bob_view.members.contains_key(&bob_subj.user)
            && alice_view.members.contains_key(&bob_subj.user)
        {
            Some(())
        } else {
            None
        }
    })
    .await;

    // 3. Switch Bob to SparseResourceSeals before Alice creates pre-seal + sealed + post-seal data.
    bob.set_sync_policy(SyncPolicy::SparseResourceSeals)
        .unwrap();

    let f_pre = ResourceRef {
        domain: d_collab,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            f_pre,
            b"before seal",
        )
        .unwrap();
    let seal_ctrl = alice
        .with_host(|host, ent| {
            let nonce = IntentNonce::from_bytes(rand_32(ent));
            Ok(host.seal_domain(d_collab, nonce, ent)?)
        })
        .unwrap()
        .expect("domain seal control produced");

    let f_post = ResourceRef {
        domain: d_collab,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            f_post,
            b"after seal",
        )
        .unwrap();

    // Register Alice's endpoint explicitly on Bob (cross-user sync uses invitation peer + hint) and sync.
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs)
        .unwrap();
    bob.sync_now().unwrap();

    let mut bob_cursor = RuntimeCursor::START;
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_deferred = false;
    while Instant::now() < deadline {
        if let ObservationBatch::Events {
            events,
            next_cursor,
        } = bob
            .observe(ObserveScope::Domain(d_collab), bob_cursor)
            .unwrap()
        {
            for entry in events {
                if let ProductEvent::DomainConverged {
                    domain,
                    deferred_seals,
                } = entry.event
                    && domain == d_collab
                    && deferred_seals.contains(&seal_ctrl)
                {
                    saw_deferred = true;
                }
            }
            bob_cursor = next_cursor;
        }
        if saw_deferred
            && bob
                .read_file(f_post)
                .is_ok_and(|res| res.bytes == b"after seal")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        saw_deferred,
        "expected SealDeferred for S_1 under SparseResourceSeals"
    );
    let live_read = bob.read_file(f_post).unwrap();
    assert_eq!(live_read.bytes, b"after seal");
    assert_eq!(
        bob.domain_summary(d_collab).unwrap().status,
        ControlStatus::WaitingSeal
    );

    // 4. Shut down BOTH Alice and Bob, then cold-reopen Bob from SQLite + FileStoreKeyHost offline.
    bob.shutdown().await;
    alice.shutdown().await;

    let mut bob_key_host = FileStoreKeyHost::approve_target(d_b.path.join("store.key")).unwrap();
    let bob_repo = SqliteRepository::discover(d_b.path.join("store.sqlite"))
        .unwrap()
        .into_repository();
    let obj_path = d_b.path.join("objects");
    let mut reopened = Host::open_existing(
        bob_repo,
        |_| FileObjectRepository::open(&obj_path),
        &mut bob_key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    reopened
        .unlock(
            bob_subj,
            &mut bob_key_host,
            KeyHostInteraction::UserInitiated,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        reopened.domain_summary(d_collab).unwrap().status,
        ControlStatus::WaitingSeal
    );
    let offline_read = reopened.read_file(f_post).unwrap();
    assert_eq!(offline_read.bytes, b"after seal");
}
