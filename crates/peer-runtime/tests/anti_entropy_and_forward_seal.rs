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
use replica_kernel::{ControlStatus, GrantAudience, RuleError, Subject};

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
        .create_space_invitation(
            space_id,
            Role::Editor,
            false,
            GrantAudience::Open { max_uses: Some(1) },
            None,
        )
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
        .create_domain_invitation(
            d_nonempty,
            Role::Viewer,
            false,
            GrantAudience::Open { max_uses: Some(1) },
            None,
        )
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
        .create_domain_invitation(
            d_collab,
            Role::Editor,
            false,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let alice_ep = alice.endpoint_id();
    let claim_status = bob
        .claim_invitation(inv, vec![(alice_ep, alice_addrs.clone())], None)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_divergence_merge_and_revoked_branch_exclusion() {
    let (_d_a1, alice1_subj, alice1, alice1_addrs) =
        spawn_initialized_node("merge-alice1", 64).await;
    let (_d_a2, alice2, _) = spawn_blank_node("merge-alice2", 64).await;
    let (_d_b, bob_subj, bob, _bob_addrs) = spawn_initialized_node("merge-bob", 64).await;
    let mut entropy = OsEntropy::open().unwrap();

    // Pair Alice's second device so Alice1 and Alice2 share the same user identity.
    let offer = alice1.create_pairing_offer().unwrap();
    let ceremony = offer.ceremony;
    alice2
        .join_pairing(offer, alice1_addrs.clone())
        .await
        .unwrap();
    poll_until("alice2 pairing verified", Duration::from_secs(10), || {
        alice1
            .list_approver_pairings()
            .ok()?
            .into_iter()
            .find(|p| p.ceremony == ceremony && p.verified)
    })
    .await;
    alice1.approve_pairing(ceremony).unwrap();
    let alice2_subj = poll_until("alice2 unlocked subject", Duration::from_secs(15), || {
        alice2.status().ok()?.subject
    })
    .await;

    // Create shared domain and admit Bob as Editor.
    let domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    alice1
        .create_domain(OperationId::from_bytes(rand_32(&mut entropy)), domain)
        .unwrap();
    let inv = alice1
        .create_domain_invitation(
            domain,
            Role::Editor,
            false,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(
        inv,
        vec![(alice1.endpoint_id(), alice1_addrs.clone())],
        None,
    )
    .await
    .unwrap();
    bob.register_peer_addr(alice1.endpoint_id(), alice1_addrs.clone())
        .unwrap();

    poll_until(
        "all three devices ready in domain",
        Duration::from_secs(15),
        || {
            let a1 = alice1.domain_summary(domain).ok()?;
            let a2 = alice2.domain_summary(domain).ok()?;
            let b = bob.domain_summary(domain).ok()?;
            if a1.crypto_ready
                && a2.crypto_ready
                && b.crypto_ready
                && a1.members.contains_key(&bob_subj.user)
                && b.members.contains_key(&bob_subj.user)
            {
                Some(())
            } else {
                None
            }
        },
    )
    .await;

    // Create common base version v0 and propagate to all three devices.
    let doc = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let v0 = alice1
        .create_file(FileImportId::from_bytes(rand_32(&mut entropy)), doc, b"v0")
        .unwrap();
    alice1.sync_now().unwrap();
    alice2.sync_now().unwrap();
    bob.sync_now().unwrap();
    poll_until("all devices read v0", Duration::from_secs(15), || {
        let _ = alice2.read_file(doc).ok()?;
        let _ = bob.read_file(doc).ok()?;
        Some(())
    })
    .await;

    // Concurrent edits from v0 on all three devices -> 3 diverged DAG tips.
    let v_a1 = alice1
        .save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            doc,
            v0.version,
            b"alice1 branch",
        )
        .unwrap();
    let v_a2 = alice2
        .save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            doc,
            v0.version,
            b"alice2 branch",
        )
        .unwrap();
    let v_bob = bob
        .save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            doc,
            v0.version,
            b"bob branch",
        )
        .unwrap();

    poll_until(
        "alice1 observes all 3 diverged tips",
        Duration::from_secs(15),
        || {
            alice1.sync_now().ok()?;
            alice2.sync_now().ok()?;
            bob.sync_now().ok()?;
            let tips = alice1.list_file_tips(doc).ok()?;
            if tips.contains(&v_a1.version)
                && tips.contains(&v_a2.version)
                && tips.contains(&v_bob.version)
                && tips.len() == 3
            {
                Some(())
            } else {
                None
            }
        },
    )
    .await;

    // Retire Alice2; its unsealed branch v_a2 must drop out of eligible tips immediately
    // while Alice1's and Bob's current branches stay valid tips.
    alice1
        .with_host(|host, ent| {
            let nonce = IntentNonce::from_bytes(rand_32(ent));
            Ok(host.retire_device(
                OperationId::from_bytes(rand_32(ent)),
                PROTO_PROFILE,
                alice2_subj.device,
                nonce,
                ent,
            )?)
        })
        .unwrap();

    let tips_after_revoke = alice1.list_file_tips_committed(doc).await.unwrap();
    assert_eq!(tips_after_revoke.len(), 2);
    assert!(tips_after_revoke.contains(&v_a1.version));
    assert!(tips_after_revoke.contains(&v_bob.version));
    assert!(!tips_after_revoke.contains(&v_a2.version));

    // Attempting to merge including the retired device's ineligible version must fail closed.
    let revoked_merge = alice1.merge_file(
        FileImportId::from_bytes(rand_32(&mut entropy)),
        doc,
        vec![v_a1.version, v_a2.version],
        b"should fail",
    );
    assert!(revoked_merge.is_err());

    // Merge the two remaining eligible tips cleanly.
    let v_merged = alice1
        .merge_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            doc,
            vec![v_a1.version, v_bob.version],
            b"merged alice1+bob",
        )
        .unwrap();
    assert_eq!(
        alice1.list_file_tips_committed(doc).await.unwrap(),
        vec![v_merged.version]
    );
    let history = alice1.list_file_history_committed(doc).await.unwrap();
    let merged_entry = history
        .versions
        .iter()
        .find(|entry| entry.version == v_merged.version)
        .expect("merged version present in history");
    assert_eq!(
        merged_entry.parents,
        protocol_types::CanonicalSet::new(vec![v_a1.version.fact_id(), v_bob.version.fact_id()])
    );

    // Wait for Bob to observe both Alice2's retirement and the multi-parent merge.
    poll_until(
        "bob converges on merged file",
        Duration::from_secs(15),
        || {
            bob.sync_now().ok()?;
            let tips = bob.list_file_tips(doc).ok()?;
            let read = bob.read_file(doc).ok()?;
            if tips == vec![v_merged.version] && read.bytes == b"merged alice1+bob" {
                Some(())
            } else {
                None
            }
        },
    )
    .await;
    assert_eq!(
        bob.list_file_tips_committed(doc).await.unwrap(),
        vec![v_merged.version]
    );
    assert_eq!(
        alice1_subj.user,
        alice1.status().unwrap().subject.unwrap().user
    );

    bob.shutdown().await;
    alice1.shutdown().await;
    alice2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn realtime_crdt_delta_authenticates_peers_and_rejects_non_members() {
    let (_d_a, _alice_subj, alice, alice_addrs) = spawn_initialized_node("crdt-alice", 64).await;
    let (_d_b, bob_subj, bob, bob_addrs) = spawn_initialized_node("crdt-bob", 64).await;
    let (_d_c, _eve_subj, eve, _eve_addrs) = spawn_initialized_node("crdt-eve", 64).await;
    let mut entropy = OsEntropy::open().unwrap();

    let domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    alice
        .create_domain(OperationId::from_bytes(rand_32(&mut entropy)), domain)
        .unwrap();
    let inv = alice
        .create_domain_invitation(
            domain,
            Role::Editor,
            false,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
        .await
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();
    eve.register_peer_addr(alice.endpoint_id(), alice_addrs)
        .unwrap();

    poll_until(
        "bob admitted for realtime crdt",
        Duration::from_secs(15),
        || {
            let a = alice.domain_summary(domain).ok()?;
            let b = bob.domain_summary(domain).ok()?;
            (a.crypto_ready && b.crypto_ready && a.members.contains_key(&bob_subj.user))
                .then_some(())
        },
    )
    .await;

    let doc_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let mut doc_a = crdt_doc::CrdtDoc::new();
    let delta = doc_a.edit_text_insert(0, "hello realtime").unwrap();

    let bob_cursor = bob.latest_cursor();
    let sent = alice
        .broadcast_crdt_delta(doc_ref, delta.clone())
        .await
        .unwrap();
    assert_eq!(sent, 1);

    let received = poll_until(
        "bob receives RealtimeDeltaReceived",
        Duration::from_secs(10),
        || {
            let ObservationBatch::Events { events, .. } = bob
                .observe(ObserveScope::Resource(doc_ref), bob_cursor)
                .ok()?
            else {
                return None;
            };
            events.into_iter().find_map(|entry| match entry.event {
                ProductEvent::RealtimeDeltaReceived { target, update, .. } if target == doc_ref => {
                    Some(update)
                }
                _ => None,
            })
        },
    )
    .await;

    let mut doc_b = crdt_doc::CrdtDoc::new();
    doc_b.apply_update(&received).unwrap();
    assert_eq!(doc_b.text(), "hello realtime");

    // Non-member Eve cannot obtain phase secret or broadcast into Alice's domain.
    assert!(eve.broadcast_crdt_delta(doc_ref, delta).await.is_err());

    eve.shutdown().await;
    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn realtime_gossip_signs_frames_blocks_viewer_deltas_and_falls_back_for_large_updates() {
    let (_d_a, _alice_subj, alice, alice_addrs) =
        spawn_initialized_node("rt-gossip-alice", 128).await;
    let (_d_b, bob_subj, bob, bob_addrs) = spawn_initialized_node("rt-gossip-bob", 128).await;
    let (_d_c, carol_subj, carol, carol_addrs) =
        spawn_initialized_node("rt-gossip-carol", 128).await;
    let (_d_e, _eve_subj, eve, _eve_addrs) = spawn_initialized_node("rt-gossip-eve", 64).await;
    let mut entropy = OsEntropy::open().unwrap();

    let domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    alice
        .create_domain(OperationId::from_bytes(rand_32(&mut entropy)), domain)
        .unwrap();

    let bob_inv = alice
        .create_domain_invitation(
            domain,
            Role::Editor,
            false,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let carol_inv = alice
        .create_domain_invitation(
            domain,
            Role::Viewer,
            false,
            GrantAudience::Targeted(carol_subj.user),
            None,
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(carol.endpoint_id(), carol_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob.register_peer_addr(carol.endpoint_id(), carol_addrs)
        .unwrap();
    carol
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    carol
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();
    eve.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();

    bob.claim_invitation(
        bob_inv,
        vec![(alice.endpoint_id(), alice_addrs.clone())],
        None,
    )
    .await
    .unwrap();
    carol
        .claim_invitation(carol_inv, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until(
        "all domain members crypto_ready",
        Duration::from_secs(15),
        || {
            let a = alice.domain_summary(domain).ok()?;
            let b = bob.domain_summary(domain).ok()?;
            let c = carol.domain_summary(domain).ok()?;
            (a.crypto_ready
                && b.crypto_ready
                && c.crypto_ready
                && a.members.contains_key(&bob_subj.user)
                && a.members.contains_key(&carol_subj.user))
            .then_some(())
        },
    )
    .await;

    let doc_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };

    // 1. Small delta reaches both Editor (Bob) and Viewer (Carol).
    let mut doc_a = crdt_doc::CrdtDoc::new();
    let small_delta = doc_a.edit_text_insert(0, "small-gossip-sync").unwrap();
    let bob_cursor_1 = bob.latest_cursor();
    let carol_cursor_1 = carol.latest_cursor();
    let deadline_1 = tokio::time::Instant::now() + Duration::from_secs(15);
    let (bob_small, carol_small) = loop {
        let _ = alice
            .broadcast_crdt_delta(doc_ref, small_delta.clone())
            .await;
        let b_upd = bob
            .observe(ObserveScope::Resource(doc_ref), bob_cursor_1)
            .ok()
            .and_then(|batch| match batch {
                ObservationBatch::Events { events, .. } => {
                    events.into_iter().find_map(|entry| match entry.event {
                        ProductEvent::RealtimeDeltaReceived { target, update, .. }
                            if target == doc_ref =>
                        {
                            Some(update)
                        }
                        _ => None,
                    })
                }
                _ => None,
            });
        let c_upd = carol
            .observe(ObserveScope::Resource(doc_ref), carol_cursor_1)
            .ok()
            .and_then(|batch| match batch {
                ObservationBatch::Events { events, .. } => {
                    events.into_iter().find_map(|entry| match entry.event {
                        ProductEvent::RealtimeDeltaReceived { target, update, .. }
                            if target == doc_ref =>
                        {
                            Some(update)
                        }
                        _ => None,
                    })
                }
                _ => None,
            });
        if let (Some(bu), Some(cu)) = (b_upd, c_upd) {
            break (bu, cu);
        }
        assert!(
            tokio::time::Instant::now() < deadline_1,
            "timed out waiting for bob and carol to receive small realtime delta"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(bob_small, small_delta);
    assert_eq!(carol_small, small_delta);

    // 2. Role::Viewer cannot broadcast Deltas (even locally), but CAN broadcast Presence.
    assert!(
        carol
            .broadcast_crdt_delta(doc_ref, small_delta.clone())
            .await
            .is_err()
    );
    let bob_cursor_2 = bob.latest_cursor();
    let deadline_2 = tokio::time::Instant::now() + Duration::from_secs(15);
    let (p_author, p_cursor, p_sel, p_status) = loop {
        let _ = carol
            .broadcast_crdt_presence(doc_ref, 42, 48, "reading".to_owned())
            .await;
        let found = bob
            .observe(ObserveScope::Resource(doc_ref), bob_cursor_2)
            .ok()
            .and_then(|batch| match batch {
                ObservationBatch::Events { events, .. } => {
                    events.into_iter().find_map(|entry| match entry.event {
                        ProductEvent::RealtimePresenceReceived {
                            target,
                            author,
                            cursor,
                            selection_end,
                            status,
                        } if target == doc_ref => Some((author, cursor, selection_end, status)),
                        _ => None,
                    })
                }
                _ => None,
            });
        if let Some(pres) = found {
            break pres;
        }
        assert!(
            tokio::time::Instant::now() < deadline_2,
            "timed out waiting for bob to receive viewer presence"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(p_author, carol_subj);
    assert_eq!(p_cursor, 42);
    assert_eq!(p_sel, 48);
    assert_eq!(p_status, "reading");

    // 3. Large CRDT delta (> 48 KiB) seamlessly bypasses gossip limit via direct QUIC fallback.
    let large_text = "L".repeat(56 * 1024);
    let large_delta = doc_a.edit_text_insert(0, &large_text).unwrap();
    assert!(large_delta.len() > 48 * 1024);
    let bob_cursor_3 = bob.latest_cursor();
    let deadline_3 = tokio::time::Instant::now() + Duration::from_secs(15);
    let bob_large = loop {
        let _ = alice
            .broadcast_crdt_delta(doc_ref, large_delta.clone())
            .await;
        let found = bob
            .observe(ObserveScope::Resource(doc_ref), bob_cursor_3)
            .ok()
            .and_then(|batch| match batch {
                ObservationBatch::Events { events, .. } => {
                    events.into_iter().find_map(|entry| match entry.event {
                        ProductEvent::RealtimeDeltaReceived { target, update, .. }
                            if target == doc_ref && update.len() > 48 * 1024 =>
                        {
                            Some(update)
                        }
                        _ => None,
                    })
                }
                _ => None,
            });
        if let Some(upd) = found {
            break upd;
        }
        assert!(
            tokio::time::Instant::now() < deadline_3,
            "timed out waiting for bob to receive large (>48KiB) direct-fallback CRDT delta"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let mut doc_b = crdt_doc::CrdtDoc::new();
    doc_b.apply_update(&bob_small).unwrap();
    doc_b.apply_update(&bob_large).unwrap();
    assert!(doc_b.text().contains("small-gossip-sync"));
    assert!(doc_b.text().contains(&large_text));

    // Non-member cannot broadcast Delta or Presence.
    assert!(eve.broadcast_crdt_delta(doc_ref, bob_small).await.is_err());
    assert!(
        eve.broadcast_crdt_presence(doc_ref, 0, 0, "spoof".to_owned())
            .await
            .is_err()
    );

    eve.shutdown().await;
    carol.shutdown().await;
    bob.shutdown().await;
    alice.shutdown().await;
}
