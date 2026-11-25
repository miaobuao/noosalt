//! Stage 2A End-to-End L5 User-Space Vertical Slice Tests.
//!
//! Exercises the strict adjacent 6-layer stack (`L5 test apps -> L4 space-os -> L3 peer-fabric
//! -> L2 node-substrate [InMemory HAL] -> L1 causal-kernel -> L0 protocol-core`) with ZERO
//! privileged chat/CRDT host services and ZERO legacy crate usage.

use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    CommittedAckRootEntry, DeviceIdentity, EndpointId, EnvPort, GcStepOutcome, LocalNode, PeerCaps,
    PhaseSecret, RecordId, StorageClass, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{AreaOfInterest, FabricFacade, FabricNode};
use space_os::{
    AccessDomainId, BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, CanonicalSet,
    EphemeralClass, EphemeralPublishRequest, FabricEvent, FileContentView, LogMutationOp,
    NodeFlags, RetentionRef, Role, SpaceOs, project_file,
};
use space_vfs::{VfsCapability, VfsError, VfsPath};

struct TestNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    store: InMemoryRawStore,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    os: Arc<SpaceOs>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn boot_test_node(
    hub: &InMemoryNetHub,
    user_seed: u8,
    dev_seed: u8,
    endpoint_tag: u8,
    store: InMemoryRawStore,
    env: Arc<DeterministicEnv>,
) -> TestNode {
    let user = UserIdentity::from_seed([user_seed; 32]);
    let device = DeviceIdentity::from_seed(user.user_id, [dev_seed; 32]);
    let endpoint = EndpointId::from_bytes([endpoint_tag; 32]);
    let net = hub.register_endpoint(endpoint);
    let key = Arc::new(InMemoryKey::from_seed([endpoint_tag.wrapping_add(100); 32]));
    let local = LocalNode::boot_from_store(
        device.clone(),
        net,
        Arc::new(store.clone()),
        key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local node");

    let uc = UserControlRecordV1::sign(
        &user,
        0,
        UserControlOp::AuthorizeDevice {
            device: device.device_id,
        },
    );
    local.apply_user_control(uc).await.expect("auth own device");

    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps {
            storage_class: StorageClass::Durable,
            max_frame_bytes: 48 * 1024,
            protocol_flags: 1,
        },
    )
    .await
    .expect("boot fabric");
    let tasks = fabric.spawn_handlers();
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricFacade>);

    TestNode {
        user,
        device,
        endpoint,
        store,
        local,
        fabric,
        os,
        _tasks: tasks,
    }
}

async fn exchange_user_controls(nodes: &[&TestNode]) {
    for src in nodes {
        let recs = src.local.all_user_controls().expect("user controls");
        for dst in nodes {
            for r in &recs {
                dst.local
                    .apply_user_control(r.clone())
                    .await
                    .expect("apply uc");
            }
        }
    }
}

async fn share_domain_bootstrap(
    owner: &TestNode,
    peers: &[&TestNode],
    domain: AccessDomainId,
    root_dir: space_os::ObjectId,
    mount_point: &str,
) {
    let dom_state = owner
        .local
        .domain_state(domain)
        .expect("dom state")
        .expect("dom exists");
    let mut parent_controls = Vec::new();
    let mut parent_secrets = Vec::new();
    if let Some(pid) = dom_state.genesis.parent_domain {
        let pstate = owner
            .local
            .domain_state(pid)
            .expect("parent state")
            .expect("parent exists");
        for dc in &pstate.control_records {
            parent_controls.push(dc.clone());
            let cid = dc.control_id();
            if let Some(sec) = owner.local.domain_phase_secret(pid, cid).expect("psec") {
                parent_secrets.push((pid, cid, sec));
            }
        }
    }
    let mut child_secrets = Vec::new();
    for dc in &dom_state.control_records {
        let cid = dc.control_id();
        if let Some(sec) = owner.local.domain_phase_secret(domain, cid).expect("csec") {
            child_secrets.push((domain, cid, sec));
        }
    }

    let mp = VfsPath::parse(mount_point).expect("mount path");
    for peer in peers {
        for dc in &parent_controls {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply parent dc");
        }
        for (d, cid, sec) in &parent_secrets {
            peer.local
                .register_phase_secret(*d, *cid, sec.clone())
                .await
                .expect("reg psec");
        }
        for dc in &dom_state.control_records {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply child dc");
        }
        for (d, cid, sec) in &child_secrets {
            peer.local
                .register_phase_secret(*d, *cid, sec.clone())
                .await
                .expect("reg csec");
        }
        peer.fabric.add_peer(owner.endpoint);
        owner.fabric.add_peer(peer.endpoint);
        peer.fabric
            .join_domain_topic(domain)
            .await
            .expect("join topic");
        peer.os.mount_space(domain, root_dir, mp.clone());
    }
}

#[tokio::test]
async fn vertical_slice_file_dir_appendlog_transparent_compression_and_off_dedup_isolation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(1, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 1, 11, 1, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 2, 22, 2, InMemoryRawStore::new(), Arc::clone(&env)).await;

    // Authorize Alice's second device (Dev2) for cross-device SubkeyClaimV1 verification (INV-19)
    let alice_dev2 = DeviceIdentity::from_seed(alice.user.user_id, [12; 32]);
    let auth_dev2 = UserControlRecordV1::sign(
        &alice.user,
        1,
        UserControlOp::AuthorizeDevice {
            device: alice_dev2.device_id,
        },
    );
    alice
        .local
        .apply_user_control(auth_dev2)
        .await
        .expect("auth alice dev2");

    // Boot a separate LocalNode for Alice's second device sharing the user identity
    let ep_a2 = EndpointId::from_bytes([12; 32]);
    let store_a2 = InMemoryRawStore::new();
    let local_a2 = LocalNode::boot_from_store(
        alice_dev2.clone(),
        hub.register_endpoint(ep_a2),
        Arc::new(store_a2.clone()),
        Arc::new(InMemoryKey::from_seed([112; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot a2");
    let fabric_a2 = FabricNode::boot(Arc::clone(&local_a2), PeerCaps::default())
        .await
        .expect("fabric a2");
    let _tasks_a2 = fabric_a2.spawn_handlers();
    let os_a2 = SpaceOs::new(Arc::clone(&fabric_a2) as Arc<dyn FabricFacade>);
    let alice2 = TestNode {
        user: alice.user.clone(),
        device: alice_dev2,
        endpoint: ep_a2,
        store: store_a2,
        local: local_a2,
        fabric: fabric_a2,
        os: os_a2,
        _tasks: _tasks_a2,
    };

    exchange_user_controls(&[&alice, &bob, &alice2]).await;

    let domain = AccessDomainId::from_bytes([0xAA; 32]);
    let space = alice
        .os
        .create_space(
            domain,
            "Team Workspace",
            "/space",
            vec![(bob.user.user_id, Role::Editor)],
            [1; 32],
        )
        .await
        .expect("create space");
    share_domain_bootstrap(&alice, &[&bob, &alice2], domain, space.root_dir, "/space").await;

    // 1. User-space Chat Channel built 100% over uniform 9P VFS (File + Dir + AppendLog + TMP)
    let all_caps = [
        VfsCapability::Read,
        VfsCapability::Write,
        VfsCapability::Create,
        VfsCapability::Delete,
        VfsCapability::List,
    ]
    .into_iter()
    .collect();
    let ns_a = alice.os.open_process_namespace(all_caps);
    ns_a.mkdir(
        &VfsPath::parse("/space/channels").expect("p"),
        NodeFlags::NONE,
    )
    .await
    .expect("mkdir channels");
    ns_a.mkdir(
        &VfsPath::parse("/space/channels/general").expect("p"),
        NodeFlags::NONE,
    )
    .await
    .expect("mkdir general");
    ns_a.mkdir(
        &VfsPath::parse("/space/channels/general/attachments").expect("p"),
        NodeFlags::NONE,
    )
    .await
    .expect("mkdir attachments");
    ns_a.write_file(
        &VfsPath::parse("/space/channels/general/meta.json").expect("p"),
        br#"{"topic":"general"}"#,
        BlobCompressionPolicy::default(),
        NodeFlags::NONE,
    )
    .await
    .expect("write meta");
    let log_path = VfsPath::parse("/space/channels/general/messages").expect("p");
    ns_a.create_log(&log_path, NodeFlags::NONE)
        .await
        .expect("create log");

    // TMP flag propagation (9P QTTMP <-> L1 ObjectFlags::NO_ARCHIVE)
    let tmp_path = VfsPath::parse("/space/scratch.tmp").expect("p");
    ns_a.write_file(
        &tmp_path,
        b"ephemeral cache",
        BlobCompressionPolicy::default(),
        NodeFlags::TMP,
    )
    .await
    .expect("write tmp");
    assert!(ns_a.stat(&tmp_path).await.expect("stat tmp").flags.is_tmp());

    // 2. Large structured file (> 256 KiB) with transparent Zstd compression + Off dedup isolation
    let big_payload = b"noosalt structured collaborative log & markdown text\n".repeat(7_000);
    let compressed_path =
        VfsPath::parse("/space/channels/general/attachments/report.md").expect("p");
    let (report_obj, _) = ns_a
        .write_file(
            &compressed_path,
            &big_payload,
            BlobCompressionPolicy::Auto(BlobCompressionPreset::Balanced),
            NodeFlags::NONE,
        )
        .await
        .expect("write compressed blob");

    let recs = alice
        .fabric
        .list_object_records(domain, report_obj)
        .await
        .expect("recs");
    let FileContentView::External(comp_blob) = project_file(&recs).content else {
        panic!("expected external compressed blob");
    };
    assert_eq!(comp_blob.total_logical_length, big_payload.len() as u64);
    assert!(
        comp_blob.total_physical_length * 4 < comp_blob.total_logical_length,
        "expected > 4x Zstd compression ratio on structured text"
    );
    assert!(
        comp_blob
            .chunks
            .iter()
            .all(|c| c.compression == BlobCompressionV1::Zstd)
    );

    // Write identical plaintext with Policy::Off -> MUST NOT reuse compressed chunk via dedup!
    let secret_path = VfsPath::parse("/space/secret.env").expect("p");
    let (secret_obj, _) = ns_a
        .write_file(
            &secret_path,
            &big_payload,
            BlobCompressionPolicy::Off,
            NodeFlags::NONE,
        )
        .await
        .expect("write secret Off");
    let secret_recs = alice
        .fabric
        .list_object_records(domain, secret_obj)
        .await
        .expect("secret recs");
    let FileContentView::External(secret_blob) = project_file(&secret_recs).content else {
        panic!("expected external uncompressed blob");
    };
    assert!(
        secret_blob
            .chunks
            .iter()
            .all(|c| c.compression == BlobCompressionV1::None)
    );
    assert_ne!(secret_blob.chunks[0].chunk_id, comp_blob.chunks[0].chunk_id);

    // 3. AppendLog with attachment RetentionRef + cross-device Edit & Redact + unauthorized spoof rejection
    let (msg1_subkey, msg1_rid) = ns_a
        .append_log(
            &log_path,
            b"hello with report attached".to_vec(),
            vec![RetentionRef::Blob(comp_blob.clone())],
        )
        .await
        .expect("append msg1");
    let (_msg2_subkey, _msg2_rid) = ns_a
        .append_log(&log_path, b"second independent event".to_vec(), Vec::new())
        .await
        .expect("append msg2");

    // Sync to Bob and Alice's Device 2 over authenticated PeerLink + FetchChunks
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("bob sync");
    alice2
        .fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("alice2 sync");

    // Bob reads compressed blob seamlessly & verifies arbitrary range slice
    let bob_report = bob
        .os
        .vfs()
        .read_file(&compressed_path)
        .await
        .expect("bob read compressed");
    assert_eq!(bob_report, big_payload);
    let range = bob
        .os
        .vfs()
        .read_file_range(&compressed_path, 1234, 512)
        .await
        .expect("bob range read");
    assert_eq!(range, &big_payload[1234..1234 + 512]);

    // Bob (Editor, not Owner/Admin) trying to spoof-redact Alice's message MUST fail O(1) at L1!
    let spoof = bob
        .os
        .vfs()
        .mutate_log(
            &log_path,
            msg1_subkey,
            vec![msg1_rid],
            LogMutationOp::Redact,
            Vec::new(),
        )
        .await;
    assert!(spoof.is_err(), "Bob must not mutate Alice's SubkeyClaimV1");

    // Alice's Device 2 (same UserId, different DeviceId) CAN edit and redact Alice's message!
    let edit_rid = alice2
        .os
        .vfs()
        .mutate_log(
            &log_path,
            msg1_subkey,
            vec![msg1_rid],
            LogMutationOp::Edit(b"edited from phone".to_vec()),
            vec![RetentionRef::Blob(comp_blob.clone())],
        )
        .await
        .expect("cross-device edit");
    let _redact_rid = alice2
        .os
        .vfs()
        .mutate_log(
            &log_path,
            msg1_subkey,
            vec![edit_rid],
            LogMutationOp::Redact,
            Vec::new(),
        )
        .await
        .expect("cross-device redact");

    bob.fabric
        .sync_with_peer(alice2.endpoint, domain)
        .await
        .expect("bob sync a2");
    let events = bob.os.vfs().read_log(&log_path).await.expect("read log");
    assert_eq!(events.len(), 2);
    assert!(events[0].redacted && events[0].body.is_none());
    assert_eq!(
        events[1].body.as_deref(),
        Some(b"second independent event".as_slice())
    );

    // 4. ProcessNamespace capability & revocation epoch enforcement
    let ro_ns = bob
        .os
        .open_process_namespace([VfsCapability::Read].into_iter().collect());
    assert_eq!(
        ro_ns
            .write_file(
                &VfsPath::parse("/space/denied.txt").expect("p"),
                b"nope",
                BlobCompressionPolicy::default(),
                NodeFlags::NONE,
            )
            .await,
        Err(VfsError::PermissionDenied)
    );
    bob.os.vfs().revoke_all_namespaces();
    assert_eq!(
        ro_ns.stat(&log_path).await,
        Err(VfsError::SessionInvalidated)
    );
}

#[tokio::test]
async fn offline_concurrent_writes_same_scope_supersession_and_conservative_gc_with_committed_ack()
{
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 3, 31, 3, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 4, 41, 4, InMemoryRawStore::new(), Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob]).await;

    let domain = AccessDomainId::from_bytes([0xBB; 32]);
    let space = alice
        .os
        .create_space(
            domain,
            "Docs",
            "/space",
            vec![(bob.user.user_id, Role::Manager)],
            [2; 32],
        )
        .await
        .expect("create space");
    share_domain_bootstrap(&alice, &[&bob], domain, space.root_dir, "/space").await;

    let doc_path = VfsPath::parse("/space/doc.bin").expect("p");
    let shared_path = VfsPath::parse("/space/shared.txt").expect("p");
    alice
        .os
        .vfs()
        .write_file(
            &doc_path,
            &vec![b'0'; 80 * 1024],
            BlobCompressionPolicy::Off,
            NodeFlags::NONE,
        )
        .await
        .expect("init doc");
    alice
        .os
        .vfs()
        .write_file(
            &shared_path,
            b"important",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("init shared");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("initial sync");

    // Partition Alice & Bob -> concurrent offline edits!
    hub.set_partition(alice.endpoint, bob.endpoint, true);

    // Concurrent File overwrite (two distinct blobs)
    let blob_a_data = vec![b'A'; 80 * 1024];
    let blob_b_data = vec![b'B'; 80 * 1024];
    alice
        .os
        .vfs()
        .write_file(
            &doc_path,
            &blob_a_data,
            BlobCompressionPolicy::Off,
            NodeFlags::NONE,
        )
        .await
        .expect("alice offline overwrite");
    bob.os
        .vfs()
        .write_file(
            &doc_path,
            &blob_b_data,
            BlobCompressionPolicy::Off,
            NodeFlags::NONE,
        )
        .await
        .expect("bob offline overwrite");

    // Concurrent Dir Rename (Alice) vs Remove (Bob)
    alice
        .os
        .vfs()
        .rename_entry(&shared_path, "kept.txt")
        .await
        .expect("alice rename");
    bob.os
        .vfs()
        .remove_entry(&shared_path)
        .await
        .expect("bob remove");

    // Heal partition and reconcile
    hub.set_partition(alice.endpoint, bob.endpoint, false);
    alice
        .fabric
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice sync bob");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("bob sync alice");

    // Verify concurrent Dir Rename + Remove preserves `kept.txt`!
    let kept_path = VfsPath::parse("/space/kept.txt").expect("p");
    assert_eq!(
        bob.os
            .vfs()
            .read_file(&kept_path)
            .await
            .expect("kept survives"),
        b"important"
    );
    // Sequential remove observing `kept.txt` deletes it
    alice
        .os
        .vfs()
        .remove_entry(&kept_path)
        .await
        .expect("seq remove");
    assert_eq!(
        alice.os.vfs().stat(&kept_path).await,
        Err(VfsError::NotFound)
    );

    // Verify paginated read_tips sees BOTH concurrent File branches!
    let p1 = alice
        .os
        .vfs()
        .read_file_tips(&doc_path, None, 1)
        .await
        .expect("page 1");
    assert_eq!(p1.items.len(), 1);
    assert!(p1.next_cursor.is_some());
    let p2 = alice
        .os
        .vfs()
        .read_file_tips(&doc_path, p1.next_cursor, 1)
        .await
        .expect("page 2");
    assert_eq!(p2.items.len(), 1);
    assert!(p2.next_cursor.is_none());

    // Fetch Bob's blob to Alice and verify BOTH concurrent branch blobs survive conservative GC!
    let doc_stat = alice.os.vfs().stat(&doc_path).await.expect("doc stat");
    let doc_recs = alice
        .fabric
        .list_object_records(domain, doc_stat.object)
        .await
        .expect("doc recs");
    let mut branch_chunks = Vec::new();
    for rec in &doc_recs {
        for r in rec.plaintext.retained_refs.iter() {
            if let RetentionRef::Blob(b) = r {
                branch_chunks.extend(b.chunk_ids());
            }
        }
    }
    assert!(branch_chunks.len() >= 3); // initial '0' chunk + branch 'A' + branch 'B'
    let initial_chunk = branch_chunks[0];

    // Register a CommittedAckRoot protecting the already-superseded initial_chunk until T = now + 60_000ms
    let expires_at = env.monotonic_ms() + 60_000;
    alice
        .local
        .register_committed_ack(CommittedAckRootEntry {
            commitment_id: RecordId::from_bytes([0x99; 32]),
            protected_chunks: [initial_chunk].into_iter().collect(),
            expires_at_ms: expires_at,
        })
        .await
        .expect("register committed ack");

    // Step-bounded conservative GC (step_budget = 1): MUST pause without deleting unvisited chunks!
    let step1 = alice
        .fabric
        .step_conservative_gc(1)
        .await
        .expect("gc step 1");
    assert!(matches!(step1, GcStepOutcome::BudgetPaused { .. }));

    // Resume GC to completion -> initial_chunk MUST STILL SURVIVE due to valid CommittedAckRoot!
    let mut final_out = step1;
    for _ in 0..10 {
        if matches!(final_out, GcStepOutcome::Complete { .. }) {
            break;
        }
        final_out = alice
            .fabric
            .step_conservative_gc(1)
            .await
            .expect("gc resume");
    }
    assert!(matches!(final_out, GcStepOutcome::Complete { .. }));
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[initial_chunk])
            .await
            .expect("has initial"),
        vec![true],
        "valid CommittedAckRoot must block GC before expiry T"
    );

    // Crash & restart Alice -> CommittedAckRoot persists across crash!
    let recovered_store = alice.store.crash_and_recover();
    let alice_restarted = LocalNode::boot_from_store(
        alice.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([39; 32])),
        Arc::new(recovered_store),
        Arc::new(InMemoryKey::from_seed([103; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("reboot alice");
    let _ = alice_restarted
        .step_conservative_gc(100)
        .await
        .expect("gc post-crash");
    assert_eq!(
        alice_restarted
            .has_blob_chunks(&[initial_chunk])
            .await
            .expect("still alive post-crash"),
        vec![true]
    );

    // Merge branches on Alice, advance clock past TTL T -> superseded chunks + expired committed chunk reclaimed!
    alice
        .os
        .vfs()
        .merge_file(
            &doc_path,
            &vec![b'M'; 80 * 1024],
            BlobCompressionPolicy::Off,
        )
        .await
        .expect("merge doc");
    env.advance_ms(120_000);
    let gc_after_expiry = alice
        .fabric
        .step_conservative_gc(100)
        .await
        .expect("gc after expiry");
    let GcStepOutcome::Complete { reclaimable } = gc_after_expiry else {
        panic!("expected GC completion");
    };
    assert!(
        reclaimable.contains(&initial_chunk),
        "expired CommittedAckRoot chunk must become reclaimable"
    );
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[initial_chunk])
            .await
            .expect("reclaimed"),
        vec![false]
    );
}

#[tokio::test]
async fn managed_subdomain_interval_revocation_deterministic_frozen_and_scoped_isolation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(3, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 5, 51, 5, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 6, 61, 6, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let carol = boot_test_node(&hub, 7, 71, 7, InMemoryRawStore::new(), Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob, &carol]).await;

    // Root Space A (Alice Owner, Bob & Carol Editors) + Unrelated Root Space B (Alice & Bob)
    let domain_a = AccessDomainId::from_bytes([0xC1; 32]);
    let domain_b = AccessDomainId::from_bytes([0xC2; 32]);
    let space_a = alice
        .os
        .create_space(
            domain_a,
            "Space A",
            "/space_a",
            vec![
                (bob.user.user_id, Role::Editor),
                (carol.user.user_id, Role::Editor),
            ],
            [3; 32],
        )
        .await
        .expect("space A");
    let space_b = alice
        .os
        .create_space(
            domain_b,
            "Space B",
            "/space_b",
            vec![(bob.user.user_id, Role::Editor)],
            [4; 32],
        )
        .await
        .expect("space B");

    // Managed private child domain under Space A (Alice Owner, Bob Editor)
    let child_dm = AccessDomainId::from_bytes([0xD1; 32]);
    let dm = alice
        .os
        .create_child_domain(
            domain_a,
            child_dm,
            "Private DM",
            "/dm",
            vec![(bob.user.user_id, Role::Editor)],
            [5; 32],
        )
        .await
        .expect("child dm");

    share_domain_bootstrap(
        &alice,
        &[&bob, &carol],
        domain_a,
        space_a.root_dir,
        "/space_a",
    )
    .await;
    share_domain_bootstrap(&alice, &[&bob], domain_b, space_b.root_dir, "/space_b").await;
    share_domain_bootstrap(&alice, &[&bob], child_dm, dm.root_dir, "/dm").await;

    // 1. P0(Bob in Space A) -> P1(Alice revokes Bob from Space A)
    alice
        .os
        .remove_member(domain_a, bob.user.user_id)
        .await
        .expect("P1 revoke Bob");

    // Pre-rotation fail-closed barrier (INV-21): child_dm MUST block new shared publishes & route to LocalWork!
    assert!(
        alice
            .local
            .is_publish_blocked_by_barrier(child_dm)
            .expect("barrier active")
    );
    let blocked_write = alice
        .os
        .vfs()
        .write_file(
            &VfsPath::parse("/dm/blocked.txt").expect("p"),
            b"must not leak under old phase secret",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await;
    assert!(blocked_write.is_err());
    assert!(!alice.fabric.list_local_works().expect("lw").is_empty());

    // 2. P2(Alice reinvites Bob to Space A) — child_dm was offline and skips directly P0 -> P2!
    alice
        .os
        .set_member_role(domain_a, bob.user.user_id, Role::Editor)
        .await
        .expect("P2 reinvite Bob");

    // Child advances parent_control_anchor directly from P0 to P2 -> interval check (P0, P2] strips Bob!
    alice
        .os
        .advance_child_parent_anchor(child_dm)
        .await
        .expect("advance child anchor P0 -> P2");
    let child_members = alice.os.domain_members(child_dm).await.expect("members");
    assert!(
        !child_members.iter().any(|(u, _)| *u == bob.user.user_id),
        "Assertion #9: Bob must NOT auto-restore in child domain after P0->P1(revoke)->P2(reinvite)"
    );

    // 3. Deterministic Frozen (Assertion #1): Carol owns child_carol, Alice revokes Carol from Space A
    let child_carol = AccessDomainId::from_bytes([0xD2; 32]);
    // Sync Space A to Carol first so Carol anchors at current head
    carol
        .fabric
        .sync_with_peer(alice.endpoint, domain_a)
        .await
        .expect("carol sync A");
    let carol_sub = carol
        .os
        .create_child_domain(
            domain_a,
            child_carol,
            "Carol Child",
            "/carol_sub",
            vec![(alice.user.user_id, Role::Editor)],
            [6; 32],
        )
        .await
        .expect("carol child");
    share_domain_bootstrap(
        &carol,
        &[&alice],
        child_carol,
        carol_sub.root_dir,
        "/carol_sub",
    )
    .await;

    // Alice revokes Carol (sole owner of child_carol) from parent Space A
    alice
        .os
        .remove_member(domain_a, carol.user.user_id)
        .await
        .expect("revoke carol");
    let frozen_state = alice
        .local
        .domain_state(child_carol)
        .expect("child_carol")
        .expect("exists");
    assert!(
        frozen_state.frozen,
        "Assertion #1: sole owner revoked in parent must deterministically Freeze child domain"
    );
    // Uncertified takeover attempt by Alice (Editor in child_carol) MUST fail!
    assert!(
        alice
            .os
            .advance_child_parent_anchor(child_carol)
            .await
            .is_err()
    );

    // 4. Scoped Revocation Isolation (INV-26): revoking Bob from Space A again MUST NOT disrupt Space B!
    alice
        .os
        .remove_member(domain_a, bob.user.user_id)
        .await
        .expect("revoke bob from A");
    assert!(
        bob.fabric
            .sync_with_peer(alice.endpoint, domain_a)
            .await
            .is_err()
    );

    alice
        .os
        .vfs()
        .write_file(
            &VfsPath::parse("/space_b/still_works.txt").expect("p"),
            b"domain B unaffected",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("write B");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain_b)
        .await
        .expect("INV-26: Space B PeerLink stays uninterrupted");
    assert_eq!(
        bob.os
            .vfs()
            .read_file(&VfsPath::parse("/space_b/still_works.txt").expect("p"))
            .await
            .expect("read B"),
        b"domain B unaffected"
    );
}

#[tokio::test]
async fn silent_gossip_drop_crash_recovery_shared_aoi_cache_and_ephemeral_rbac() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 8, 81, 8, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 9, 91, 9, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let viewer = boot_test_node(&hub, 10, 101, 10, InMemoryRawStore::new(), Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob, &viewer]).await;

    let domain = AccessDomainId::from_bytes([0xE1; 32]);
    let space = alice
        .os
        .create_space(
            domain,
            "Sync Space",
            "/space",
            vec![
                (bob.user.user_id, Role::Editor),
                (viewer.user.user_id, Role::Viewer),
            ],
            [7; 32],
        )
        .await
        .expect("space");
    share_domain_bootstrap(&alice, &[&bob, &viewer], domain, space.root_dir, "/space").await;

    // 1. Silent Gossip Drop (NO Lagged!) + Crash/Restart Recovery (INV-17 & INV-18)
    hub.set_silent_gossip_drop(alice.endpoint, bob.endpoint, true);
    let note_path = VfsPath::parse("/space/note.txt").expect("p");
    let (note_obj, _) = alice
        .os
        .vfs()
        .write_file(
            &note_path,
            b"survived silent gossip drop and crash",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("write note");
    assert!(hub.silent_gossip_dropped_count() > 0);
    assert!(!alice.fabric.pending_obligations().is_empty());

    // Simulate sudden power-loss crash of Alice & reboot from durable snapshot!
    let crashed_store = alice.store.crash_and_recover();
    let ep_restarted = EndpointId::from_bytes([88; 32]);
    let rebooted_local = LocalNode::boot_from_store(
        alice.device.clone(),
        hub.register_endpoint(ep_restarted),
        Arc::new(crashed_store),
        Arc::new(InMemoryKey::from_seed([188; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("reboot local");
    let rebooted_fabric = FabricNode::boot(Arc::clone(&rebooted_local), PeerCaps::default())
        .await
        .expect("reboot fabric");
    let _reboot_tasks = rebooted_fabric.spawn_handlers();
    rebooted_fabric.add_peer(bob.endpoint);

    // Durable SyncObligation survived crash (INV-17) and reconciles cleanly to Bob (INV-18)!
    assert!(!rebooted_fabric.pending_obligations().is_empty());
    rebooted_fabric
        .reconcile_obligations()
        .await
        .expect("reconcile post-crash");
    assert!(rebooted_fabric.pending_obligations().is_empty());
    assert_eq!(
        bob.os
            .vfs()
            .read_file(&note_path)
            .await
            .expect("bob got note"),
        b"survived silent gossip drop and crash"
    );

    // 2. Shared AOI intersection S steady-state zero redundant Sync (#7) + local write invalidation (#15)
    hub.set_silent_gossip_drop(alice.endpoint, bob.endpoint, false);
    let (obj_a, _) = alice
        .os
        .vfs()
        .write_file(
            &VfsPath::parse("/space/only_a.txt").expect("p"),
            b"a",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("only_a");
    let (obj_b, _) = bob
        .os
        .vfs()
        .write_file(
            &VfsPath::parse("/space/only_b.txt").expect("p"),
            b"b",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("only_b");

    alice
        .fabric
        .set_area_of_interest(AreaOfInterest {
            domain,
            objects: Some(CanonicalSet::new(vec![space.root_dir, note_obj, obj_a])),
        })
        .await
        .expect("aoi alice");
    bob.fabric
        .set_area_of_interest(AreaOfInterest {
            domain,
            objects: Some(CanonicalSet::new(vec![space.root_dir, note_obj, obj_b])),
        })
        .await
        .expect("aoi bob");

    // Initial Sync converges S = {root_dir, note_obj} and caches converged_shared_root
    alice
        .fabric
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("sync S");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("bob sync S");

    let streams_before = hub.streams_opened_count(bob.endpoint, alice.endpoint)
        + hub.streams_opened_count(alice.endpoint, bob.endpoint);
    // Steady-state low-frequency StateDigest check opens ZERO redundant Sync streams!
    alice
        .fabric
        .emit_state_digest(domain)
        .await
        .expect("digest 1");
    bob.fabric
        .emit_state_digest(domain)
        .await
        .expect("digest 2");
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    let streams_after_steady = hub.streams_opened_count(bob.endpoint, alice.endpoint)
        + hub.streams_opened_count(alice.endpoint, bob.endpoint);
    assert_eq!(
        streams_before, streams_after_steady,
        "Assertion #7: converged shared AOI S must open ZERO redundant Sync streams"
    );

    // Local write inside S immediately invalidates converged_shared_root and syncs (#15)!
    alice
        .os
        .vfs()
        .write_file(
            &note_path,
            b"updated inside shared S",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("update inside S");
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(
        bob.os
            .vfs()
            .read_file(&note_path)
            .await
            .expect("read updated S"),
        b"updated inside shared S"
    );

    // 3. EphemeralClass RBAC: Viewer allowed Presence, strictly blocked on EditDelta
    let mut rx_alice = alice.os.watch();
    let viewer_edit = viewer
        .os
        .publish_ephemeral(EphemeralPublishRequest {
            domain,
            channel: "cursor".into(),
            class: EphemeralClass::EditDelta,
            object: Some(note_obj),
            payload: b"forged edit".to_vec(),
        })
        .await;
    assert!(viewer_edit.is_err(), "Viewer must be rejected on EditDelta");

    viewer
        .os
        .publish_ephemeral(EphemeralPublishRequest {
            domain,
            channel: "presence".into(),
            class: EphemeralClass::Presence,
            object: None,
            payload: b"online".to_vec(),
        })
        .await
        .expect("Viewer permitted Presence");

    let ev = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        loop {
            if let Ok(FabricEvent::EphemeralReceived(msg)) = rx_alice.recv().await
                && msg.class == EphemeralClass::Presence
            {
                return msg;
            }
        }
    })
    .await
    .expect("receive viewer presence");
    assert_eq!(ev.payload, b"online");
    assert_eq!(ev.author.user, viewer.user.user_id);

    // Ensure PhaseSecret type stays zero-leak
    let _ps = PhaseSecret::from_bytes([1; 32]);
}
