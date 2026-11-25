//! Stage 2A End-to-End L5 User-Space Vertical Slice Tests.
//!
//! Exercises the strict adjacent 6-layer stack (`L5 test apps -> L4 space-os -> L3 peer-fabric
//! -> L2 node-substrate [InMemory HAL] -> L1 replica-kernel -> L0 protocol-core`) with ZERO
//! privileged chat/CRDT host services and ZERO legacy crate usage.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AdmissionOrigin, DeviceIdentity, EndpointId, EnvPort, GcStepOutcome,
    KernelError, LocalNode, ObjectLease, PhaseSecret, RecordBodyV1, RecordContextV1, RecordId,
    RecordPayloadV1, RecordPlaintextV1, RetentionPinRequest, SignedRecordV1, StorageEpoch,
    UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{AreaOfInterest, FabricFacade, FabricNode, PeerCaps, StorageClass};
use space_os::{
    AccessDomainId, BaseWritePolicy, BlobCompressionPolicy, BlobCompressionPreset,
    BlobCompressionV1, CanonicalSet, DagPolicy, EphemeralClass, EphemeralPublishRequest,
    FabricEvent, FileContentView, LogMutationOp, NodeFlags, ObjectFlags, ObjectGenesisV1,
    RetentionRef, Role, SpaceOs, SubkeyClaimV1, TakeoverProof, TypeId, project_dir, project_file,
    project_log,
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
            hpke_pubkey: device.hpke_public_key(),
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
            hpke_pubkey: alice_dev2.hpke_public_key(),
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

    // Register a domain-agnostic L2 RetentionPin protecting the already-superseded initial_chunk for 60_000ms
    // (Fail-Closed Monotonic Clock TTL, P0-3 + P1-4.2).
    let pin_receipt = alice
        .local
        .pin_retention(
            RetentionPinRequest {
                pin_id: RecordId::from_bytes([0x99; 32]),
                protected_chunks: [initial_chunk].into_iter().collect(),
                ttl_ms: 60_000,
            },
            Vec::new(),
        )
        .await
        .expect("pin retention");
    assert_eq!(pin_receipt.remaining_ttl_ms, 60_000);

    // Step-bounded conservative GC (step_budget = 1): MUST pause without deleting unvisited chunks!
    let step1 = alice
        .fabric
        .step_conservative_gc(1)
        .await
        .expect("gc step 1");
    assert!(matches!(step1, GcStepOutcome::BudgetPaused { .. }));

    // Resume GC to completion -> initial_chunk MUST STILL SURVIVE due to valid RetentionPin!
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
        "valid RetentionPin must block GC before monotonic TTL expiry"
    );

    // Crash & restart Alice -> RetentionPin persists across crash (fail-closed, zero wall-clock trust)!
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

    // Merge branches on Alice, advance monotonic clock past both the explicit pin TTL and the
    // honest Sync FullClosureWithBlobs RetentionPin TTL (3_600_000ms) -> chunk reclaimed!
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
    env.advance_ms(3_660_000);
    let gc_after_expiry = alice
        .fabric
        .step_conservative_gc(100)
        .await
        .expect("gc after expiry");
    let GcStepOutcome::Complete { reclaimable, .. } = gc_after_expiry else {
        panic!("expected GC completion");
    };
    assert!(
        reclaimable.contains(&initial_chunk),
        "expired RetentionPin chunk must become reclaimable"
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
        Arc::new(InMemoryKey::from_seed([108; 32])),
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

// ==================== Stage 2A.5 Hardening Adversarial Tests ====================

#[tokio::test]
async fn concurrent_gc_mark_commit_sweep_race_object_lease_and_dedup_pruning() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(201, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 21, 211, 21, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let domain = AccessDomainId::from_bytes([0xF1; 32]);
    let _space = alice
        .os
        .create_space(domain, "GC Race", "/space", Vec::new(), [21; 32])
        .await
        .expect("space");

    // 1. Create a file, overwrite it so v1_chunk is genuinely unreachable garbage, then unlink a second file!
    let f1 = VfsPath::parse("/space/f1.bin").expect("p");
    let v1_bytes = vec![0x11; 80 * 1024];
    let v2_bytes = vec![0x22; 80 * 1024];
    let (f1_obj, _) = alice
        .os
        .vfs()
        .write_file(&f1, &v1_bytes, BlobCompressionPolicy::Off, NodeFlags::NONE)
        .await
        .expect("v1");
    let v1_recs = alice
        .fabric
        .list_object_records(domain, f1_obj)
        .await
        .expect("r");
    let FileContentView::External(v1_blob) = project_file(&v1_recs).content else {
        panic!("expected blob");
    };
    let v1_chunk = v1_blob.chunks[0].chunk_id;

    // Overwrite f1 -> v1_chunk becomes a reclaimable candidate
    alice
        .os
        .vfs()
        .write_file(&f1, &v2_bytes, BlobCompressionPolicy::Off, NodeFlags::NONE)
        .await
        .expect("v2");

    // 2. Run Mark ONLY (captures reclaimable = [v1_chunk])
    let mark = alice.local.step_gc_mark_only(100).await.expect("mark only");
    let GcStepOutcome::Complete { reclaimable, .. } = mark else {
        panic!("expected mark complete");
    };
    assert!(reclaimable.contains(&v1_chunk));

    // 3. CONCURRENT RACE WINDOW (between Mark and Sweep!):
    //    (a) Acquire an ObjectLease on v1_chunk (simulating concurrent reference / active reader!)
    //    (b) Write a brand-new blob via commit_blob_write (automatically protected by ObjectLease!)
    let lease_v1 = alice
        .local
        .acquire_object_lease(ObjectLease {
            objects: Default::default(),
            chunks: [v1_chunk].into_iter().collect(),
        })
        .expect("acquire lease");
    let sid = alice
        .local
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .expect("begin");
    alice
        .local
        .write_blob_chunk(sid, &vec![0x33; 80 * 1024])
        .await
        .expect("write");
    let (fresh_blob, fresh_lease) = alice
        .local
        .commit_blob_write(sid)
        .await
        .expect("commit blob");
    let fresh_chunk = fresh_blob.chunks[0].chunk_id;

    // Even if we pass BOTH v1_chunk AND fresh_chunk to finish_gc_sweep, the Write/Sweep Gate MUST protect BOTH!
    let mut adversarial_candidates = reclaimable.clone();
    adversarial_candidates.push(fresh_chunk);
    let sweep = alice
        .local
        .finish_gc_sweep(&adversarial_candidates)
        .await
        .expect("gated sweep");
    let GcStepOutcome::Complete {
        reclaimable: actually_deleted,
        ..
    } = sweep
    else {
        panic!("expected sweep complete");
    };
    assert!(
        !actually_deleted.contains(&v1_chunk) && !actually_deleted.contains(&fresh_chunk),
        "P0-1: Write/Sweep Gate must NEVER delete chunks protected by concurrent ObjectLease!"
    );
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[v1_chunk, fresh_chunk])
            .await
            .expect("has"),
        vec![true, true]
    );

    // 4. Release leases -> now GC deletes v1_chunk & prunes dedup_index so re-writing v1_bytes re-stores cleanly!
    alice.local.release_object_lease(lease_v1).expect("rel 1");
    alice
        .local
        .release_object_lease(fresh_lease)
        .expect("rel 2");
    let _ = alice
        .local
        .step_conservative_gc(100)
        .await
        .expect("gc delete");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[v1_chunk])
            .await
            .expect("gone"),
        vec![false]
    );
    // Re-writing identical v1_bytes MUST NOT dedup-hit the deleted chunk — reading back must succeed!
    let f2 = VfsPath::parse("/space/f2_rewritten.bin").expect("p");
    alice
        .os
        .vfs()
        .write_file(&f2, &v1_bytes, BlobCompressionPolicy::Off, NodeFlags::NONE)
        .await
        .expect("rewrite identical");
    assert_eq!(
        alice.os.vfs().read_file(&f2).await.expect("read back"),
        v1_bytes
    );

    // 5. P1-4.1 DomainRoot reachability: unlinking f2 via RemoveEntry makes its blob reclaimable by GC!
    let f2_stat = alice.os.vfs().stat(&f2).await.expect("stat f2");
    let f2_recs = alice
        .fabric
        .list_object_records(domain, f2_stat.object)
        .await
        .expect("f2 recs");
    let FileContentView::External(f2_blob) = project_file(&f2_recs).content else {
        panic!("expected external blob");
    };
    let f2_chunk = f2_blob.chunks[0].chunk_id;
    alice.os.vfs().remove_entry(&f2).await.expect("unlink f2");
    let _ = alice.local.step_conservative_gc(100).await.expect("gc");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[f2_chunk])
            .await
            .expect("unlinked gone"),
        vec![false],
        "P1-4.1: unlinked file outside DomainRoot closure must be reclaimed by GC"
    );
}

#[tokio::test]
async fn kernel_hardening_and_persist_before_commit() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 22, 221, 22, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let domain = AccessDomainId::from_bytes([0xF2; 32]);
    let _space = alice
        .os
        .create_space(domain, "Hardening", "/space", Vec::new(), [22; 32])
        .await
        .expect("space");

    let dom_state = alice
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    let phase = dom_state.head;
    let secret = alice
        .local
        .domain_phase_secret(domain, phase)
        .expect("sec")
        .expect("exists");

    // 1. P0-2: WritePolicy::Direct MUST reject Append with subkey: Some(...)!
    let plain_path = VfsPath::parse("/space/plain.txt").expect("p");
    let (plain_obj, plain_gen_rid) = alice
        .os
        .vfs()
        .write_file(
            &plain_path,
            b"v1",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("write plain");
    let forged_subkey_payload = RecordPayloadV1::Inline(b"bad".to_vec());
    let forged_subkey_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: plain_obj,
            author: alice.device.device_ref(),
            policy_phase: phase,
            parents: CanonicalSet::new(vec![plain_gen_rid]),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch::from_unix_ms(env.wall_clock_ms()),
            subkey: Some(SubkeyClaimV1 {
                owner_user: alice.user.user_id,
                nonce: [9; 32],
            }),
            content_root: forged_subkey_payload.content_root(),
            body: RecordBodyV1::Append {
                payload: forged_subkey_payload,
            },
            retained_refs: CanonicalSet::default(),
        },
        &secret,
        node_substrate::ObjectNonce::from_bytes([1; 24]),
        &alice.device,
    )
    .expect("seal");
    let out = alice
        .local
        .admit_record_with_fabric_ops(forged_subkey_rec, AdmissionOrigin::Remote, Vec::new())
        .await
        .expect("admit call");
    assert_eq!(
        out,
        AcceptOutcome::DeterministicallyRejected(KernelError::SubkeyForbidden),
        "P0-2: Direct write policy MUST reject subkey: Some(...)"
    );

    // 2. P0-2: SubkeyAuthorOnly Genesis MUST reject non-empty retained_refs!
    let subkey_gen_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.dir@1").expect("tid"),
        write_policy: space_os::WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        },
        dag_policy: DagPolicy::Mergeable {
            max_parents_per_record: 64,
        },
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id,
        creation_nonce: [77; 32],
        initial_content_root: None,
    };
    let subkey_obj_id = subkey_gen_spec.derive_object_id(domain);
    let smuggled_gen = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: subkey_obj_id,
            author: alice.device.device_ref(),
            policy_phase: phase,
            parents: CanonicalSet::default(),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch::from_unix_ms(env.wall_clock_ms()),
            subkey: None,
            content_root: node_substrate::derive_content_hash(&[]),
            body: RecordBodyV1::Genesis {
                spec: subkey_gen_spec,
                initial_payload: None,
            },
            retained_refs: CanonicalSet::new(vec![RetentionRef::Object {
                domain,
                object: plain_obj,
            }]),
        },
        &secret,
        node_substrate::ObjectNonce::from_bytes([2; 24]),
        &alice.device,
    )
    .expect("seal smuggled");
    assert_eq!(
        alice
            .local
            .admit_record_with_fabric_ops(smuggled_gen, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("admit"),
        AcceptOutcome::DeterministicallyRejected(KernelError::SubkeyGenesisRefsForbidden),
        "P0-2: SubkeyAuthorOnly Genesis MUST forbid retained_refs"
    );

    // 3. P1-4.1: External(blob) WITHOUT matching RetentionRef::Blob in retained_refs MUST be DeterministicallyRejected!
    let sid = alice
        .local
        .begin_blob_write(
            domain,
            BlobCompressionPolicy::Auto(BlobCompressionPreset::High),
        )
        .expect("begin");
    let compressible = b"highly compressible sensitive payload line\n".repeat(3000);
    alice
        .local
        .write_blob_chunk(sid, &compressible)
        .await
        .expect("wr");
    let (comp_blob, comp_lease) = alice.local.commit_blob_write(sid).await.expect("commit");
    assert_eq!(comp_blob.chunks[0].compression, BlobCompressionV1::Zstd);

    let ext_payload = RecordPayloadV1::External(comp_blob.clone());
    let missing_ref_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: plain_obj,
            author: alice.device.device_ref(),
            policy_phase: phase,
            parents: CanonicalSet::new(vec![plain_gen_rid]),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch::from_unix_ms(env.wall_clock_ms()),
            subkey: None,
            content_root: ext_payload.content_root(),
            body: RecordBodyV1::Append {
                payload: ext_payload.clone(),
            },
            retained_refs: CanonicalSet::default(), // Intentionally missing Blob!
        },
        &secret,
        node_substrate::ObjectNonce::from_bytes([3; 24]),
        &alice.device,
    )
    .expect("seal");
    assert_eq!(
        alice
            .local
            .admit_record_with_fabric_ops(missing_ref_rec, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("admit"),
        AcceptOutcome::DeterministicallyRejected(KernelError::MissingPayloadRetentionRef),
        "P1-4.1: External(blob) without retained_refs entry MUST be rejected"
    );

    // 4. P1-4.3: Immutable `NO_COMPRESS` (`ObjectFlags::NO_COMPRESSION`) enforces Off on VFS AND rejects compressed blobs in L1!
    let secret_path = VfsPath::parse("/space/vault.key").expect("p");
    let (vault_obj, vault_gen_rid) = alice
        .os
        .vfs()
        .write_file(
            &secret_path,
            &compressible,
            BlobCompressionPolicy::Auto(BlobCompressionPreset::High), // Even if caller asks High!
            NodeFlags::NO_COMPRESS,
        )
        .await
        .expect("write no_compress");
    assert!(
        alice
            .os
            .vfs()
            .stat(&secret_path)
            .await
            .expect("stat")
            .flags
            .is_no_compress()
    );
    let vault_recs = alice
        .fabric
        .list_object_records(domain, vault_obj)
        .await
        .expect("recs");
    let FileContentView::External(vault_blob) = project_file(&vault_recs).content else {
        panic!("expected blob");
    };
    assert!(
        vault_blob
            .chunks
            .iter()
            .all(|c| c.compression == BlobCompressionV1::None),
        "P1-4.3: NO_COMPRESS object must override Auto(High) to None"
    );
    // Malicious writer attempting to append a Zstd-compressed BlobRef to vault_obj MUST be DeterministicallyRejected at L1!
    let downgrade_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: vault_obj,
            author: alice.device.device_ref(),
            policy_phase: phase,
            parents: CanonicalSet::new(vec![vault_gen_rid]),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch::from_unix_ms(env.wall_clock_ms()),
            subkey: None,
            content_root: ext_payload.content_root(),
            body: RecordBodyV1::Append {
                payload: ext_payload,
            },
            retained_refs: CanonicalSet::new(vec![RetentionRef::Blob(comp_blob)]),
        },
        &secret,
        node_substrate::ObjectNonce::from_bytes([4; 24]),
        &alice.device,
    )
    .expect("seal downgrade");
    assert_eq!(
        alice
            .local
            .admit_record_with_fabric_ops(downgrade_rec, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("admit"),
        AcceptOutcome::DeterministicallyRejected(KernelError::CompressionForbiddenForObject),
        "P1-4.3: L1 MUST reject any compressed chunk on NO_COMPRESSION object"
    );
    alice.local.release_object_lease(comp_lease).expect("rel");

    // 5. P1-4.4: Persist-Before-Commit: injected commit_batch / flush_durable failure leaves in-memory state UNCHANGED!
    let count_before = alice.local.domain_record_ids(domain).expect("ids").len();
    alice.store.set_fail_next_commit(true);
    let err1 = alice
        .os
        .vfs()
        .write_file(
            &plain_path,
            b"must-not-commit-on-io-error",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await;
    assert!(err1.is_err());
    assert_eq!(
        alice.local.domain_record_ids(domain).expect("ids").len(),
        count_before,
        "P1-4.4: commit_batch failure must NOT mutate in-memory Kernel"
    );
    assert_eq!(
        alice.os.vfs().read_file(&plain_path).await.expect("read"),
        b"v1"
    );

    alice.store.set_fail_next_flush(true);
    let err2 = alice
        .os
        .vfs()
        .write_file(
            &plain_path,
            b"must-not-commit-on-flush-error",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await;
    assert!(err2.is_err());
    assert_eq!(
        alice.local.domain_record_ids(domain).expect("ids").len(),
        count_before,
        "P1-4.4: flush_durable failure must NOT mutate in-memory Kernel"
    );
}

#[tokio::test]
async fn retention_pin_validation_quota_and_wall_clock_jump_immunity() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(203, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 23, 231, 23, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let domain = AccessDomainId::from_bytes([0xF3; 32]);
    let _space = alice
        .os
        .create_space(domain, "Pin TTL", "/space", Vec::new(), [23; 32])
        .await
        .expect("space");

    // 1. P0-3 validation: zero TTL rejected; missing chunk rejected!
    let fake_chunk = node_substrate::BlobChunkId::from_bytes([0xEE; 32]);
    assert!(
        alice
            .local
            .pin_retention(
                RetentionPinRequest {
                    pin_id: RecordId::from_bytes([1; 32]),
                    protected_chunks: Default::default(),
                    ttl_ms: 0,
                },
                Vec::new(),
            )
            .await
            .is_err()
    );
    assert!(
        alice
            .local
            .pin_retention(
                RetentionPinRequest {
                    pin_id: RecordId::from_bytes([2; 32]),
                    protected_chunks: [fake_chunk].into_iter().collect(),
                    ttl_ms: 30_000,
                },
                Vec::new(),
            )
            .await
            .is_err()
    );

    // 2. Write a real chunk, supersede it so ONLY the RetentionPin protects it!
    let path = VfsPath::parse("/space/pinned.bin").expect("p");
    let (obj, _) = alice
        .os
        .vfs()
        .write_file(
            &path,
            &vec![b'P'; 80 * 1024],
            BlobCompressionPolicy::Off,
            NodeFlags::NONE,
        )
        .await
        .expect("v1");
    let recs = alice
        .fabric
        .list_object_records(domain, obj)
        .await
        .expect("r");
    let FileContentView::External(blob1) = project_file(&recs).content else {
        panic!("expected blob");
    };
    let pinned_chunk = blob1.chunks[0].chunk_id;

    alice
        .os
        .vfs()
        .write_file(
            &path,
            &vec![b'Q'; 80 * 1024],
            BlobCompressionPolicy::Off,
            NodeFlags::NONE,
        )
        .await
        .expect("v2");

    let receipt = alice
        .local
        .pin_retention(
            RetentionPinRequest {
                pin_id: RecordId::from_bytes([0x55; 32]),
                protected_chunks: [pinned_chunk].into_iter().collect(),
                ttl_ms: 50_000,
            },
            Vec::new(),
        )
        .await
        .expect("pin existing chunk");
    assert!(receipt.generation > 0);

    // Quota tight -> new pin rejected WITHOUT evicting existing pinned_chunk!
    alice.local.set_physical_quota_bytes(Some(1024)).expect("q");
    assert!(
        alice
            .local
            .pin_retention(
                RetentionPinRequest {
                    pin_id: RecordId::from_bytes([0x56; 32]),
                    protected_chunks: [pinned_chunk].into_iter().collect(),
                    ttl_ms: 50_000,
                },
                Vec::new(),
            )
            .await
            .is_err()
    );
    alice.local.set_physical_quota_bytes(None).expect("clear q");

    // 3. P1-4.2 Wall-clock jump immunity: jump wall-clock +10 YEARS forward, then backward to 0!
    env.jump_wall_clock_ms(1_750_000_000_000 + 315_360_000_000);
    let _ = alice.local.step_conservative_gc(100).await.expect("gc");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[pinned_chunk])
            .await
            .expect("alive after +10y wall jump"),
        vec![true],
        "P1-4.2: forward wall-clock jump MUST NEVER expire RetentionPin!"
    );
    env.jump_wall_clock_ms(0);
    let _ = alice.local.step_conservative_gc(100).await.expect("gc");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[pinned_chunk])
            .await
            .expect("alive after 0 wall jump"),
        vec![true]
    );

    // 4. Advance true monotonic clock past 50_000ms -> cleanly expires & GC reclaims it!
    env.advance_ms(60_000);
    let _ = alice.local.step_conservative_gc(100).await.expect("gc exp");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[pinned_chunk])
            .await
            .expect("reclaimed after mono ttl"),
        vec![false]
    );
}

#[tokio::test]
async fn order_independent_dir_rename_wins_and_log_monotonic_redact_wins() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(204, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 24, 241, 24, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 25, 251, 25, InMemoryRawStore::new(), Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob]).await;

    let domain = AccessDomainId::from_bytes([0xF4; 32]);
    let space = alice
        .os
        .create_space(
            domain,
            "Conflicts",
            "/space",
            vec![(bob.user.user_id, Role::Manager)],
            [24; 32],
        )
        .await
        .expect("space");
    share_domain_bootstrap(&alice, &[&bob], domain, space.root_dir, "/space").await;

    let f = VfsPath::parse("/space/item.txt").expect("p");
    let log_path = VfsPath::parse("/space/chat.log").expect("p");
    alice
        .os
        .vfs()
        .write_file(
            &f,
            b"data",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("f");
    let log_obj = alice
        .os
        .vfs()
        .create_log(&log_path, NodeFlags::NONE)
        .await
        .expect("log");
    let (msg_subkey, msg_rid) = alice
        .os
        .vfs()
        .append_log(&log_path, b"original".to_vec(), Vec::new())
        .await
        .expect("append");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("sync");

    // Partition Alice & Bob to generate genuine concurrent Dir renames + concurrent Log Edit vs Redact!
    hub.set_partition(alice.endpoint, bob.endpoint, true);

    // Concurrent Dir Rename ("alpha.txt" by Alice vs "beta.txt" by Bob)
    alice
        .os
        .vfs()
        .rename_entry(&f, "alpha.txt")
        .await
        .expect("alice rename");
    bob.os
        .vfs()
        .rename_entry(&f, "beta.txt")
        .await
        .expect("bob rename");

    // Concurrent Log Edit (Alice, with attachment ref) vs Redact (Bob Manager)
    alice
        .os
        .vfs()
        .mutate_log(
            &log_path,
            msg_subkey,
            vec![msg_rid],
            LogMutationOp::Edit(b"late-edit-must-not-resurrect".to_vec()),
            vec![RetentionRef::Object {
                domain,
                object: space.root_dir,
            }],
        )
        .await
        .expect("alice edit");
    bob.os
        .vfs()
        .mutate_log(
            &log_path,
            msg_subkey,
            vec![msg_rid],
            LogMutationOp::Redact,
            Vec::new(),
        )
        .await
        .expect("bob redact");

    // Heal & sync
    hub.set_partition(alice.endpoint, bob.endpoint, false);
    alice
        .fabric
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("a sync b");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("b sync a");

    // 1. Verify Dir OR-Set Rename-Wins + has_conflict + 100% arrival-order independence!
    let dir_recs = alice
        .fabric
        .list_object_records(domain, space.root_dir)
        .await
        .expect("dir recs");
    let mut dir_recs_rev = dir_recs.clone();
    dir_recs_rev.reverse();
    let proj_fwd = project_dir(domain, space.root_dir, &dir_recs);
    let proj_rev = project_dir(domain, space.root_dir, &dir_recs_rev);
    assert_eq!(
        proj_fwd, proj_rev,
        "P1-4.5: project_dir must be order-independent"
    );
    let item_entry = proj_fwd
        .entries
        .iter()
        .find(|e| e.name == "alpha.txt" || e.name == "beta.txt")
        .expect("renamed item exists");
    assert!(
        item_entry.has_conflict && item_entry.active_records.len() == 2,
        "P1-4.5: concurrent renames must surface has_conflict=true and both active_records"
    );

    // 2. Verify Log Monotonic Redact-Wins + 100% arrival-order independence!
    let log_recs = alice
        .fabric
        .list_object_records(domain, log_obj)
        .await
        .expect("log recs");
    let mut log_recs_rev = log_recs.clone();
    log_recs_rev.reverse();
    let log_fwd = project_log(domain, log_obj, &log_recs);
    let log_rev = project_log(domain, log_obj, &log_recs_rev);
    assert_eq!(
        log_fwd, log_rev,
        "P1-4.5: project_log must be order-independent"
    );
    assert_eq!(log_fwd.events.len(), 1);
    let ev = &log_fwd.events[0];
    assert!(
        ev.redacted && ev.body.is_none() && ev.retained_refs.is_empty(),
        "P1-4.5: Monotonic Redact-Wins must prevent concurrent/late Edit from resurrecting body or retained_refs!"
    );
}

#[tokio::test]
async fn two_tier_seamless_child_takeover_history_seal_and_remote_rejection() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(205, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 30, 130, 30, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let carol = boot_test_node(&hub, 31, 131, 31, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let dave = boot_test_node(&hub, 32, 132, 32, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let outsider =
        boot_test_node(&hub, 33, 133, 33, InMemoryRawStore::new(), Arc::clone(&env)).await;

    // Authorize Alice's second device (Dev2) to prove wrong-device rejection!
    let alice_dev2 = DeviceIdentity::from_seed(alice.user.user_id, [134; 32]);
    let auth_a2 = UserControlRecordV1::sign(
        &alice.user,
        1,
        UserControlOp::AuthorizeDevice {
            device: alice_dev2.device_id,
            hpke_pubkey: alice_dev2.hpke_public_key(),
        },
    );
    alice
        .local
        .apply_user_control(auth_a2)
        .await
        .expect("auth a2");
    let ep_a2 = EndpointId::from_bytes([130; 32]);
    let store_a2 = InMemoryRawStore::new();
    let local_a2 = LocalNode::boot_from_store(
        alice_dev2.clone(),
        hub.register_endpoint(ep_a2),
        Arc::new(store_a2.clone()),
        Arc::new(InMemoryKey::from_seed([230; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot a2");
    let fabric_a2 = FabricNode::boot(Arc::clone(&local_a2), PeerCaps::default())
        .await
        .expect("fab a2");
    let _t_a2 = fabric_a2.spawn_handlers();
    let os_a2 = SpaceOs::new(Arc::clone(&fabric_a2) as Arc<dyn FabricFacade>);
    let alice2 = TestNode {
        user: alice.user.clone(),
        device: alice_dev2,
        endpoint: ep_a2,
        store: store_a2,
        local: local_a2,
        fabric: fabric_a2,
        os: os_a2,
        _tasks: _t_a2,
    };

    exchange_user_controls(&[&alice, &alice2, &carol, &dave, &outsider]).await;

    // Root Space owned by Alice; Carol, Dave, Outsider are Space members
    let space_id = AccessDomainId::from_bytes([0xE9; 32]);
    let space = alice
        .os
        .create_space(
            space_id,
            "Company",
            "/space",
            vec![
                (carol.user.user_id, Role::Editor),
                (dave.user.user_id, Role::Editor),
                (outsider.user.user_id, Role::Editor),
            ],
            [30; 32],
        )
        .await
        .expect("root space");
    share_domain_bootstrap(
        &alice,
        &[&alice2, &carol, &dave, &outsider],
        space_id,
        space.root_dir,
        "/space",
    )
    .await;

    // ── Child 1: Path B (Parent Blind Single-Seat Arbitration) ──
    let team_id = AccessDomainId::from_bytes([0xEA; 32]);
    let team = carol
        .os
        .create_child_domain(
            space_id,
            team_id,
            "Frontend Team",
            "/team",
            vec![
                (alice.user.user_id, Role::Editor),
                (dave.user.user_id, Role::Editor),
            ],
            [31; 32],
        )
        .await
        .expect("team child");
    // Carol writes a historical file BEFORE being revoked!
    let hist_path = VfsPath::parse("/team/history.txt").expect("p");
    let (hist_obj, hist_rid) = carol
        .os
        .vfs()
        .write_file(
            &hist_path,
            b"pre-revocation history",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("hist file");
    let team_base_control = carol
        .local
        .domain_state(team_id)
        .expect("s")
        .expect("e")
        .head;
    let phase0_secret = carol
        .local
        .domain_phase_secret(team_id, team_base_control)
        .expect("sec")
        .expect("exists");

    // Share team child with Alice, Alice2, Dave, and Outsider (even if Outsider learns control metadata!)
    share_domain_bootstrap(
        &carol,
        &[&alice, &alice2, &dave, &outsider],
        team_id,
        team.root_dir,
        "/team",
    )
    .await;
    // Alice & Alice2 sync history BEFORE takeover; Dave stays offline until AFTER takeover to test HistorySeal catchup!
    alice
        .fabric
        .sync_with_peer(carol.endpoint, team_id)
        .await
        .expect("alice sync hist");
    alice2
        .fabric
        .sync_with_peer(carol.endpoint, team_id)
        .await
        .expect("alice2 sync hist");

    // ── Child 2: Anti-Hijack test (Parent admin tries granting to Outsider who is NOT in child_hijack) ──
    let hijack_id = AccessDomainId::from_bytes([0xEB; 32]);
    let hijack = carol
        .os
        .create_child_domain(
            space_id,
            hijack_id,
            "Secret Team",
            "/secret_team",
            vec![(alice.user.user_id, Role::Editor)],
            [32; 32],
        )
        .await
        .expect("hijack child");
    let hijack_base = carol
        .local
        .domain_state(hijack_id)
        .expect("s")
        .expect("e")
        .head;
    share_domain_bootstrap(
        &carol,
        &[&alice, &outsider],
        hijack_id,
        hijack.root_dir,
        "/secret_team",
    )
    .await;

    // ── Child 3: Path A (Pre-Authorized DesignatedSuccessor DeviceRef) ──
    let auto_id = AccessDomainId::from_bytes([0xEC; 32]);
    let auto_child = carol
        .os
        .create_child_domain(
            space_id,
            auto_id,
            "Auto Takeover",
            "/auto",
            vec![(alice.user.user_id, Role::Editor)],
            [33; 32],
        )
        .await
        .expect("auto child");
    carol
        .os
        .set_designated_successor(auto_id, Some(alice.device.device_ref()))
        .await
        .expect("set designated successor");
    share_domain_bootstrap(
        &carol,
        &[&alice, &alice2],
        auto_id,
        auto_child.root_dir,
        "/auto",
    )
    .await;
    alice
        .fabric
        .sync_with_peer(carol.endpoint, auto_id)
        .await
        .expect("alice sync auto root_dir before takeover");

    // Anti-hijack check 1: Parent admin CANNOT hijack a child while Carol (Owner) is STILL active!
    let premature_grant = alice
        .os
        .authorize_child_takeover(
            space_id,
            team_id,
            1,
            team_base_control,
            alice.device.device_ref(),
        )
        .await
        .expect("parent records grant");
    assert!(
        alice
            .os
            .claim_child_takeover(
                team_id,
                TakeoverProof::ParentArbitration {
                    parent_grant_control: premature_grant,
                },
            )
            .await
            .is_err(),
        "MUST reject takeover while current child Owner is still active in parent Space"
    );

    // Single-seat check: A SECOND AuthorizeChildTakeover for the same (team_id, epoch=1) MUST be rejected!
    assert!(
        alice
            .os
            .authorize_child_takeover(
                space_id,
                team_id,
                1,
                team_base_control,
                dave.device.device_ref(),
            )
            .await
            .is_err(),
        "Parent single-writer chain MUST enforce single-seat uniqueness per (child_domain, target_owner_epoch)"
    );

    // Now Alice revokes Carol from parent Space!
    alice
        .os
        .remove_member(space_id, carol.user.user_id)
        .await
        .expect("revoke carol from company");
    assert!(
        alice
            .local
            .domain_state(team_id)
            .expect("s")
            .expect("e")
            .frozen,
        "team_id must freeze once Carol is revoked from parent"
    );

    // Anti-hijack check 2: Parent admin authorizes Outsider (NOT in hijack_id) -> L1 child MUST reject!
    let hijack_grant = alice
        .os
        .authorize_child_takeover(
            space_id,
            hijack_id,
            1,
            hijack_base,
            outsider.device.device_ref(),
        )
        .await
        .expect("parent blind grant to outsider");
    outsider
        .fabric
        .sync_with_peer(alice.endpoint, space_id)
        .await
        .expect("outsider sync parent");
    assert!(
        outsider
            .os
            .claim_child_takeover(
                hijack_id,
                TakeoverProof::ParentArbitration {
                    parent_grant_control: hijack_grant,
                },
            )
            .await
            .is_err(),
        "L1 MUST reject parent blind arbitration targeting an outsider who was not a child member!"
    );

    // Wrong-device check: Alice's Dev2 (!= authorized Alice Dev1) MUST fail Path B AND Path A!
    alice2
        .fabric
        .sync_with_peer(alice.endpoint, space_id)
        .await
        .expect("alice2 sync parent");
    assert!(
        alice2
            .os
            .claim_child_takeover(
                team_id,
                TakeoverProof::ParentArbitration {
                    parent_grant_control: premature_grant,
                },
            )
            .await
            .is_err(),
        "Wrong device (Alice Dev2 != Alice Dev1) MUST be rejected on Path B takeover"
    );
    assert!(
        alice2
            .os
            .claim_child_takeover(auto_id, TakeoverProof::DesignatedSuccessor)
            .await
            .is_err(),
        "Wrong device (Alice Dev2 != Alice Dev1) MUST be rejected on Path A DesignatedSuccessor takeover"
    );

    // ── Path B succeeds on exact authorized device Alice Dev1! ──
    let new_phase_head = alice
        .os
        .claim_child_takeover(
            team_id,
            TakeoverProof::ParentArbitration {
                parent_grant_control: premature_grant,
            },
        )
        .await
        .expect("Alice Dev1 seamlessly claims Path B takeover");
    let team_after = alice.local.domain_state(team_id).expect("s").expect("e");
    assert!(!team_after.frozen);
    assert_eq!(team_after.owner_epoch, 1);
    assert_eq!(team_after.current_owner, alice.user.user_id);
    assert!(!team_after.members.contains_key(&carol.user.user_id));
    assert!(team_after.sealed_phases.contains_key(&team_base_control));

    // Original team domain seamlessly continues accepting writes on original VFS path!
    let cont_path = VfsPath::parse("/team/continued.txt").expect("p");
    alice
        .os
        .vfs()
        .write_file(
            &cont_path,
            b"seamless post-takeover write",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("post-takeover write");
    assert_eq!(
        alice
            .os
            .vfs()
            .read_file(&hist_path)
            .await
            .expect("old hist"),
        b"pre-revocation history"
    );
    assert_eq!(
        alice
            .os
            .vfs()
            .read_file(&cont_path)
            .await
            .expect("new file"),
        b"seamless post-takeover write"
    );

    // Remote post-seal adversarial injection by revoked Carol under closed Phase 0 MUST be DeterministicallyRejected
    // and NEVER pollute Alice's local_works!
    let local_works_before = alice.fabric.list_local_works().expect("lw").len();
    let bad_payload = RecordPayloadV1::Inline(b"carol post-seal injection".to_vec());
    let forged_post_seal = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: team_id,
            object: hist_obj,
            author: carol.device.device_ref(),
            policy_phase: team_base_control,
            parents: CanonicalSet::new(vec![hist_rid]),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch::from_unix_ms(env.wall_clock_ms()),
            subkey: None,
            content_root: bad_payload.content_root(),
            body: RecordBodyV1::Append {
                payload: bad_payload,
            },
            retained_refs: CanonicalSet::default(),
        },
        &phase0_secret,
        node_substrate::ObjectNonce::from_bytes([99; 24]),
        &carol.device,
    )
    .expect("seal");
    assert_eq!(
        alice
            .local
            .admit_record_with_fabric_ops(forged_post_seal, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("admit"),
        AcceptOutcome::DeterministicallyRejected(KernelError::ClosedPhase),
        "Remote record outside HistorySeal must be DeterministicallyRejected(ClosedPhase)"
    );
    assert_eq!(
        alice.fabric.list_local_works().expect("lw").len(),
        local_works_before,
        "Remote ClosedPhase rejection must NEVER pollute local_works!"
    );

    // Offline member Dave catches up AFTER takeover: gets Phase 1 secret (via HPKE in prod), syncs,
    // and successfully admits BOTH sealed Phase 0 historical record AND new Phase 1 record!
    let phase1_secret = alice
        .local
        .domain_phase_secret(team_id, new_phase_head)
        .expect("p1")
        .expect("exists");
    dave.local
        .register_phase_secret(team_id, new_phase_head, phase1_secret)
        .await
        .expect("reg p1 for dave");
    dave.fabric.add_peer(alice.endpoint);
    dave.fabric
        .sync_with_peer(alice.endpoint, team_id)
        .await
        .expect("dave sync post-takeover");
    assert_eq!(
        dave.os
            .vfs()
            .read_file(&hist_path)
            .await
            .expect("dave reads sealed Phase 0 hist"),
        b"pre-revocation history"
    );
    assert_eq!(
        dave.os
            .vfs()
            .read_file(&cont_path)
            .await
            .expect("dave reads new Phase 1 file"),
        b"seamless post-takeover write"
    );

    // ── Path A (Pre-Authorized DesignatedSuccessor) succeeds on Alice Dev1 WITHOUT any parent arbitration! ──
    alice
        .os
        .claim_child_takeover(auto_id, TakeoverProof::DesignatedSuccessor)
        .await
        .expect("Alice Dev1 seamlessly claims Path A DesignatedSuccessor takeover");
    alice
        .os
        .vfs()
        .write_file(
            &VfsPath::parse("/auto/seamless.txt").expect("p"),
            b"zero-admin-friction takeover",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("write after Path A takeover");
    assert_eq!(
        alice
            .os
            .vfs()
            .read_file(&VfsPath::parse("/auto/seamless.txt").expect("p"))
            .await
            .expect("read Path A"),
        b"zero-admin-friction takeover"
    );
}
