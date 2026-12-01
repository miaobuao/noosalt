//! End-to-End L5 User-Space Vertical Slice Tests.
//!
//! Exercises the strict adjacent 6-layer stack (`L5 test apps -> L4 space-os -> L3 peer-fabric
//! -> L2 node-substrate [InMemory HAL] -> L1 replica-kernel -> L0 protocol-core`) with ZERO
//! privileged chat/CRDT host services and ZERO legacy crate usage.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AdmissionOrigin, BoundedCanonicalSet, DecodeError, DeviceIdentity, Encoder,
    EndpointId, EnvPort, GcStepOutcome, GrantableRole, InlinePayload, KernelError, LocalNode,
    ObjectLease, PhaseSecret, RecordBodyV1, RecordContextV1, RecordId, RecordPayloadV1,
    RecordPlaintextV1, RetentionPinRequest, SchemaVersion, SignedRecordV1, StorageEpoch,
    UserControlOp, UserControlRecordV1, UserIdentity, WireValue,
};
use peer_fabric::{
    AreaOfInterest, EphemeralChannel, EphemeralPayload, EphemeralTarget, FabricDataPlane,
    FabricNode, ObjectScope, PeerCaps, ProtocolFlags, StorageClass,
};
use space_os::vfs::SpaceVfsBackend;
use space_os::{
    AccessDomainId, BaseWritePolicy, BlobCompressionPolicy, BlobCompressionPreset,
    BlobCompressionV1, CanonicalSet, DagPolicy, DirEntryName, DirOpV1, EphemeralPublishRequest,
    FabricEvent, FileContentView, LogMutationOp, LogPayloadV1, NodeFlags, NodeKind, ObjectFlags,
    ObjectGenesisV1, ObjectId, RetentionRef, Role, SpaceOs, SubkeyClaimV1, TYPE_CORE_FILE, TypeId,
    UserId, WritePolicy, project_dir, project_file, project_log,
};
use space_vfs::{Namespace, VfsError, VfsLogFlags, VfsLogReadDirection, VfsPath};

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
    let device = DeviceIdentity::from_seed(user.user_id(), [dev_seed; 32]);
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

    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: device.device_id(),
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth own device");

    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fabric.spawn_handlers();
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);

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
    if let Some(pid) = dom_state.genesis().parent_domain() {
        let pstate = owner
            .local
            .domain_state(pid)
            .expect("parent state")
            .expect("parent exists");
        for dc in pstate.control_records_topo() {
            parent_controls.push(dc.clone());
            let cid = dc.control_id();
            if let Some(sec) = owner.local.domain_phase_secret(pid, cid).expect("psec") {
                parent_secrets.push((pid, cid, sec));
            }
        }
    }
    let mut child_secrets = Vec::new();
    for dc in dom_state.control_records_topo() {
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
        for dc in dom_state.control_records_topo() {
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
        peer.os
            .mount_space(domain, root_dir, mp.clone())
            .expect("mount");
    }
}

async fn stat_object_id(ns: &Namespace, path: &VfsPath) -> ObjectId {
    let hex_id = ns
        .stat(path)
        .await
        .expect("stat")
        .resource_hex
        .expect("resource_hex");
    let raw: [u8; 32] = hex::decode(hex_id)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    ObjectId::from_bytes(raw)
}

async fn create_file_in_dir(
    node: &TestNode,
    (domain, dir_obj): (AccessDomainId, ObjectId),
    name: &str,
    data: &[u8],
    compression: BlobCompressionPolicy,
    flags: NodeFlags,
    nonce_seed: u8,
) -> (ObjectId, RecordId) {
    let effective_compression = if flags.is_no_compress() {
        BlobCompressionPolicy::Off
    } else {
        compression
    };
    let (payload, retained) = if data.len() <= peer_fabric::MAX_INLINE_RECORD_BYTES
        && effective_compression == BlobCompressionPolicy::default()
    {
        (
            RecordPayloadV1::Inline(InlinePayload::from_slice(data).expect("inline")),
            BoundedCanonicalSet::empty(),
        )
    } else {
        let sid = node
            .fabric
            .begin_blob_write(domain, effective_compression)
            .await
            .expect("begin blob");
        node.fabric
            .write_blob_chunk(sid, bytes::Bytes::copy_from_slice(data))
            .await
            .expect("chunk");
        let blob = node.fabric.commit_blob_write(sid).await.expect("commit");
        (
            RecordPayloadV1::External(blob.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("ref"),
        )
    };
    let (file_obj, rid) = node
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_FILE).expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(peer_fabric::MAX_MERGEABLE_PARENTS).expect("dp"),
                flags: flags.to_object_flags(),
                creator_user: node.user.user_id(),
                creation_nonce: [nonce_seed; 32],
                initial_content_root: Some(payload.content_root()),
            },
            Some(payload),
            retained,
        )
        .await
        .expect("create file object");
    let dir_tips = node
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: dir_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("dir tips");
    let entry_subkey = SubkeyClaimV1 {
        owner_user: node.user.user_id(),
        nonce: [nonce_seed.wrapping_add(1); 32],
    };
    let op = DirOpV1::CreateEntry {
        entry_subkey,
        name: DirEntryName::parse(name).expect("name"),
        target_domain: domain,
        target_object: file_obj,
        kind: NodeKind::File,
        flags,
    };
    node.fabric
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: dir_obj,
            parents: BoundedCanonicalSet::try_new(
                dir_tips.items().iter().map(|s| s.record_id).collect(),
            )
            .expect("parents"),
            subkey: Some(entry_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(op.to_canonical_bytes()).expect("inline"),
            ),
            retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Object {
                domain,
                object: file_obj,
            })
            .expect("obj ref"),
        })
        .await
        .expect("link file");
    (file_obj, rid)
}

async fn append_log_with_refs(
    node: &TestNode,
    domain: AccessDomainId,
    log_obj: ObjectId,
    body: Vec<u8>,
    retained_refs: Vec<RetentionRef>,
    nonce: [u8; 32],
) -> (SubkeyClaimV1, RecordId) {
    let subkey = SubkeyClaimV1 {
        owner_user: node.user.user_id(),
        nonce,
    };
    let payload_bytes = LogPayloadV1::AppendEvent {
        event_subkey: subkey,
        body,
    }
    .to_canonical_bytes();
    let tips = node
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: log_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::new(peer_fabric::DEFAULT_LOG_MERGEABLE_PARENTS)
                .expect("limit"),
        })
        .await
        .expect("log tips");
    let parents = BoundedCanonicalSet::try_new(tips.items().iter().map(|t| t.record_id).collect())
        .expect("parents");
    let rid = node
        .fabric
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: log_obj,
            parents,
            subkey: Some(subkey),
            payload: RecordPayloadV1::Inline(InlinePayload::new(payload_bytes).expect("inline")),
            retained_refs: BoundedCanonicalSet::try_new(retained_refs).expect("refs"),
        })
        .await
        .expect("append log");
    (subkey, rid)
}

async fn mutate_log_with_refs(
    node: &TestNode,
    domain: AccessDomainId,
    log_obj: ObjectId,
    subkey: SubkeyClaimV1,
    parents: Vec<RecordId>,
    op: LogMutationOp,
    retained_refs: Vec<RetentionRef>,
) -> Result<RecordId, peer_fabric::FabricError> {
    let payload_bytes = LogPayloadV1::MutateEvent {
        target_subkey: subkey,
        op,
    }
    .to_canonical_bytes();
    node.fabric
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: log_obj,
            parents: BoundedCanonicalSet::try_new(parents).expect("parents"),
            subkey: Some(subkey),
            payload: RecordPayloadV1::Inline(InlinePayload::new(payload_bytes).expect("inline")),
            retained_refs: BoundedCanonicalSet::try_new(retained_refs).expect("refs"),
        })
        .await
}

#[tokio::test]
async fn vertical_slice_file_dir_appendlog_transparent_compression_and_off_dedup_isolation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(1, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 1, 11, 1, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 2, 22, 2, InMemoryRawStore::new(), Arc::clone(&env)).await;

    // Authorize Alice's second device (Dev2) for cross-device SubkeyClaimV1 verification
    let alice_dev2 = DeviceIdentity::from_seed(alice.user.user_id(), [12; 32]);
    let alice_prev = alice
        .local
        .user_control_records(alice.user.user_id())
        .expect("alice ucs")
        .last()
        .expect("alice genesis uc")
        .clone();
    let auth_dev2 = UserControlRecordV1::sign_next(
        &alice.user,
        &alice_prev,
        UserControlOp::AuthorizeDevice {
            device: alice_dev2.device_id(),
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
    let os_a2 = SpaceOs::new(Arc::clone(&fabric_a2) as Arc<dyn FabricDataPlane>);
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
            BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
            [1; 32],
        )
        .await
        .expect("create space");
    share_domain_bootstrap(&alice, &[&bob, &alice2], domain, space.data_dir, "/space").await;

    // 1. User-space Chat Channel built 100% over uniform 9P VFS (File + Dir + AppendLog + TMP)
    let ns_a = alice.os.namespace();
    ns_a.mkdir(&VfsPath::parse("/space/channels").expect("p"))
        .await
        .expect("mkdir channels");
    ns_a.mkdir(&VfsPath::parse("/space/channels/general").expect("p"))
        .await
        .expect("mkdir general");
    ns_a.mkdir(&VfsPath::parse("/space/channels/general/attachments").expect("p"))
        .await
        .expect("mkdir attachments");
    ns_a.write(
        &VfsPath::parse("/space/channels/general/meta.json").expect("p"),
        br#"{"topic":"general"}"#,
    )
    .await
    .expect("write meta");
    let log_path = VfsPath::parse("/space/channels/general/messages").expect("p");
    ns_a.create_log(&log_path, VfsLogFlags::default())
        .await
        .expect("create log");
    let log_obj = stat_object_id(ns_a, &log_path).await;

    // TMP flag propagation (9P QTTMP <-> L1 ObjectFlags::NO_ARCHIVE)
    let _ = create_file_in_dir(
        &alice,
        (domain, space.data_dir),
        "scratch.tmp",
        b"ephemeral cache",
        BlobCompressionPolicy::default(),
        NodeFlags::TMP,
        0x31,
    )
    .await;
    let alice_backend = SpaceVfsBackend::new(
        Arc::clone(&alice.fabric) as Arc<dyn FabricDataPlane>,
        domain,
        space.data_dir,
    );
    assert!(
        alice_backend
            .resolve_object_ref(&VfsPath::parse("/scratch.tmp").expect("p"))
            .await
            .expect("resolve tmp")
            .flags
            .is_tmp()
    );

    // 2. Large structured file (> 256 KiB) with transparent Zstd compression + Off dedup isolation
    let big_payload = b"spacekernel structured collaborative log & markdown text\n".repeat(7_000);
    let compressed_path =
        VfsPath::parse("/space/channels/general/attachments/report.md").expect("p");
    ns_a.write(&compressed_path, &big_payload)
        .await
        .expect("write compressed blob");
    let report_obj = stat_object_id(ns_a, &compressed_path).await;

    let recs = alice
        .fabric
        .list_object_records(domain, report_obj)
        .await
        .expect("recs");
    let FileContentView::External(comp_blob) = project_file(&recs).into_content() else {
        panic!("expected external compressed blob");
    };
    assert_eq!(comp_blob.total_logical_length(), big_payload.len() as u64);
    assert!(
        comp_blob.total_physical_length() * 4 < comp_blob.total_logical_length(),
        "expected > 4x Zstd compression ratio on structured text"
    );
    assert!(
        comp_blob
            .chunks()
            .iter()
            .all(|c| c.compression() == BlobCompressionV1::Zstd)
    );

    // Write identical plaintext with Policy::Off -> MUST NOT reuse compressed chunk via dedup!
    let (secret_obj, _) = create_file_in_dir(
        &alice,
        (domain, space.data_dir),
        "secret.env",
        &big_payload,
        BlobCompressionPolicy::Off,
        NodeFlags::NONE,
        0x33,
    )
    .await;
    let secret_recs = alice
        .fabric
        .list_object_records(domain, secret_obj)
        .await
        .expect("secret recs");
    let FileContentView::External(secret_blob) = project_file(&secret_recs).into_content() else {
        panic!("expected external uncompressed blob");
    };
    assert!(
        secret_blob
            .chunks()
            .iter()
            .all(|c| c.compression() == BlobCompressionV1::None)
    );
    assert_ne!(
        secret_blob.chunks()[0].chunk_id(),
        comp_blob.chunks()[0].chunk_id()
    );

    // 3. AppendLog with attachment RetentionRef + cross-device Edit & Redact + unauthorized spoof rejection
    let (msg1_subkey, msg1_rid) = append_log_with_refs(
        &alice,
        domain,
        log_obj,
        b"hello with report attached".to_vec(),
        vec![RetentionRef::Blob(comp_blob.clone())],
        [0x41; 32],
    )
    .await;
    ns_a.append_log(&log_path, b"second independent event")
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
        .namespace()
        .read(&compressed_path)
        .await
        .expect("bob read compressed");
    assert_eq!(bob_report, big_payload);
    let range = bob
        .os
        .namespace()
        .read_range(&compressed_path, 1234, 512)
        .await
        .expect("bob range read");
    assert_eq!(range.data(), &big_payload[1234..1234 + 512]);

    // Bob (Editor, not Owner/Admin) trying to spoof-redact Alice's message MUST fail O(1) at L1!
    let spoof = mutate_log_with_refs(
        &bob,
        domain,
        log_obj,
        msg1_subkey,
        vec![msg1_rid],
        LogMutationOp::Redact,
        Vec::new(),
    )
    .await;
    assert!(spoof.is_err(), "Bob must not mutate Alice's SubkeyClaimV1");

    // Alice's Device 2 (same UserId, different DeviceId) CAN edit and redact Alice's message!
    let edit_rid = mutate_log_with_refs(
        &alice2,
        domain,
        log_obj,
        msg1_subkey,
        vec![msg1_rid],
        LogMutationOp::Edit(b"edited from phone".to_vec()),
        vec![RetentionRef::Blob(comp_blob.clone())],
    )
    .await
    .expect("cross-device edit");
    let _redact_rid = mutate_log_with_refs(
        &alice2,
        domain,
        log_obj,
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
    let events = bob
        .os
        .namespace()
        .read_log(&log_path, None, 100, VfsLogReadDirection::Forward)
        .await
        .expect("read log")
        .events;
    assert_eq!(events.len(), 2);
    assert!(events[0].is_redacted() && events[0].body().is_none());
    assert_eq!(
        events[1].body(),
        Some(b"second independent event".as_slice())
    );

    // 4. Namespace read-only mount & invalidation enforcement
    let ro_ns = Namespace::new();
    ro_ns
        .bind(
            VfsPath::parse("/space").expect("p"),
            Arc::new(SpaceVfsBackend::new(
                Arc::clone(&bob.fabric) as Arc<dyn FabricDataPlane>,
                domain,
                space.data_dir,
            )),
            false,
            "space-ro",
        )
        .expect("bind ro");
    assert_eq!(
        ro_ns
            .write(&VfsPath::parse("/space/denied.txt").expect("p"), b"nope")
            .await,
        Err(VfsError::ReadOnly)
    );
    ro_ns.invalidate();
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
            BTreeMap::from([(bob.user.user_id(), GrantableRole::Manager)]),
            [2; 32],
        )
        .await
        .expect("create space");
    share_domain_bootstrap(&alice, &[&bob], domain, space.data_dir, "/space").await;

    let doc_path = VfsPath::parse("/space/doc.bin").expect("p");
    let shared_path = VfsPath::parse("/space/shared.txt").expect("p");
    alice
        .os
        .namespace()
        .write(&doc_path, &vec![b'0'; 80 * 1024])
        .await
        .expect("init doc");
    alice
        .os
        .namespace()
        .write(&shared_path, b"important")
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
        .namespace()
        .write(&doc_path, &blob_a_data)
        .await
        .expect("alice offline overwrite");
    bob.os
        .namespace()
        .write(&doc_path, &blob_b_data)
        .await
        .expect("bob offline overwrite");

    // Concurrent Dir Rename (Alice) vs Remove (Bob)
    let kept_path = VfsPath::parse("/space/kept.txt").expect("p");
    alice
        .os
        .namespace()
        .rename(&shared_path, &kept_path)
        .await
        .expect("alice rename");
    bob.os
        .namespace()
        .remove(&shared_path)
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
    assert_eq!(
        bob.os
            .namespace()
            .read(&kept_path)
            .await
            .expect("kept survives"),
        b"important"
    );
    // Sequential remove observing `kept.txt` deletes it
    alice
        .os
        .namespace()
        .remove(&kept_path)
        .await
        .expect("seq remove");
    assert_eq!(
        alice.os.namespace().stat(&kept_path).await,
        Err(VfsError::NotFound)
    );

    // Verify paginated read_tips sees BOTH concurrent File branches!
    let doc_obj = stat_object_id(alice.os.namespace(), &doc_path).await;
    let p1 = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: doc_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::new(1).expect("limit"),
        })
        .await
        .expect("page 1");
    assert_eq!(p1.items().len(), 1);
    assert!(p1.next_cursor().is_some());
    let p2 = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: doc_obj,
            cursor: p1.next_cursor(),
            limit: peer_fabric::TipsPageLimit::new(1).expect("limit"),
        })
        .await
        .expect("page 2");
    assert_eq!(p2.items().len(), 1);
    assert!(p2.next_cursor().is_none());

    // Fetch Bob's blob to Alice and verify BOTH concurrent branch blobs survive conservative GC!
    let doc_recs = alice
        .fabric
        .list_object_records(domain, doc_obj)
        .await
        .expect("doc recs");
    let mut branch_chunks = Vec::new();
    for rec in &doc_recs {
        for r in rec.plaintext.retained_refs().iter() {
            if let RetentionRef::Blob(b) = r {
                branch_chunks.extend(b.chunk_ids());
            }
        }
    }
    assert!(branch_chunks.len() >= 3); // initial '0' chunk + branch 'A' + branch 'B'
    let initial_chunk = branch_chunks[0];

    // Register a domain-agnostic L2 RetentionPin protecting the already-superseded initial_chunk for 60_000ms
    // (Fail-Closed Monotonic Clock TTL).
    let pin_receipt = alice
        .local
        .pin_retention(
            RetentionPinRequest {
                pin_id: RecordId::from_bytes([0x99; 32]),
                protected_chunks: [initial_chunk].into_iter().collect(),
                ttl_ms: NonZeroU64::new(60_000).expect("nz"),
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
        BTreeSet::from([initial_chunk]),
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
        BTreeSet::from([initial_chunk])
    );

    // Merge branches on Alice, advance monotonic clock past both the explicit pin TTL and the
    // honest Sync FullClosureWithBlobs RetentionPin TTL (3_600_000ms) -> chunk reclaimed!
    let tip_hexes: Vec<String> = alice
        .os
        .namespace()
        .read_tips(&doc_path)
        .await
        .expect("read tips")
        .into_iter()
        .map(|t| t.version_hex)
        .collect();
    alice
        .os
        .namespace()
        .merge_write(&doc_path, &tip_hexes, &vec![b'M'; 80 * 1024])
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
        BTreeSet::new()
    );
}

#[tokio::test]
async fn managed_subdomain_interval_revocation_strict_hierarchy_and_scoped_isolation() {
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
            BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
            ]),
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
            BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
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
            BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
            [5; 32],
        )
        .await
        .expect("child dm");

    share_domain_bootstrap(
        &alice,
        &[&bob, &carol],
        domain_a,
        space_a.data_dir,
        "/space_a",
    )
    .await;
    share_domain_bootstrap(&alice, &[&bob], domain_b, space_b.data_dir, "/space_b").await;
    share_domain_bootstrap(&alice, &[&bob], child_dm, dm.root_dir, "/dm").await;

    // 1. P0(Bob in Space A) -> P1(Alice revokes Bob from Space A)
    alice
        .os
        .remove_member(domain_a, bob.user.user_id())
        .await
        .expect("P1 revoke Bob");

    // Pre-rotation fail-closed barrier: child_dm MUST block new shared publishes & route to LocalWork!
    assert!(
        alice
            .local
            .is_publish_blocked_by_barrier(child_dm)
            .expect("barrier active")
    );
    let blocked_write = alice
        .os
        .namespace()
        .write(
            &VfsPath::parse("/dm/blocked.txt").expect("p"),
            b"must not leak under old phase secret",
        )
        .await;
    assert!(blocked_write.is_err());
    assert!(!alice.fabric.list_local_works().expect("lw").is_empty());

    // 2. P2(Alice reinvites Bob to Space A) — child_dm was offline and skips directly P0 -> P2!
    alice
        .os
        .set_member_role(domain_a, bob.user.user_id(), GrantableRole::Editor)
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
        !child_members.iter().any(|(u, _)| *u == bob.user.user_id()),
        "Bob must NOT auto-restore in child domain after P0->P1(revoke)->P2(reinvite)"
    );

    // 3. Strict-hierarchy ManagedChild creation + immediate parent revocation cascade:
    //    - Regular parent Editor (Carol) MUST NOT create a ManagedChild.
    //    - Once promoted to parent Manager, Carol CAN create `child_carol`; parent Owner (Alice)
    //      is automatically sovereign Owner of `child_carol`.
    //    - Revoking Carol from parent Space A immediately strips Carol's live effective role in
    //      `child_carol`, activates the pre-rotation barrier, and lets Alice advance the anchor.
    let child_carol = AccessDomainId::from_bytes([0xD2; 32]);
    carol
        .fabric
        .sync_with_peer(alice.endpoint, domain_a)
        .await
        .expect("carol sync A");
    assert!(
        carol
            .os
            .create_child_domain(
                domain_a,
                child_carol,
                "Editor Denied Child",
                "/carol_denied",
                BTreeMap::new(),
                [6; 32],
            )
            .await
            .is_err(),
        "parent Editor MUST NOT be allowed to create a ManagedChild domain"
    );

    alice
        .os
        .set_member_role(domain_a, carol.user.user_id(), GrantableRole::Manager)
        .await
        .expect("promote carol to manager");
    carol
        .fabric
        .sync_with_peer(alice.endpoint, domain_a)
        .await
        .expect("carol sync manager promotion");
    let carol_sub = carol
        .os
        .create_child_domain(
            domain_a,
            child_carol,
            "Carol Managed Child",
            "/carol_sub",
            BTreeMap::new(),
            [6; 32],
        )
        .await
        .expect("parent Manager creates ManagedChild");
    let created_child_state = carol
        .local
        .domain_state(child_carol)
        .expect("child state")
        .expect("child exists");
    assert_eq!(
        created_child_state.current_owner(),
        alice.user.user_id(),
        "parent Owner must automatically be sovereign Owner of ManagedChild"
    );
    assert_eq!(
        created_child_state.members().get(&alice.user.user_id()),
        Some(&Role::Owner)
    );
    assert_eq!(
        created_child_state.members().get(&carol.user.user_id()),
        Some(&Role::Manager)
    );
    share_domain_bootstrap(
        &carol,
        &[&alice],
        child_carol,
        carol_sub.root_dir,
        "/carol_sub",
    )
    .await;

    // Alice revokes Carol from parent Space A: live effective role strips immediately!
    alice
        .os
        .remove_member(domain_a, carol.user.user_id())
        .await
        .expect("revoke carol");
    assert_eq!(
        alice
            .local
            .effective_role(child_carol, carol.user.user_id())
            .expect("effective role"),
        None,
        "parent RemoveMember MUST immediately strip live effective role in ManagedChild"
    );
    assert!(
        alice
            .local
            .is_publish_blocked_by_barrier(child_carol)
            .expect("barrier active on child_carol"),
        "parent revocation must activate pre-rotation publish barrier on ManagedChild"
    );
    // Parent Owner Alice remains sovereign and advances the child parent anchor cleanly.
    alice
        .os
        .advance_child_parent_anchor(child_carol)
        .await
        .expect("parent Owner advances child parent anchor after revoking child founder");
    assert!(
        !alice
            .local
            .is_publish_blocked_by_barrier(child_carol)
            .expect("barrier cleared"),
        "advance_child_parent_anchor must clear barrier after stripping revoked member"
    );
    let child_carol_members = alice
        .os
        .domain_members(child_carol)
        .await
        .expect("child_carol members");
    assert!(
        !child_carol_members
            .iter()
            .any(|(u, _)| *u == carol.user.user_id()),
        "Carol must be stripped from child_carol after advance_child_parent_anchor"
    );

    // 4. Scoped Revocation Isolation: revoking Bob from Space A again MUST NOT disrupt Space B!
    alice
        .os
        .remove_member(domain_a, bob.user.user_id())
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
        .namespace()
        .write(
            &VfsPath::parse("/space_b/still_works.txt").expect("p"),
            b"domain B unaffected",
        )
        .await
        .expect("write B");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain_b)
        .await
        .expect("Space B PeerLink stays uninterrupted");
    assert_eq!(
        bob.os
            .namespace()
            .read(&VfsPath::parse("/space_b/still_works.txt").expect("p"))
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
            BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (viewer.user.user_id(), GrantableRole::Viewer),
            ]),
            [7; 32],
        )
        .await
        .expect("space");
    share_domain_bootstrap(&alice, &[&bob, &viewer], domain, space.data_dir, "/space").await;

    // 1. Silent Gossip Drop (NO Lagged!) + Crash/Restart Recovery
    hub.set_silent_gossip_drop(alice.endpoint, bob.endpoint, true);
    let note_path = VfsPath::parse("/space/note.txt").expect("p");
    alice
        .os
        .namespace()
        .write(&note_path, b"survived silent gossip drop and crash")
        .await
        .expect("write note");
    let note_obj = stat_object_id(alice.os.namespace(), &note_path).await;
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

    // Durable SyncObligation survived crash and reconciles cleanly to Bob!
    assert!(!rebooted_fabric.pending_obligations().is_empty());
    rebooted_fabric
        .reconcile_obligations()
        .await
        .expect("reconcile post-crash");
    assert!(rebooted_fabric.pending_obligations().is_empty());
    assert_eq!(
        bob.os
            .namespace()
            .read(&note_path)
            .await
            .expect("bob got note"),
        b"survived silent gossip drop and crash"
    );

    // 2. Shared AOI intersection S steady-state zero redundant Sync (#7) + local write invalidation (#15)
    hub.set_silent_gossip_drop(alice.endpoint, bob.endpoint, false);
    let only_a_path = VfsPath::parse("/space/only_a.txt").expect("p");
    alice
        .os
        .namespace()
        .write(&only_a_path, b"a")
        .await
        .expect("only_a");
    let obj_a = stat_object_id(alice.os.namespace(), &only_a_path).await;
    let only_b_path = VfsPath::parse("/space/only_b.txt").expect("p");
    bob.os
        .namespace()
        .write(&only_b_path, b"b")
        .await
        .expect("only_b");
    let obj_b = stat_object_id(bob.os.namespace(), &only_b_path).await;

    alice
        .fabric
        .set_area_of_interest(AreaOfInterest {
            domain,
            scope: ObjectScope::Subset(CanonicalSet::new(vec![space.data_dir, note_obj, obj_a])),
        })
        .await
        .expect("aoi alice");
    bob.fabric
        .set_area_of_interest(AreaOfInterest {
            domain,
            scope: ObjectScope::Subset(CanonicalSet::new(vec![space.data_dir, note_obj, obj_b])),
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
        "converged shared AOI S must open ZERO redundant Sync streams"
    );

    // Local write inside S immediately invalidates converged_shared_root and syncs (#15)!
    alice
        .os
        .namespace()
        .write(&note_path, b"updated inside shared S")
        .await
        .expect("update inside S");
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(
        bob.os
            .namespace()
            .read(&note_path)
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
            channel: EphemeralChannel::new("cursor").expect("ch"),
            target: EphemeralTarget::EditDelta { object: note_obj },
            payload: EphemeralPayload::new(b"forged edit".to_vec()).expect("payload"),
        })
        .await;
    assert!(viewer_edit.is_err(), "Viewer must be rejected on EditDelta");

    viewer
        .os
        .publish_ephemeral(EphemeralPublishRequest {
            domain,
            channel: EphemeralChannel::new("presence").expect("ch"),
            target: EphemeralTarget::Presence { object: None },
            payload: EphemeralPayload::new(b"online".to_vec()).expect("payload"),
        })
        .await
        .expect("Viewer permitted Presence");

    let ev = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        loop {
            if let Ok(FabricEvent::EphemeralReceived(msg)) = rx_alice.recv().await
                && matches!(msg.target, EphemeralTarget::Presence { .. })
            {
                return msg;
            }
        }
    })
    .await
    .expect("receive viewer presence");
    assert_eq!(ev.payload.as_slice(), b"online");
    assert_eq!(ev.author.user, viewer.user.user_id());

    // Ensure PhaseSecret type stays zero-leak
    let _ps = PhaseSecret::from_bytes([1; 32]);
}

// ==================== Hardening Adversarial Tests ====================

#[tokio::test]
async fn concurrent_gc_mark_commit_sweep_race_object_lease_and_dedup_pruning() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(201, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 21, 211, 21, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let domain = AccessDomainId::from_bytes([0xF1; 32]);
    let _space = alice
        .os
        .create_space(domain, "GC Race", "/space", BTreeMap::new(), [21; 32])
        .await
        .expect("space");

    // 1. Create a file, overwrite it so v1_chunk is genuinely unreachable garbage, then unlink a second file!
    let f1 = VfsPath::parse("/space/f1.bin").expect("p");
    let v1_bytes = vec![0x11; 80 * 1024];
    let v2_bytes = vec![0x22; 80 * 1024];
    alice
        .os
        .namespace()
        .write(&f1, &v1_bytes)
        .await
        .expect("v1");
    let f1_obj = stat_object_id(alice.os.namespace(), &f1).await;
    let v1_recs = alice
        .fabric
        .list_object_records(domain, f1_obj)
        .await
        .expect("r");
    let FileContentView::External(v1_blob) = project_file(&v1_recs).into_content() else {
        panic!("expected blob");
    };
    let v1_chunk = v1_blob.chunks()[0].chunk_id();

    // Overwrite f1 -> v1_chunk becomes a reclaimable candidate
    alice
        .os
        .namespace()
        .write(&f1, &v2_bytes)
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
    let fresh_chunk = fresh_blob.chunks()[0].chunk_id();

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
        "Write/Sweep Gate must NEVER delete chunks protected by concurrent ObjectLease!"
    );
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[v1_chunk, fresh_chunk])
            .await
            .expect("has"),
        BTreeSet::from([v1_chunk, fresh_chunk])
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
        BTreeSet::new()
    );
    // Re-writing identical v1_bytes MUST NOT dedup-hit the deleted chunk — reading back must succeed!
    let f2 = VfsPath::parse("/space/f2_rewritten.bin").expect("p");
    alice
        .os
        .namespace()
        .write(&f2, &v1_bytes)
        .await
        .expect("rewrite identical");
    assert_eq!(
        alice.os.namespace().read(&f2).await.expect("read back"),
        v1_bytes
    );

    // 5. DomainRoot reachability: unlinking f2 via RemoveEntry makes its blob reclaimable by GC!
    let f2_obj = stat_object_id(alice.os.namespace(), &f2).await;
    let f2_recs = alice
        .fabric
        .list_object_records(domain, f2_obj)
        .await
        .expect("f2 recs");
    let FileContentView::External(f2_blob) = project_file(&f2_recs).into_content() else {
        panic!("expected external blob");
    };
    let f2_chunk = f2_blob.chunks()[0].chunk_id();
    alice.os.namespace().remove(&f2).await.expect("unlink f2");
    let _ = alice.local.step_conservative_gc(100).await.expect("gc");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[f2_chunk])
            .await
            .expect("unlinked gone"),
        BTreeSet::new(),
        "unlinked file outside DomainRoot closure must be reclaimed by GC"
    );
}

#[tokio::test]
async fn kernel_hardening_and_persist_before_commit() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 22, 221, 22, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let domain = AccessDomainId::from_bytes([0xF2; 32]);
    let space = alice
        .os
        .create_space(domain, "Hardening", "/space", BTreeMap::new(), [22; 32])
        .await
        .expect("space");

    let dom_state = alice
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    let phase = dom_state.head();
    let secret = alice
        .local
        .domain_phase_secret(domain, phase)
        .expect("sec")
        .expect("exists");

    // 1. WritePolicy::Direct MUST reject Append with subkey: Some(...)!
    let plain_path = VfsPath::parse("/space/plain.txt").expect("p");
    alice
        .os
        .namespace()
        .write(&plain_path, b"v1")
        .await
        .expect("write plain");
    let plain_obj = stat_object_id(alice.os.namespace(), &plain_path).await;
    let plain_gen_rid = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: plain_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("plain tips")
        .items()[0]
        .record_id;
    let forged_subkey_payload =
        RecordPayloadV1::Inline(InlinePayload::new(b"bad".to_vec()).expect("inline"));
    let forged_subkey_pt = RecordPlaintextV1::append(
        StorageEpoch::from_unix_ms(env.wall_clock_ms()),
        Some(SubkeyClaimV1 {
            owner_user: alice.user.user_id(),
            nonce: [9; 32],
        }),
        forged_subkey_payload,
        BoundedCanonicalSet::empty(),
    )
    .expect("build append pt");
    let forged_subkey_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: plain_obj,
            author: alice.device.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::singleton(plain_gen_rid).expect("parents"),
        },
        &forged_subkey_pt,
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
        "Direct write policy MUST reject subkey: Some(...)"
    );

    // 2. SubkeyAuthorOnly Genesis MUST reject non-empty retained_refs at BOTH construction & wire decode!
    let subkey_gen_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.dir@1").expect("tid"),
        write_policy: space_os::WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        },
        dag_policy: DagPolicy::mergeable(64).expect("dp"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [77; 32],
        initial_content_root: None,
    };
    let smuggled_refs = BoundedCanonicalSet::singleton(RetentionRef::Object {
        domain,
        object: plain_obj,
    })
    .expect("refs");
    assert_eq!(
        RecordPlaintextV1::genesis(
            StorageEpoch::from_unix_ms(env.wall_clock_ms()),
            subkey_gen_spec.clone(),
            None,
            smuggled_refs.clone(),
        ),
        Err(KernelError::SubkeyGenesisRefsForbidden),
        "SubkeyAuthorOnly Genesis MUST forbid retained_refs at construction"
    );
    let mut smuggled_wire = Encoder::default();
    smuggled_wire.array(6);
    SchemaVersion.encode(&mut smuggled_wire);
    StorageEpoch::from_unix_ms(env.wall_clock_ms()).encode(&mut smuggled_wire);
    smuggled_wire.option::<SubkeyClaimV1>(None);
    node_substrate::derive_content_hash(&[]).encode(&mut smuggled_wire);
    RecordBodyV1::Genesis {
        spec: subkey_gen_spec,
        initial_payload: None,
    }
    .encode(&mut smuggled_wire);
    smuggled_refs.encode(&mut smuggled_wire);
    assert_eq!(
        RecordPlaintextV1::from_canonical_bytes(&smuggled_wire.into_bytes()),
        Err(DecodeError::InvalidValue),
        "SubkeyAuthorOnly Genesis with retained_refs MUST be rejected at wire decode"
    );

    // 3. External(blob) WITHOUT matching RetentionRef::Blob MUST be rejected at BOTH construction & wire decode!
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
    assert_eq!(comp_blob.chunks()[0].compression(), BlobCompressionV1::Zstd);

    let ext_payload = RecordPayloadV1::External(comp_blob.clone());
    assert_eq!(
        RecordPlaintextV1::append(
            StorageEpoch::from_unix_ms(env.wall_clock_ms()),
            None,
            ext_payload.clone(),
            BoundedCanonicalSet::empty(),
        ),
        Err(KernelError::MissingPayloadRetentionRef),
        "External(blob) without retained_refs entry MUST be rejected at construction"
    );
    let mut missing_ref_wire = Encoder::default();
    missing_ref_wire.array(6);
    SchemaVersion.encode(&mut missing_ref_wire);
    StorageEpoch::from_unix_ms(env.wall_clock_ms()).encode(&mut missing_ref_wire);
    missing_ref_wire.option::<SubkeyClaimV1>(None);
    ext_payload.content_root().encode(&mut missing_ref_wire);
    RecordBodyV1::Append {
        payload: ext_payload.clone(),
    }
    .encode(&mut missing_ref_wire);
    BoundedCanonicalSet::<RetentionRef, 64>::empty().encode(&mut missing_ref_wire);
    assert_eq!(
        RecordPlaintextV1::from_canonical_bytes(&missing_ref_wire.into_bytes()),
        Err(DecodeError::InvalidValue),
        "External(blob) without retained_refs entry MUST be rejected at wire decode"
    );

    // 4. Immutable `NO_COMPRESS` (`ObjectFlags::NO_COMPRESSION`) enforces Off on VFS AND rejects compressed blobs in L1!
    let (vault_obj, vault_gen_rid) = create_file_in_dir(
        &alice,
        (domain, space.data_dir),
        "vault.key",
        &compressible,
        BlobCompressionPolicy::Auto(BlobCompressionPreset::High), // Even if caller asks High!
        NodeFlags::NO_COMPRESS,
        0x44,
    )
    .await;
    let alice_backend = SpaceVfsBackend::new(
        Arc::clone(&alice.fabric) as Arc<dyn FabricDataPlane>,
        domain,
        space.data_dir,
    );
    assert!(
        alice_backend
            .resolve_object_ref(&VfsPath::parse("/vault.key").expect("p"))
            .await
            .expect("resolve")
            .flags
            .is_no_compress()
    );
    let vault_recs = alice
        .fabric
        .list_object_records(domain, vault_obj)
        .await
        .expect("recs");
    let FileContentView::External(vault_blob) = project_file(&vault_recs).into_content() else {
        panic!("expected blob");
    };
    assert!(
        vault_blob
            .chunks()
            .iter()
            .all(|c| c.compression() == BlobCompressionV1::None),
        "NO_COMPRESS object must override Auto(High) to None"
    );
    // Malicious writer attempting to append a Zstd-compressed BlobRef to vault_obj MUST be DeterministicallyRejected at L1!
    let downgrade_pt = RecordPlaintextV1::append(
        StorageEpoch::from_unix_ms(env.wall_clock_ms()),
        None,
        ext_payload,
        BoundedCanonicalSet::singleton(RetentionRef::Blob(comp_blob)).expect("refs"),
    )
    .expect("downgrade pt");
    let downgrade_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: vault_obj,
            author: alice.device.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::singleton(vault_gen_rid).expect("parents"),
        },
        &downgrade_pt,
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
        "kernel MUST reject any compressed chunk on NO_COMPRESSION object"
    );
    alice.local.release_object_lease(comp_lease).expect("rel");

    // 5. Persist-Before-Commit + IndeterminateCommit Recovery Barrier:
    // (a) commit_batch failure: latches IndeterminateCommit, leaves memory & live KV untouched,
    //     blocks subsequent writes & GC Sweep until recover_from_store() reconciles with RawStorePort.
    let count_before = alice
        .local
        .domain_record_ids_in_scope_async(domain, None)
        .await
        .expect("ids")
        .len();
    let tips_before = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: plain_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tips before");
    alice.store.set_fail_next_commit(true);
    let err1 = alice
        .os
        .namespace()
        .write(&plain_path, b"must-not-commit-on-io-error")
        .await;
    assert!(err1.is_err());
    assert!(
        alice.local.is_commit_indeterminate(),
        "commit_batch I/O error MUST latch IndeterminateCommit"
    );
    assert_eq!(
        alice
            .local
            .domain_record_ids_in_scope_async(domain, None)
            .await
            .expect("ids")
            .len(),
        count_before,
        "commit_batch failure must NOT mutate live store"
    );
    let tips_after_a = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: plain_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tips after a");
    assert_eq!(
        tips_after_a.items(),
        tips_before.items(),
        "commit_batch failure must NOT mutate in-memory object tips"
    );
    assert_eq!(
        tips_after_a.snapshot_rev(),
        tips_before.snapshot_rev(),
        "commit_batch failure must NOT advance in-memory snapshot_rev"
    );
    // Subsequent write and GC sweep MUST be blocked while indeterminate.
    assert!(
        alice
            .os
            .namespace()
            .write(&plain_path, b"blocked-while-indeterminate")
            .await
            .is_err(),
        "subsequent write MUST fail while IndeterminateCommit is latched"
    );
    assert!(
        alice.local.step_conservative_gc(64).await.is_err(),
        "GC Mark/Sweep MUST fail while IndeterminateCommit is latched"
    );
    // Recover cleanly from RawStorePort -> unlatches and verifies disk did not commit the failed batch.
    alice
        .fabric
        .recover_from_store()
        .await
        .expect("recover after commit_batch failure");
    assert!(!alice.local.is_commit_indeterminate());
    assert_eq!(
        alice.os.namespace().read(&plain_path).await.expect("read"),
        b"v1"
    );

    // (b) flush_durable failure BEFORE durable barrier: `live` already absorbed `commit_batch`,
    //     while `durable` has NOT updated yet and in-memory caches/snapshot_rev are untouched.
    //     A power-loss crash (`crash_and_recover`) sees old `v1`, whereas in-process
    //     `recover_from_store()` establishes a fresh durable barrier and reconciles memory with `live`.
    let tips_before_b = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: plain_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tips before b");
    alice.store.set_fail_next_flush(true);
    let err2 = alice
        .os
        .namespace()
        .write(&plain_path, b"reconciled-from-live-wal")
        .await;
    assert!(err2.is_err());
    assert!(alice.local.is_commit_indeterminate());
    let tips_unreconciled_b = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: plain_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tips unreconciled b");
    assert_eq!(
        tips_unreconciled_b.items(),
        tips_before_b.items(),
        "flush_durable failure must NOT mutate in-memory cached object tips before recovery"
    );
    assert_eq!(
        tips_unreconciled_b.snapshot_rev(),
        tips_before_b.snapshot_rev(),
        "flush_durable failure must NOT advance in-memory snapshot_rev before recovery"
    );
    // Verify a cold crash snapshot before recovery still only has `v1` (unflushed write dropped on power loss).
    let crashed_store = alice.store.crash_and_recover();
    let crashed_node = LocalNode::boot_from_store(
        alice.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xE9; 32])),
        Arc::new(crashed_store),
        Arc::new(InMemoryKey::from_seed([22u8.wrapping_add(100); 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("cold boot crashed store");
    assert_eq!(
        crashed_node
            .domain_record_ids_in_scope_async(domain, None)
            .await
            .expect("ids")
            .len(),
        count_before,
        "unflushed write must not appear after sudden power loss"
    );
    // Now recover live node from store -> flushes live WAL and reconciles memory cleanly.
    alice
        .fabric
        .recover_from_store()
        .await
        .expect("recover after flush error");
    assert_eq!(
        alice.os.namespace().read(&plain_path).await.expect("read"),
        b"reconciled-from-live-wal"
    );
    let count_after_b = alice
        .local
        .domain_record_ids_in_scope_async(domain, None)
        .await
        .expect("ids")
        .len();
    assert_eq!(count_after_b, count_before + 1);

    // (c) Post-durable flush error: blob chunk is written on disk (no pending runtime lease),
    //     then `append_record` persists the External record to `durable` FIRST and THEN
    //     `flush_durable` returns an I/O error.
    //     In-memory caches/snapshot_rev have NOT seen the record, so IndeterminateCommit MUST
    //     block both subsequent writes and GC Sweep until recover_from_store() reconciles it.
    let big_persisted = vec![b'P'; 80 * 1024];
    let sess = alice
        .local
        .begin_blob_write(domain, BlobCompressionPolicy::default())
        .expect("begin blob");
    alice
        .local
        .write_blob_chunk(sess, &big_persisted)
        .await
        .expect("write blob chunk");
    let (blob_ref, blob_lease) = alice
        .local
        .commit_blob_write(sess)
        .await
        .expect("commit blob");
    let plain_tips = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: plain_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tips");
    let plain_parents =
        BoundedCanonicalSet::try_new(plain_tips.items().iter().map(|t| t.record_id).collect())
            .expect("parents");
    alice.store.set_fail_next_flush_after_durable(true);
    let err3 = alice
        .fabric
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: plain_obj,
            parents: plain_parents,
            payload: RecordPayloadV1::External(blob_ref.clone()),
            subkey: None,
            retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_ref))
                .expect("blob ref"),
        })
        .await;
    assert!(err3.is_err());
    // Even if the temporary upload lease is now released, IndeterminateCommit MUST prevent GC Sweep
    // from deleting the disk-committed blob before recover_from_store() reconciles it.
    alice
        .local
        .release_object_lease(blob_lease)
        .expect("release lease");
    assert!(
        alice.local.is_commit_indeterminate(),
        "post-durable flush error MUST latch IndeterminateCommit"
    );
    // In-memory object tips & snapshot_rev did NOT advance yet, AND both writes & GC MUST be blocked.
    let tips_unreconciled_c = alice
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain,
            object: plain_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tips unreconciled c");
    assert_eq!(
        tips_unreconciled_c.items(),
        plain_tips.items(),
        "post-durable flush error must NOT mutate in-memory cached object tips before recovery"
    );
    assert_eq!(
        tips_unreconciled_c.snapshot_rev(),
        plain_tips.snapshot_rev(),
        "post-durable flush error must NOT advance in-memory snapshot_rev before recovery"
    );
    assert!(
        alice.local.step_conservative_gc(64).await.is_err(),
        "GC MUST NOT sweep while post-durable flush error is unrecovered"
    );
    assert!(
        alice
            .os
            .namespace()
            .write(&plain_path, b"must-not-overwrite-commit-seq")
            .await
            .is_err(),
        "subsequent write MUST NOT overwrite disk-committed commit_seq"
    );
    // Reconcile memory against authoritative RawStorePort!
    alice
        .fabric
        .recover_from_store()
        .await
        .expect("recover after post-durable flush error");
    assert!(!alice.local.is_commit_indeterminate());
    // Disk-committed large External file MUST now be reconciled into memory and readable intact!
    assert_eq!(
        alice
            .os
            .namespace()
            .read(&plain_path)
            .await
            .expect("read reconciled disk-committed blob"),
        big_persisted
    );
    // GC runs cleanly AFTER recovery without deleting the reconciled blob, and new writes advance commit_seq!
    let _ = alice.local.step_conservative_gc(64).await.expect("gc ok");
    assert_eq!(
        alice
            .os
            .namespace()
            .read(&plain_path)
            .await
            .expect("blob survives post-recovery GC"),
        big_persisted
    );
    alice
        .os
        .namespace()
        .write(&plain_path, b"v3-after-recovery")
        .await
        .expect("subsequent write after recovery succeeds cleanly");
    assert_eq!(
        alice
            .os
            .namespace()
            .read(&plain_path)
            .await
            .expect("read v3"),
        b"v3-after-recovery"
    );
}

#[tokio::test]
async fn retention_pin_validation_quota_and_wall_clock_jump_immunity() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(203, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 23, 231, 23, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let domain = AccessDomainId::from_bytes([0xF3; 32]);
    let space = alice
        .os
        .create_space(domain, "Pin TTL", "/space", BTreeMap::new(), [23; 32])
        .await
        .expect("space");

    // 1. Validation: zero TTL unrepresentable (NonZeroU64); missing chunk rejected!
    let fake_chunk = node_substrate::BlobChunkId::from_bytes([0xEE; 32]);
    assert!(NonZeroU64::new(0).is_none());
    assert!(
        alice
            .local
            .pin_retention(
                RetentionPinRequest {
                    pin_id: RecordId::from_bytes([2; 32]),
                    protected_chunks: [fake_chunk].into_iter().collect(),
                    ttl_ms: NonZeroU64::new(30_000).expect("nz"),
                },
                Vec::new(),
            )
            .await
            .is_err()
    );

    // 2. Write a real uncompressed 80 KiB chunk, supersede it so ONLY the RetentionPin protects it!
    let path = VfsPath::parse("/space/pinned.bin").expect("p");
    let (obj, _) = create_file_in_dir(
        &alice,
        (domain, space.data_dir),
        "pinned.bin",
        &vec![b'P'; 80 * 1024],
        BlobCompressionPolicy::Off,
        NodeFlags::NONE,
        0x61,
    )
    .await;
    let recs = alice
        .fabric
        .list_object_records(domain, obj)
        .await
        .expect("r");
    let FileContentView::External(blob1) = project_file(&recs).into_content() else {
        panic!("expected blob");
    };
    let pinned_chunk = blob1.chunks()[0].chunk_id();

    alice
        .os
        .namespace()
        .write(&path, &vec![b'Q'; 80 * 1024])
        .await
        .expect("v2");

    let receipt = alice
        .local
        .pin_retention(
            RetentionPinRequest {
                pin_id: RecordId::from_bytes([0x55; 32]),
                protected_chunks: [pinned_chunk].into_iter().collect(),
                ttl_ms: NonZeroU64::new(50_000).expect("nz"),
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
                    ttl_ms: NonZeroU64::new(50_000).expect("nz"),
                },
                Vec::new(),
            )
            .await
            .is_err()
    );
    alice.local.set_physical_quota_bytes(None).expect("clear q");

    // 3. Wall-clock jump immunity: jump wall-clock +10 YEARS forward, then backward to 0!
    env.jump_wall_clock_ms(1_750_000_000_000 + 315_360_000_000);
    let _ = alice.local.step_conservative_gc(100).await.expect("gc");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[pinned_chunk])
            .await
            .expect("alive after +10y wall jump"),
        BTreeSet::from([pinned_chunk]),
        "forward wall-clock jump MUST NEVER expire RetentionPin!"
    );
    env.jump_wall_clock_ms(0);
    let _ = alice.local.step_conservative_gc(100).await.expect("gc");
    assert_eq!(
        alice
            .local
            .has_blob_chunks(&[pinned_chunk])
            .await
            .expect("alive after 0 wall jump"),
        BTreeSet::from([pinned_chunk])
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
        BTreeSet::new()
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
            BTreeMap::from([(bob.user.user_id(), GrantableRole::Manager)]),
            [24; 32],
        )
        .await
        .expect("space");
    share_domain_bootstrap(&alice, &[&bob], domain, space.data_dir, "/space").await;

    let f = VfsPath::parse("/space/item.txt").expect("p");
    let log_path = VfsPath::parse("/space/chat.log").expect("p");
    alice.os.namespace().write(&f, b"data").await.expect("f");
    alice
        .os
        .namespace()
        .create_log(&log_path, VfsLogFlags::default())
        .await
        .expect("log");
    let log_obj = stat_object_id(alice.os.namespace(), &log_path).await;
    let (msg_subkey, msg_rid) = append_log_with_refs(
        &alice,
        domain,
        log_obj,
        b"original".to_vec(),
        Vec::new(),
        [0x51; 32],
    )
    .await;
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("sync");

    // Partition Alice & Bob to generate genuine concurrent Dir renames + concurrent Log Edit vs Redact!
    hub.set_partition(alice.endpoint, bob.endpoint, true);

    // Concurrent Dir Rename ("alpha.txt" by Alice vs "beta.txt" by Bob)
    alice
        .os
        .namespace()
        .rename(&f, &VfsPath::parse("/space/alpha.txt").expect("p"))
        .await
        .expect("alice rename");
    bob.os
        .namespace()
        .rename(&f, &VfsPath::parse("/space/beta.txt").expect("p"))
        .await
        .expect("bob rename");

    // Concurrent Log Edit (Alice, with attachment ref) vs Redact (Bob Manager)
    mutate_log_with_refs(
        &alice,
        domain,
        log_obj,
        msg_subkey,
        vec![msg_rid],
        LogMutationOp::Edit(b"late-edit-must-not-resurrect".to_vec()),
        vec![RetentionRef::Object {
            domain,
            object: space.data_dir,
        }],
    )
    .await
    .expect("alice edit");
    mutate_log_with_refs(
        &bob,
        domain,
        log_obj,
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
        .list_object_records(domain, space.data_dir)
        .await
        .expect("dir recs");
    let mut dir_recs_rev = dir_recs.clone();
    dir_recs_rev.reverse();
    let proj_fwd = project_dir(domain, space.data_dir, &dir_recs);
    let proj_rev = project_dir(domain, space.data_dir, &dir_recs_rev);
    assert_eq!(proj_fwd, proj_rev, "project_dir must be order-independent");
    let item_entry = proj_fwd
        .entries
        .iter()
        .find(|e| e.name == "alpha.txt" || e.name == "beta.txt")
        .expect("renamed item exists");
    assert!(
        item_entry.has_conflict && item_entry.active_records.len() == 2,
        "concurrent renames must surface has_conflict=true and both active_records"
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
    assert_eq!(log_fwd, log_rev, "project_log must be order-independent");
    assert_eq!(log_fwd.events.len(), 1);
    let ev = &log_fwd.events[0];
    assert!(
        ev.is_redacted() && ev.body().is_none() && ev.retained_refs().is_empty(),
        "Monotonic Redact-Wins must prevent concurrent/late Edit from resurrecting body or retained_refs!"
    );
}

#[tokio::test]
async fn ownership_transfer_strict_managed_child_hierarchy_and_parent_cascade() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(205, 1_750_000_000_000));
    let alice = boot_test_node(&hub, 30, 130, 30, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let carol = boot_test_node(&hub, 31, 131, 31, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let dave = boot_test_node(&hub, 32, 132, 32, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 33, 133, 33, InMemoryRawStore::new(), Arc::clone(&env)).await;
    let outsider =
        boot_test_node(&hub, 34, 134, 34, InMemoryRawStore::new(), Arc::clone(&env)).await;

    exchange_user_controls(&[&alice, &carol, &dave, &bob, &outsider]).await;

    // Root Space owned by Alice; Dave is Manager; Carol, Bob, and Outsider start as Editors.
    let space_id = AccessDomainId::from_bytes([0xE9; 32]);
    let space = alice
        .os
        .create_space(
            space_id,
            "Company",
            "/space",
            BTreeMap::from([
                (dave.user.user_id(), GrantableRole::Manager),
                (carol.user.user_id(), GrantableRole::Editor),
                (bob.user.user_id(), GrantableRole::Editor),
                (outsider.user.user_id(), GrantableRole::Editor),
            ]),
            [30; 32],
        )
        .await
        .expect("root space");
    share_domain_bootstrap(
        &alice,
        &[&carol, &dave, &bob, &outsider],
        space_id,
        space.data_dir,
        "/space",
    )
    .await;

    // ── 1. Strict-hierarchy ManagedChild creation: Editor rejected; Manager & Owner succeed ──
    let team_id = AccessDomainId::from_bytes([0xEA; 32]);
    assert!(
        carol
            .os
            .create_child_domain(
                space_id,
                team_id,
                "Editor Rejected Team",
                "/team_denied",
                BTreeMap::from([(dave.user.user_id(), GrantableRole::Editor)]),
                [31; 32],
            )
            .await
            .is_err(),
        "Editor in parent Space MUST be rejected when creating a ManagedChild"
    );

    // Promote Carol to parent Manager so Carol can create `team_id`.
    alice
        .os
        .set_member_role(space_id, carol.user.user_id(), GrantableRole::Manager)
        .await
        .expect("promote carol to parent Manager");
    carol
        .fabric
        .sync_with_peer(alice.endpoint, space_id)
        .await
        .expect("carol sync parent promotion");

    let team = carol
        .os
        .create_child_domain(
            space_id,
            team_id,
            "Frontend Team",
            "/team",
            BTreeMap::from([
                (dave.user.user_id(), GrantableRole::Editor),
                (bob.user.user_id(), GrantableRole::Editor),
            ]),
            [31; 32],
        )
        .await
        .expect("parent Manager creates ManagedChild");

    // Parent Owner (Alice) is automatically sovereign Owner of `team_id`; Carol is Manager.
    let team_created = carol
        .local
        .domain_state(team_id)
        .expect("team state")
        .expect("team exists");
    assert_eq!(team_created.current_owner(), alice.user.user_id());
    assert_eq!(team_created.owner_epoch(), 0);
    assert_eq!(
        team_created.members().get(&alice.user.user_id()),
        Some(&Role::Owner)
    );
    assert_eq!(
        team_created.members().get(&carol.user.user_id()),
        Some(&Role::Manager)
    );
    assert_eq!(
        team_created.members().get(&dave.user.user_id()),
        Some(&Role::Editor)
    );
    assert_eq!(
        team_created.members().get(&bob.user.user_id()),
        Some(&Role::Editor)
    );

    // Parent Owner (Alice) can also directly create a ManagedChild.
    let owner_child_id = AccessDomainId::from_bytes([0xEB; 32]);
    let owner_child = alice
        .os
        .create_child_domain(
            space_id,
            owner_child_id,
            "Executive Board",
            "/exec",
            BTreeMap::from([(dave.user.user_id(), GrantableRole::Manager)]),
            [32; 32],
        )
        .await
        .expect("parent Owner creates ManagedChild");
    share_domain_bootstrap(
        &alice,
        &[&dave],
        owner_child_id,
        owner_child.root_dir,
        "/exec",
    )
    .await;

    // Carol writes a historical file BEFORE parent revocation & ownership transfer.
    let hist_path = VfsPath::parse("/team/history.txt").expect("p");
    carol
        .os
        .namespace()
        .write(&hist_path, b"pre-cascade history")
        .await
        .expect("hist file");
    let hist_obj = stat_object_id(carol.os.namespace(), &hist_path).await;
    let hist_rid = carol
        .fabric
        .read_tips(peer_fabric::TipsQuery {
            domain: team_id,
            object: hist_obj,
            cursor: None,
            limit: peer_fabric::TipsPageLimit::DEFAULT,
        })
        .await
        .expect("hist tips")
        .items()[0]
        .record_id;
    let phase0_control = carol
        .local
        .domain_state(team_id)
        .expect("s")
        .expect("e")
        .head();
    let phase0_secret = carol
        .local
        .domain_phase_secret(team_id, phase0_control)
        .expect("sec")
        .expect("exists");

    // Bootstrap `team_id` to Alice, Dave, and Bob; sync Alice & Dave now, keep Bob offline until after cascade!
    share_domain_bootstrap(
        &carol,
        &[&alice, &dave, &bob],
        team_id,
        team.root_dir,
        "/team",
    )
    .await;
    alice
        .fabric
        .sync_with_peer(carol.endpoint, team_id)
        .await
        .expect("alice sync hist");
    dave.fabric
        .sync_with_peer(carol.endpoint, team_id)
        .await
        .expect("dave sync hist");

    // ── 2. SpaceOs::transfer_ownership authorization & topology guardrails ──
    assert!(
        dave.os
            .transfer_ownership(space_id, carol.user.user_id())
            .await
            .is_err(),
        "Manager MUST NOT invoke transfer_ownership"
    );
    assert!(
        alice
            .os
            .transfer_ownership(space_id, alice.user.user_id())
            .await
            .is_err(),
        "Owner MUST NOT transfer ownership to self"
    );
    assert!(
        alice
            .os
            .transfer_ownership(space_id, UserId::from_bytes([0x99; 32]))
            .await
            .is_err(),
        "Owner MUST NOT transfer ownership to a non-member"
    );
    assert!(
        alice
            .os
            .transfer_ownership(team_id, dave.user.user_id())
            .await
            .is_err(),
        "Direct transfer_ownership on a ManagedChild MUST be rejected (sovereignty cascades from parent)"
    );

    // ── 3. Parent revocation cascade + immediate effective-role strip + advance_child_parent_anchor ──
    alice
        .os
        .remove_member(space_id, carol.user.user_id())
        .await
        .expect("revoke carol from parent Space");

    // Live effective role in child is stripped IMMEDIATELY, before advancing child anchor!
    assert_eq!(
        alice
            .local
            .effective_role(team_id, carol.user.user_id())
            .expect("effective role"),
        None,
        "parent RemoveMember must immediately strip Carol's live effective role in team_id"
    );
    assert!(
        alice
            .local
            .is_publish_blocked_by_barrier(team_id)
            .expect("barrier active"),
        "pre-rotation barrier must activate on team_id after parent removes a child member"
    );
    assert!(
        alice
            .os
            .namespace()
            .write(
                &VfsPath::parse("/team/blocked.txt").expect("p"),
                b"must not publish under stale key",
            )
            .await
            .is_err(),
        "shared writes must block while pre-rotation barrier is active"
    );

    // Alice advances `team_id` parent anchor -> strips Carol, seals Phase 0, rotates key, clears barrier.
    alice
        .os
        .advance_child_parent_anchor(team_id)
        .await
        .expect("alice advances child parent anchor to strip Carol");
    let team_after_rev = alice.local.domain_state(team_id).expect("s").expect("e");
    assert!(
        !team_after_rev.members().contains_key(&carol.user.user_id()),
        "Carol must be stripped from team_id members after advance_child_parent_anchor"
    );
    assert!(
        team_after_rev.sealed_phases().contains_key(&phase0_control),
        "advance_child_parent_anchor stripping a member must seal the prior phase"
    );
    assert!(
        !alice
            .local
            .is_publish_blocked_by_barrier(team_id)
            .expect("barrier cleared")
    );

    // Remote post-seal injection by revoked Carol under closed Phase 0 MUST be DeterministicallyRejected
    // and NEVER pollute Alice's local_works!
    let local_works_before = alice.fabric.list_local_works().expect("lw").len();
    let bad_payload = RecordPayloadV1::Inline(
        InlinePayload::new(b"carol post-seal injection".to_vec()).expect("inline"),
    );
    let forged_post_seal_pt = RecordPlaintextV1::append(
        StorageEpoch::from_unix_ms(env.wall_clock_ms()),
        None,
        bad_payload,
        BoundedCanonicalSet::empty(),
    )
    .expect("forged pt");
    let forged_post_seal = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: team_id,
            object: hist_obj,
            author: carol.device.device_ref(),
            policy_phase: phase0_control,
            parents: BoundedCanonicalSet::singleton(hist_rid).expect("parents"),
        },
        &forged_post_seal_pt,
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

    // ── 4. Parent ownership transfer cascading to ManagedChild via advance_child_parent_anchor ──
    alice
        .os
        .transfer_ownership(space_id, dave.user.user_id())
        .await
        .expect("alice transfers root Space ownership to Dave");

    let space_after_xfer = alice.local.domain_state(space_id).expect("s").expect("e");
    assert_eq!(space_after_xfer.current_owner(), dave.user.user_id());
    assert_eq!(space_after_xfer.owner_epoch(), 1);
    assert_eq!(
        space_after_xfer.members().get(&dave.user.user_id()),
        Some(&Role::Owner)
    );
    assert_eq!(
        space_after_xfer.members().get(&alice.user.user_id()),
        Some(&Role::Manager)
    );
    // Former owner Alice (now Manager) MUST NOT transfer ownership again.
    assert!(
        alice
            .os
            .transfer_ownership(space_id, bob.user.user_id())
            .await
            .is_err(),
        "Former owner demoted to Manager MUST NOT transfer ownership again"
    );

    // Dave syncs parent Space + child `team_id` from Alice, then cascades parent ownership via AdvanceParentAnchor!
    dave.fabric.add_peer(alice.endpoint);
    dave.fabric
        .sync_with_peer(alice.endpoint, space_id)
        .await
        .expect("dave sync parent ownership transfer");
    dave.fabric
        .sync_with_peer(alice.endpoint, team_id)
        .await
        .expect("dave sync team revocation");

    dave.os
        .advance_child_parent_anchor(team_id)
        .await
        .expect("new parent Owner Dave cascades ownership into ManagedChild");

    let team_after_xfer = dave.local.domain_state(team_id).expect("s").expect("e");
    assert_eq!(
        team_after_xfer.current_owner(),
        dave.user.user_id(),
        "parent TransferOwnership must cascade to ManagedChild current_owner on AdvanceParentAnchor"
    );
    assert_eq!(
        team_after_xfer.owner_epoch(),
        1,
        "ManagedChild owner_epoch must mirror anchored parent owner_epoch"
    );
    assert_eq!(
        team_after_xfer.members().get(&dave.user.user_id()),
        Some(&Role::Owner)
    );
    assert_eq!(
        team_after_xfer.members().get(&alice.user.user_id()),
        None,
        "Carol-founded child had Alice only via dynamic parent-Owner sovereignty; transfer hands sovereignty cleanly to Dave"
    );
    assert!(
        !team_after_xfer
            .members()
            .contains_key(&carol.user.user_id())
    );

    // On Alice-founded `owner_child_id`, parent TransferOwnership cascades to Dave as Owner
    // while preserving founder Alice as Manager!
    dave.os
        .advance_child_parent_anchor(owner_child_id)
        .await
        .expect("new parent Owner Dave cascades ownership into Alice-founded child");
    let exec_after_xfer = dave
        .local
        .domain_state(owner_child_id)
        .expect("s")
        .expect("e");
    assert_eq!(exec_after_xfer.current_owner(), dave.user.user_id());
    assert_eq!(exec_after_xfer.owner_epoch(), 1);
    assert_eq!(
        exec_after_xfer.members().get(&dave.user.user_id()),
        Some(&Role::Owner)
    );
    assert_eq!(
        exec_after_xfer.members().get(&alice.user.user_id()),
        Some(&Role::Manager),
        "Child founder Alice transitions to Manager when parent ownership transfers to Dave"
    );

    // Dave seamlessly exercises sovereign Owner governance & writes on the original VFS path!
    dave.os
        .set_member_role(team_id, bob.user.user_id(), GrantableRole::Manager)
        .await
        .expect("new sovereign child Owner Dave promotes Bob to Manager");
    let cont_path = VfsPath::parse("/team/continued.txt").expect("p");
    dave.os
        .namespace()
        .write(&cont_path, b"seamless post-transfer write by Dave")
        .await
        .expect("post-transfer write");
    assert_eq!(
        dave.os
            .namespace()
            .read(&hist_path)
            .await
            .expect("old hist"),
        b"pre-cascade history"
    );
    assert_eq!(
        dave.os
            .namespace()
            .read(&cont_path)
            .await
            .expect("new file"),
        b"seamless post-transfer write by Dave"
    );

    // Sync child cascades back to Alice: Alice MUST NOT remove sovereign Owner Dave on either child!
    alice
        .fabric
        .sync_with_peer(dave.endpoint, owner_child_id)
        .await
        .expect("alice sync cascaded exec ownership");
    assert!(
        alice
            .os
            .remove_member(owner_child_id, dave.user.user_id())
            .await
            .is_err(),
        "Former owner Alice (now Manager on owner_child_id) MUST NOT remove sovereign Owner Dave"
    );
    assert!(
        alice
            .os
            .remove_member(team_id, dave.user.user_id())
            .await
            .is_err(),
        "Former owner Alice MUST NOT remove new sovereign Owner Dave on team_id"
    );

    // Offline member Bob catches up AFTER both revocation & ownership transfer:
    // syncs parent & child directly from Dave and reads BOTH sealed Phase 0 history AND post-transfer writes!
    bob.fabric.add_peer(dave.endpoint);
    bob.fabric
        .sync_with_peer(dave.endpoint, space_id)
        .await
        .expect("bob sync parent");
    bob.fabric
        .sync_with_peer(dave.endpoint, team_id)
        .await
        .expect("bob sync team post-cascade");
    let bob_team_state = bob.local.domain_state(team_id).expect("s").expect("e");
    assert_eq!(bob_team_state.current_owner(), dave.user.user_id());
    assert_eq!(bob_team_state.owner_epoch(), 1);
    assert!(!bob_team_state.members().contains_key(&carol.user.user_id()));
    assert_eq!(
        bob.os
            .namespace()
            .read(&hist_path)
            .await
            .expect("bob reads sealed Phase 0 hist"),
        b"pre-cascade history"
    );
    assert_eq!(
        bob.os
            .namespace()
            .read(&cont_path)
            .await
            .expect("bob reads post-transfer file"),
        b"seamless post-transfer write by Dave"
    );
}

#[tokio::test]
async fn forget_domain_tree_removes_local_space_data_survives_cold_restart_and_disconnects_gossip()
{
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_750_000_000_000));
    let alice_store = InMemoryRawStore::new();
    let bob_store = InMemoryRawStore::new();
    let alice = boot_test_node(&hub, 10, 110, 10, alice_store.clone(), Arc::clone(&env)).await;
    let bob = boot_test_node(&hub, 20, 120, 20, bob_store.clone(), Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob]).await;

    // Create a collaborative space owned by Alice with Bob as Editor (non-admin member).
    let space_id = AccessDomainId::from_bytes([0x77; 32]);
    let space = alice
        .os
        .create_space(
            space_id,
            "Ejectable Space",
            "/space",
            BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
            [7; 32],
        )
        .await
        .expect("create space");
    share_domain_bootstrap(&alice, &[&bob], space_id, space.data_dir, "/space").await;

    let ns_alice = alice.os.namespace();
    ns_alice
        .write(
            &VfsPath::parse("/space/notes.txt").expect("path"),
            b"shared space document",
        )
        .await
        .expect("alice write file");

    // Sync Bob so Bob holds the space data locally.
    bob.fabric
        .sync_with_peer(alice.endpoint, space_id)
        .await
        .expect("bob sync");
    assert!(
        bob.fabric
            .list_domains()
            .await
            .expect("list")
            .contains(&space_id)
    );
    assert_eq!(
        bob.os
            .namespace()
            .read(&VfsPath::parse("/space/notes.txt").expect("path"))
            .await
            .expect("bob reads file before removal"),
        b"shared space document"
    );

    // Record Alice's control chain length before Bob removes the space locally.
    let alice_controls_before = alice
        .local
        .domain_state(space_id)
        .expect("state")
        .expect("exists")
        .control_records_topo()
        .len();

    // Non-admin Bob locally removes/forgets the space without rotating keys or touching peers.
    bob.fabric
        .forget_domain_tree(space_id)
        .await
        .expect("bob forget_domain_tree");

    assert!(
        !bob.fabric
            .list_domains()
            .await
            .expect("list after")
            .contains(&space_id),
        "forgotten space must disappear from local domain list"
    );
    assert!(
        bob.local
            .domain_state(space_id)
            .expect("domain_state")
            .is_none(),
        "local kernel must evict forgotten domain state"
    );

    // Alice's space control chain and key phase are completely unaffected.
    let alice_controls_after = alice
        .local
        .domain_state(space_id)
        .expect("state after")
        .expect("exists after")
        .control_records_topo()
        .len();
    assert_eq!(
        alice_controls_before, alice_controls_after,
        "local space removal must not emit control records or rotate keys"
    );

    // Alice writes a new file after Bob disconnected; Bob must not receive or re-admit it.
    ns_alice
        .write(
            &VfsPath::parse("/space/after_eject.txt").expect("path"),
            b"post-removal message",
        )
        .await
        .expect("alice write post-removal");
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert!(
        !bob.fabric
            .list_domains()
            .await
            .expect("list post-msg")
            .contains(&space_id),
        "disconnected client must not re-join or receive updates for removed space"
    );

    // Cold restart Bob from the same persisted raw store: WAL replay keeps the space removed.
    drop(bob);
    let bob_restarted = boot_test_node(&hub, 20, 120, 20, bob_store, Arc::clone(&env)).await;
    assert!(
        !bob_restarted
            .fabric
            .list_domains()
            .await
            .expect("list after cold restart")
            .contains(&space_id),
        "forgotten space must remain absent after cold restart WAL replay"
    );
}
