//! Wave 4B security & correctness regression tests for L0-L2 Kernel & Substrate hardening.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::RawStorePort;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy,
    CanonicalSet, DagPolicy, DeviceIdentity, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainVisibility, EndpointId, GrantAudience, HistorySealV1, InvitationId,
    JoinGrantSpec, KernelError, LocalNode, NodeError, ObjectFlags, ObjectGenesisV1, ObjectNonce,
    PhaseSecret, RecordBodyV1, RecordContextV1, RecordPayloadV1, RecordPlaintextV1, RetentionRef,
    Role, SignedRecordV1, StorageEpoch, TakeoverProof, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WriteGrantId, WriteGrantSpec, WritePolicy, derive_history_seal_root,
    derive_phase_secret_commit,
};
use peer_fabric::{DomainGenesisSpec, FabricFacade, FabricNode, PeerCaps, StorageClass};

async fn boot_pair(
    hub: &InMemoryNetHub,
    env: &Arc<DeterministicEnv>,
    user_seed: [u8; 32],
    dev_seed: [u8; 32],
    ep_seed: [u8; 32],
    key_seed: [u8; 32],
) -> (
    UserIdentity,
    DeviceIdentity,
    EndpointId,
    Arc<LocalNode>,
    Arc<FabricNode>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let user = UserIdentity::from_seed(user_seed);
    let dev = DeviceIdentity::from_seed(user.user_id, dev_seed);
    let ep = EndpointId::from_bytes(ep_seed);
    let local = LocalNode::boot_from_store(
        dev.clone(),
        hub.register_endpoint(ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed(key_seed)),
        Arc::clone(env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local");
    let uc = UserControlRecordV1::sign(
        &user,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id,
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth self");
    let fab = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps {
            storage_class: StorageClass::Durable,
            max_frame_bytes: 256 * 1024,
            protocol_flags: 1,
        },
    )
    .await
    .expect("boot fabric");
    let tasks = fab.spawn_handlers();
    (user, dev, ep, local, fab, tasks)
}

#[tokio::test]
async fn blob_index_key_works_with_include_history_false_and_non_rotation_ops() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4001, 1_700_000_000_000));

    let (alice_u, _alice_d, _alice_ep, alice_local, alice_fab, alice_t) =
        boot_pair(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, _bob_d, bob_ep, bob_local, bob_fab, bob_t) =
        boot_pair(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;

    let domain = AccessDomainId::from_bytes([0xA1; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: vec![(alice_u.user_id, Role::Owner)],
        })
        .await
        .expect("create domain");

    // Pre-join blob written by Alice under genesis phase P0
    let s0 = alice_fab
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .await
        .expect("s0");
    alice_fab
        .write_blob_chunk(s0, Bytes::from_static(b"secret-before-bob-joined"))
        .await
        .expect("w0");
    let blob_p0 = alice_fab.commit_blob_write(s0).await.expect("c0");

    // Invite Bob with include_history = false (rotates to phase P1)
    let (_gid, bundle) = alice_fab
        .create_invitation(
            domain,
            None,
            Role::Editor,
            GrantAudience::Targeted(bob_u.user_id),
            None,
            None,
        )
        .await
        .expect("invite bob");
    bob_fab.claim_invitation(bundle).await.expect("claim bob");
    alice_fab.add_peer(bob_ep);

    // Non-rotation op (SetDomainMeta) advances head to P1_meta while sharing P1's secret
    alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::SetDomainMeta {
                label: Some("Post-Join Meta".into()),
                app_tag: None,
            },
        )
        .await
        .expect("set meta");

    // Alice writes a post-join blob; Bob MUST read it even without P0 genesis secret!
    let payload_alice = b"hello-bob-post-join-blob-content";
    let s1 = alice_fab
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .await
        .expect("s1");
    alice_fab
        .write_blob_chunk(s1, Bytes::from_static(payload_alice))
        .await
        .expect("w1");
    let blob_p1 = alice_fab.commit_blob_write(s1).await.expect("c1");
    let obj_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file").expect("type"),
        dag_policy: DagPolicy::Mergeable {
            max_parents_per_record: 16,
        },
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: alice_u.user_id,
        creation_nonce: [7; 32],
        initial_content_root: Some(RecordPayloadV1::External(blob_p1.clone()).content_root()),
    };
    alice_fab
        .create_object(
            domain,
            obj_spec,
            Some(RecordPayloadV1::External(blob_p1.clone())),
            CanonicalSet::new(vec![RetentionRef::Blob(blob_p1.clone())]),
        )
        .await
        .expect("create obj");

    bob_fab
        .sync_with_peer(alice_local.raw_net().local_endpoint_id(), domain)
        .await
        .expect("bob sync");
    let read_by_bob = bob_fab
        .read_blob_range(&blob_p1, 0, payload_alice.len() as u64)
        .await
        .expect("bob reads post-join blob without genesis secret");
    assert_eq!(read_by_bob.as_slice(), payload_alice);

    // Bob writes a blob; Alice MUST read it cleanly too!
    let payload_bob = b"bob-writes-back-without-genesis-key";
    let sb = bob_fab
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .await
        .expect("sb");
    bob_fab
        .write_blob_chunk(sb, Bytes::from_static(payload_bob))
        .await
        .expect("wb");
    let blob_bob = bob_fab.commit_blob_write(sb).await.expect("cb");
    let obj_bob = ObjectGenesisV1 {
        type_id: TypeId::new("core.file").expect("type"),
        dag_policy: DagPolicy::Mergeable {
            max_parents_per_record: 16,
        },
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: bob_u.user_id,
        creation_nonce: [8; 32],
        initial_content_root: Some(RecordPayloadV1::External(blob_bob.clone()).content_root()),
    };
    bob_fab
        .create_object(
            domain,
            obj_bob,
            Some(RecordPayloadV1::External(blob_bob.clone())),
            CanonicalSet::new(vec![RetentionRef::Blob(blob_bob.clone())]),
        )
        .await
        .expect("bob obj");
    alice_fab
        .sync_with_peer(bob_ep, domain)
        .await
        .expect("alice sync");
    let read_by_alice = alice_fab
        .read_blob_range(&blob_bob, 0, payload_bob.len() as u64)
        .await
        .expect("alice reads bob's blob");
    assert_eq!(read_by_alice.as_slice(), payload_bob);

    // Bob MUST NOT be able to decrypt Alice's pre-join P0 blob (missing P0 phase secret)
    assert!(bob_local.read_blob_range(&blob_p0, 0, 24).await.is_err());

    for t in alice_t.into_iter().chain(bob_t) {
        t.abort();
    }
}

#[tokio::test]
async fn retire_device_preserves_historical_domain_control_replay_and_rejects_unknown_retire()
{
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4002, 1_700_000_000_000));

    let alice_u = UserIdentity::from_seed([0x21; 32]);
    let dev1 = DeviceIdentity::from_seed(alice_u.user_id, [0x22; 32]);
    let dev2 = DeviceIdentity::from_seed(alice_u.user_id, [0x23; 32]);
    let bogus_dev = DeviceIdentity::from_seed(alice_u.user_id, [0x24; 32]);

    let uc0 = UserControlRecordV1::sign(
        &alice_u,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev1.device_id,
            hpke_pubkey: dev1.hpke_public_key(),
        },
    );
    let uc1 = UserControlRecordV1::sign(
        &alice_u,
        1,
        UserControlOp::AuthorizeDevice {
            device: dev2.device_id,
            hpke_pubkey: dev2.hpke_public_key(),
        },
    );
    let uc_bogus_retire = UserControlRecordV1::sign(
        &alice_u,
        2,
        UserControlOp::RetireDevice {
            device: bogus_dev.device_id,
        },
    );
    let uc2_retire_dev1 = UserControlRecordV1::sign(
        &alice_u,
        2,
        UserControlOp::RetireDevice {
            device: dev1.device_id,
        },
    );

    let dom = AccessDomainId::from_bytes([0xB2; 32]);
    let dc0 = DomainControlRecordV1::sign(
        dom,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: None,
                parent_control_anchor: None,
                founder: alice_u.user_id,
            },
            initial_members: vec![(alice_u.user_id, Role::Owner)],
        },
        &dev1,
    );
    let dc1 = DomainControlRecordV1::sign(
        dom,
        Some(dc0.control_id()),
        1,
        0,
        None,
        DomainControlOp::SetDomainMeta {
            label: Some("Created on Dev1".into()),
            app_tag: None,
        },
        &dev1,
    );

    // Fresh replica receives full UserControl chain (including RetireDevice(dev1)) FIRST!
    let node = LocalNode::boot_from_store(
        dev2.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xD2; 32])),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0xD2; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot node");
    node.apply_user_control(uc0).await.expect("uc0");
    node.apply_user_control(uc1).await.expect("uc1");
    // Retiring a never-authorized device MUST be rejected (cannot poison ever_authorized_devices)!
    assert!(matches!(
        node.apply_user_control(uc_bogus_retire).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));
    node.apply_user_control(uc2_retire_dev1).await.expect("uc2");

    // Replaying historical DomainControl records signed by now-retired dev1 MUST succeed!
    node.apply_domain_control(dc0).await.expect("replay dc0");
    node.apply_domain_control(dc1).await.expect("replay dc1");
}

#[tokio::test]
async fn takeover_full_fold_convergence_and_frozen_chunked_seal() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4003, 1_700_000_000_000));

    let u_parent = UserIdentity::from_seed([0x31; 32]);
    let d_parent = DeviceIdentity::from_seed(u_parent.user_id, [0x41; 32]);
    let u_owner = UserIdentity::from_seed([0x32; 32]);
    let d_owner = DeviceIdentity::from_seed(u_owner.user_id, [0x42; 32]);
    let u_succ = UserIdentity::from_seed([0x33; 32]);
    let d_succ = DeviceIdentity::from_seed(u_succ.user_id, [0x43; 32]);
    let u_arb = UserIdentity::from_seed([0x34; 32]);
    let d_arb = DeviceIdentity::from_seed(u_arb.user_id, [0x44; 32]);

    let ucs = vec![
        UserControlRecordV1::sign(
            &u_parent,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_parent.device_id,
                hpke_pubkey: d_parent.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &u_owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_owner.device_id,
                hpke_pubkey: d_owner.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &u_succ,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_succ.device_id,
                hpke_pubkey: d_succ.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &u_arb,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_arb.device_id,
                hpke_pubkey: d_arb.hpke_public_key(),
            },
        ),
    ];

    let p_dom = AccessDomainId::from_bytes([0xC1; 32]);
    let c_dom = AccessDomainId::from_bytes([0xC2; 32]);

    let p0 = DomainControlRecordV1::sign(
        p_dom,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: p_dom,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: None,
                parent_control_anchor: None,
                founder: u_parent.user_id,
            },
            initial_members: vec![
                (u_parent.user_id, Role::Owner),
                (u_owner.user_id, Role::Editor),
                (u_succ.user_id, Role::Editor),
                (u_arb.user_id, Role::Editor),
            ],
        },
        &d_parent,
    );
    let p0_id = p0.control_id();
    let c0 = DomainControlRecordV1::sign(
        c_dom,
        None,
        0,
        0,
        Some(p0_id),
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: c_dom,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: Some(p_dom),
                parent_control_anchor: Some(p0_id),
                founder: u_owner.user_id,
            },
            initial_members: vec![
                (u_owner.user_id, Role::Owner),
                (u_succ.user_id, Role::Editor),
                (u_arb.user_id, Role::Editor),
            ],
        },
        &d_owner,
    );
    let c0_id = c0.control_id();
    let c1 = DomainControlRecordV1::sign(
        c_dom,
        Some(c0_id),
        1,
        0,
        Some(p0_id),
        DomainControlOp::SetDesignatedSuccessor {
            successor: Some(d_succ.device_ref()),
        },
        &d_owner,
    );
    let c1_id = c1.control_id();

    let p1 = DomainControlRecordV1::sign(
        p_dom,
        Some(p0_id),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: u_owner.user_id,
            seal_prev_phase: true,
            sealed_records: CanonicalSet::default(),
        },
        &d_parent,
    );
    let p2 = DomainControlRecordV1::sign(
        p_dom,
        Some(p1.control_id()),
        2,
        0,
        None,
        DomainControlOp::AuthorizeChildTakeover {
            child_domain: c_dom,
            target_owner_epoch: 1,
            base_control: c1_id,
            successor: d_arb.device_ref(),
        },
        &d_parent,
    );
    let p2_id = p2.control_id();

    // DesignatedSuccessor claims epoch 1 and appends a label mutation in epoch 1
    let take_succ = DomainControlRecordV1::sign_with_seal(
        c_dom,
        Some(c1_id),
        2,
        1,
        Some(p2_id),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::DesignatedSuccessor,
            sealed_records: CanonicalSet::default(),
        },
        Some(HistorySealV1::Inline(CanonicalSet::default())),
        &d_succ,
    );
    let succ_meta = DomainControlRecordV1::sign(
        c_dom,
        Some(take_succ.control_id()),
        3,
        1,
        Some(p2_id),
        DomainControlOp::SetDomainMeta {
            label: Some("Orphaned Successor Label".into()),
            app_tag: None,
        },
        &d_succ,
    );
    let take_arb = DomainControlRecordV1::sign_with_seal(
        c_dom,
        Some(c1_id),
        2,
        1,
        Some(p2_id),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::ParentArbitration {
                parent_grant_control: p2_id,
            },
            sealed_records: CanonicalSet::default(),
        },
        Some(HistorySealV1::Inline(CanonicalSet::default())),
        &d_arb,
    );

    // Node A sees ParentArbitration directly; Node B sees DesignatedSuccessor + succ_meta, then ParentArbitration.
    let node_a = LocalNode::boot_from_store(
        d_arb.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xE1; 32])),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0xE1; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("node_a");
    let node_b = LocalNode::boot_from_store(
        d_arb.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xE2; 32])),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0xE2; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("node_b");
    for uc in &ucs {
        node_a.apply_user_control(uc.clone()).await.expect("a uc");
        node_b.apply_user_control(uc.clone()).await.expect("b uc");
    }
    for dc in [&p0, &c0, &c1, &p1, &p2] {
        node_a.apply_domain_control(dc.clone()).await.expect("a dc");
        node_b.apply_domain_control(dc.clone()).await.expect("b dc");
    }
    node_a
        .apply_domain_control(take_arb.clone())
        .await
        .expect("a arb");
    node_b
        .apply_domain_control(take_succ)
        .await
        .expect("b succ");
    node_b
        .apply_domain_control(succ_meta)
        .await
        .expect("b meta");
    node_b.apply_domain_control(take_arb).await.expect("b arb");

    let sa = node_a.domain_state(c_dom).expect("sa").expect("sa");
    let sb = node_b.domain_state(c_dom).expect("sb").expect("sb");
    assert_eq!(sa.current_owner, u_arb.user_id);
    assert_eq!(sb.current_owner, u_arb.user_id);
    assert_eq!(
        sa.label, None,
        "orphaned successor label must be rolled back"
    );
    assert_eq!(
        sb.label, None,
        "orphaned successor label must be rolled back"
    );
    assert_eq!(sa.members, sb.members);
    assert_eq!(sa.head, sb.head);

    // P1-6: Frozen child domain allows authorized takeover successor to stage SealHistoryChunk!
    let node_c = LocalNode::boot_from_store(
        d_succ.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xE3; 32])),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0xE3; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("node_c");
    for uc in &ucs {
        node_c.apply_user_control(uc.clone()).await.expect("c uc");
    }
    for dc in [&p0, &c0, &c1, &p1] {
        node_c.apply_domain_control(dc.clone()).await.expect("c dc");
    }
    let chunk_recs: Vec<node_substrate::RecordId> = Vec::new();
    let seal_root = derive_history_seal_root(&[chunk_recs]);
    let seal_chunk = DomainControlRecordV1::sign(
        c_dom,
        Some(c1_id),
        2,
        0,
        Some(p0_id),
        DomainControlOp::SealHistoryChunk {
            seal_root,
            chunk_index: 0,
            total_chunks: 1,
            records: CanonicalSet::default(),
        },
        &d_succ,
    );
    let chunk_cid = node_c
        .apply_domain_control(seal_chunk)
        .await
        .expect("designated successor must be allowed to stage SealHistoryChunk on frozen child");
    let chunked_takeover = DomainControlRecordV1::sign_with_seal(
        c_dom,
        Some(chunk_cid),
        3,
        1,
        Some(p1.control_id()),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::DesignatedSuccessor,
            sealed_records: CanonicalSet::default(),
        },
        Some(HistorySealV1::Chunked {
            seal_root,
            total_chunks: 1,
        }),
        &d_succ,
    );
    node_c
        .apply_domain_control(chunked_takeover)
        .await
        .expect("chunked takeover on frozen child must succeed");
}

#[tokio::test]
async fn locked_node_blocks_reinit_adopt_and_gc_and_commit_binds_phase_secret() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4004, 1_700_000_000_000));
    let user = UserIdentity::from_seed([0x51; 32]);
    let store = Arc::new(InMemoryRawStore::new());
    let key = Arc::new(InMemoryKey::from_seed([0x53; 32]));
    let node = LocalNode::open_store(
        hub.register_endpoint(EndpointId::from_bytes([0x54; 32])),
        Arc::clone(&store) as Arc<dyn RawStorePort>,
        key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("open_store");
    let dev = node
        .initialize_identity(&user, [0x52; 32])
        .await
        .expect("init identity");
    let uc0 = node
        .user_control_records(user.user_id)
        .expect("ucs")
        .into_iter()
        .next()
        .expect("uc0");

    // P0-6 L1: phase_secret_commit cryptographically binds PhaseSecret to DomainControlRecordV1!
    let dom = AccessDomainId::from_bytes([0x55; 32]);
    let good_sec = PhaseSecret::from_bytes([0x77; 32]);
    let wrong_sec = PhaseSecret::from_bytes([0x88; 32]);
    let commit = derive_phase_secret_commit(dom, &good_sec);
    let dc0 = DomainControlRecordV1::sign_with_seal_and_commit(
        dom,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: None,
                parent_control_anchor: None,
                founder: user.user_id,
            },
            initial_members: vec![(user.user_id, Role::Owner)],
        },
        None,
        Some(commit),
        &dev,
    );
    let c0 = node.apply_domain_control(dc0).await.expect("dc0");

    // Wrong phase_secret MUST fail with Unauthorized!
    assert!(matches!(
        node.register_phase_secret(dom, c0, wrong_sec).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));
    // Nonexistent phase control ID MUST fail with InvalidControlChain!
    assert!(matches!(
        node.register_phase_secret(
            dom,
            node_substrate::DomainControlId::from_bytes([0xEE; 32]),
            good_sec.clone()
        )
        .await,
        Err(NodeError::Kernel(KernelError::InvalidControlChain))
    ));
    node.register_phase_secret(dom, c0, good_sec)
        .await
        .expect("matching phase_secret succeeds");

    // Lock the initialized node -> initialize_identity, adopt_device_identity, and GC MUST fail closed!
    node.lock().await.expect("lock");
    assert!(node.initialize_identity(&user, [0x52; 32]).await.is_err());
    assert!(
        node.adopt_device_identity(user.user_id, [0x52; 32], vec![uc0], Vec::new())
            .await
            .is_err()
    );
    assert!(matches!(
        node.step_conservative_gc(16).await,
        Err(NodeError::Locked)
    ));
    assert!(node.delete_sealed_local_kv(b"any").await.is_err());

    // Unlock restores sealed secrets & state cleanly
    node.unlock().await.expect("unlock");
    assert!(node.domain_phase_secret(dom, c0).expect("get").is_some());
}

#[tokio::test]
async fn pending_dep_pruning_write_grant_snapshot_and_role_guards() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4005, 1_700_000_000_000));
    let owner_u = UserIdentity::from_seed([0x61; 32]);
    let owner_d = DeviceIdentity::from_seed(owner_u.user_id, [0x62; 32]);
    let mgr_u = UserIdentity::from_seed([0x63; 32]);
    let mgr_d = DeviceIdentity::from_seed(mgr_u.user_id, [0x64; 32]);
    let viewer_u = UserIdentity::from_seed([0x65; 32]);
    let viewer_d = DeviceIdentity::from_seed(viewer_u.user_id, [0x66; 32]);
    let outsider_u = UserIdentity::from_seed([0x67; 32]);
    let outsider_d = DeviceIdentity::from_seed(outsider_u.user_id, [0x68; 32]);

    let node = LocalNode::boot_from_store(
        owner_d.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0x69; 32])),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0x6A; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot");

    for (u, d) in [
        (&owner_u, &owner_d),
        (&mgr_u, &mgr_d),
        (&viewer_u, &viewer_d),
        (&outsider_u, &outsider_d),
    ] {
        let uc = UserControlRecordV1::sign(
            u,
            0,
            UserControlOp::AuthorizeDevice {
                device: d.device_id,
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        node.apply_user_control(uc).await.expect("uc");
    }

    let dom = AccessDomainId::from_bytes([0x6B; 32]);
    let dc0 = DomainControlRecordV1::sign(
        dom,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: None,
                parent_control_anchor: None,
                founder: owner_u.user_id,
            },
            initial_members: vec![
                (owner_u.user_id, Role::Owner),
                (mgr_u.user_id, Role::Manager),
                (viewer_u.user_id, Role::Viewer),
            ],
        },
        &owner_d,
    );
    let c0 = node.apply_domain_control(dc0).await.expect("dc0");
    let sec0 = PhaseSecret::from_bytes([0x6C; 32]);
    node.register_phase_secret(dom, c0, sec0.clone())
        .await
        .expect("sec0");

    // P1-5: Owner cannot self-downgrade via SetMemberRole!
    let self_downgrade = DomainControlRecordV1::sign(
        dom,
        Some(c0),
        1,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: owner_u.user_id,
            role: Role::Manager,
        },
        &owner_d,
    );
    assert!(matches!(
        node.apply_domain_control(self_downgrade).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // P1-4: Manager cannot mint a Manager-level JoinGrant!
    let mgr_grant_id = InvitationId::from_bytes([0x6D; 32]);
    let mgr_escalate = DomainControlRecordV1::sign(
        dom,
        Some(c0),
        1,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: JoinGrantSpec {
                grant_id: mgr_grant_id,
                issuer: mgr_d.device_ref(),
                role: Role::Manager,
                audience: GrantAudience::Open { max_uses: Some(1) },
                include_history: false,
                expires_at_unix_secs: None,
            },
        },
        &mgr_d,
    );
    assert!(matches!(
        node.apply_domain_control(mgr_escalate).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // P1-4: Manager minting Viewer grant cannot demote another Manager via AdmitByGrant!
    let viewer_grant_id = InvitationId::from_bytes([0x6E; 32]);
    let issue_viewer = DomainControlRecordV1::sign(
        dom,
        Some(c0),
        1,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: JoinGrantSpec {
                grant_id: viewer_grant_id,
                issuer: mgr_d.device_ref(),
                role: Role::Viewer,
                audience: GrantAudience::Open { max_uses: None },
                include_history: false,
                expires_at_unix_secs: None,
            },
        },
        &mgr_d,
    );
    let c1 = node.apply_domain_control(issue_viewer).await.expect("c1");
    let demote_mgr = DomainControlRecordV1::sign(
        dom,
        Some(c1),
        2,
        0,
        None,
        DomainControlOp::AdmitByGrant {
            grant_id: viewer_grant_id,
            user: mgr_u.user_id,
        },
        &mgr_d,
    );
    assert!(matches!(
        node.apply_domain_control(demote_mgr).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // P1-2: Outsider submitting bogus policy_phase MUST NOT poison PendingDependency / block GC!
    let fake_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file").expect("type"),
        dag_policy: DagPolicy::Mergeable {
            max_parents_per_record: 16,
        },
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: outsider_u.user_id,
        creation_nonce: [0x6F; 32],
        initial_content_root: None,
    };
    let fake_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: fake_spec.derive_object_id(dom),
            parents: CanonicalSet::default(),
            policy_phase: node_substrate::DomainControlId::from_bytes([0xFA; 32]),
            author: outsider_d.device_ref(),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch(0),
            subkey: None,
            content_root: node_substrate::derive_content_hash(&[]),
            body: RecordBodyV1::Genesis {
                spec: fake_spec,
                initial_payload: None,
            },
            retained_refs: CanonicalSet::default(),
        },
        &sec0,
        ObjectNonce::from_bytes([0x81; 24]),
        &outsider_d,
    )
    .expect("seal fake");
    let _ = node
        .admit_record_with_fabric_ops(fake_rec, AdmissionOrigin::Remote, Vec::new())
        .await
        .expect("admit fake");
    // GC MUST NOT be aborted by non-member fake PendingDependency!
    let gc_out = node.step_conservative_gc(32).await.expect("gc runs");
    assert!(
        !matches!(
            gc_out,
            node_substrate::GcStepOutcome::ConservativeAbortPendingDeps
        ),
        "non-member bogus policy_phase must not paralyze GC"
    );

    // P1-3: WriteGrant granted at c2, used for R1 at c2, then revoked at c3 sealing {R0, R1};
    // replaying R1 AFTER c3 MUST still admit R1!
    let obj_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file").expect("type"),
        dag_policy: DagPolicy::Mergeable {
            max_parents_per_record: 16,
        },
        write_policy: WritePolicy::Direct(BaseWritePolicy::AuthorOnly),
        flags: ObjectFlags::NONE,
        creator_user: owner_u.user_id,
        creation_nonce: [0x71; 32],
        initial_content_root: None,
    };
    let oid = obj_spec.derive_object_id(dom);
    let wg_id = WriteGrantId::from_bytes([0x72; 32]);
    let dc2 = DomainControlRecordV1::sign(
        dom,
        Some(c1),
        2,
        0,
        None,
        DomainControlOp::IssueWriteGrant {
            grant: WriteGrantSpec {
                grant_id: wg_id,
                object: oid,
                grantee: viewer_u.user_id,
            },
        },
        &owner_d,
    );
    let c2 = node.apply_domain_control(dc2).await.expect("c2");
    node.register_phase_secret(dom, c2, sec0.clone())
        .await
        .expect("sec2");

    let r0 = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: oid,
            parents: CanonicalSet::default(),
            policy_phase: c2,
            author: owner_d.device_ref(),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch(0),
            subkey: None,
            content_root: node_substrate::derive_content_hash(&[]),
            body: RecordBodyV1::Genesis {
                spec: obj_spec,
                initial_payload: None,
            },
            retained_refs: CanonicalSet::default(),
        },
        &sec0,
        ObjectNonce::from_bytes([0x82; 24]),
        &owner_d,
    )
    .expect("r0");
    let payload1 = RecordPayloadV1::Inline(b"delegated-write-before-revoke".to_vec());
    let r1 = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: oid,
            parents: CanonicalSet::new(vec![r0.record_id()]),
            policy_phase: c2,
            author: viewer_d.device_ref(),
            write_grant: Some(wg_id),
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch(0),
            subkey: None,
            content_root: payload1.content_root(),
            body: RecordBodyV1::Append { payload: payload1 },
            retained_refs: CanonicalSet::default(),
        },
        &sec0,
        ObjectNonce::from_bytes([0x83; 24]),
        &viewer_d,
    )
    .expect("r1");

    // Revoke WriteGrant at c3 while sealing {r0, r1} BEFORE r1 is even admitted!
    let dc3 = DomainControlRecordV1::sign_with_seal(
        dom,
        Some(c2),
        3,
        0,
        None,
        DomainControlOp::RevokeWriteGrant { grant_id: wg_id },
        Some(HistorySealV1::Inline(CanonicalSet::new(vec![
            r0.record_id(),
            r1.record_id(),
        ]))),
        &owner_d,
    );
    node.apply_domain_control(dc3).await.expect("c3");

    assert!(matches!(
        node.admit_record_with_fabric_ops(r0, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("admit r0"),
        AcceptOutcome::Admitted { .. }
    ));
    assert!(matches!(
        node.admit_record_with_fabric_ops(r1, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("admit r1 after grant revoked"),
        AcceptOutcome::Admitted { .. }
    ));
}
