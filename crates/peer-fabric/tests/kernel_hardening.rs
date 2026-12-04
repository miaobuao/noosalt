//! Security & correctness regression tests for L0-L2 Kernel & Substrate hardening.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::RawStorePort;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy,
    BoundedCanonicalSet, DagPolicy, DeviceIdentity, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainTopology, EndpointId, GrantAudience, GrantableRole, HistorySealV1,
    InlinePayload, InvitationId, JoinGrantSpec, KernelError, LocalNode, NodeError, ObjectFlags,
    ObjectGenesisV1, ObjectNonce, PhaseSecret, RecordContextV1, RecordPayloadV1, RecordPlaintextV1,
    RetentionRef, SealChunkCoord, SealChunkCount, SignedRecordV1, TypeId, UserControlOp,
    UserControlRecordV1, UserIdentity, WritePolicy, derive_history_seal_root,
    derive_parents_digest, derive_phase_secret_commit, seal_sharded_key_distribution,
};

#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors DomainControlRecordV1::sign_with_seal_commit_and_key_dist"
)]
fn sign_rotating_control(
    domain: AccessDomainId,
    parents: BoundedCanonicalSet<
        node_substrate::DomainControlId,
        { node_substrate::MAX_DOMAIN_CONTROL_PARENTS },
    >,
    depth: u64,
    owner_epoch: u64,
    parent_control_anchor: Option<node_substrate::DomainControlId>,
    op: DomainControlOp,
    history_seal: Option<HistorySealV1>,
    secret: &PhaseSecret,
    recipients: &[&DeviceIdentity],
    signer: &DeviceIdentity,
    eph_tag: u8,
) -> DomainControlRecordV1 {
    let commit = derive_phase_secret_commit(domain, secret);
    let recip_pairs: Vec<_> = recipients
        .iter()
        .map(|d| (d.device_ref(), d.hpke_public_key()))
        .collect();
    let owner = match op {
        DomainControlOp::TransferOwnership { new_owner }
            if recipients.iter().any(|d| d.user_id() == new_owner) =>
        {
            new_owner
        }
        DomainControlOp::AdvanceParentAnchor
            if recipients.iter().any(|d| d.user_id() == signer.user_id()) =>
        {
            signer.user_id()
        }
        _ => recipients[0].user_id(),
    };
    let sealed = seal_sharded_key_distribution(
        domain,
        owner,
        derive_parents_digest(parents.as_slice()),
        owner_epoch,
        secret,
        commit,
        &recip_pairs,
        || [eph_tag; 32],
    )
    .expect("seal test key dist");
    DomainControlRecordV1::sign_rotation(
        domain,
        parents,
        depth,
        owner_epoch,
        parent_control_anchor,
        op,
        history_seal,
        commit,
        sealed.payload,
        signer,
    )
}
use peer_fabric::{
    DomainGenesisSpec, FabricCeremonies, FabricDataPlane, FabricNode, PeerCaps, ProtocolFlags,
    StorageClass,
};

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
    let dev = DeviceIdentity::from_seed(user.user_id(), dev_seed);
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
    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth self");
    let fab = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fab.spawn_handlers();
    (user, dev, ep, local, fab, tasks)
}

#[tokio::test]
async fn blob_reads_work_across_phase_rotations_and_non_rotation_ops() {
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
            parent_domain: None,
            initial_members: BTreeMap::new(),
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

    // Invite Bob (delivers all non-preempted domain phase secrets)
    let (_gid, bundle) = alice_fab
        .create_invitation(
            domain,
            None,
            GrantableRole::Editor,
            GrantAudience::Targeted(bob_u.user_id()),
            None,
            None,
        )
        .await
        .expect("invite bob");
    bob_fab.claim_invitation(bundle).await.expect("claim bob");
    alice_fab.add_peer(bob_ep);

    // Non-rotation op (SetDomainMeta) advances head while sharing the active phase secret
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

    // Alice writes a post-join blob; Bob reads it after syncing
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
        dag_policy: DagPolicy::mergeable(16).expect("cap"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: alice_u.user_id(),
        creation_nonce: [7; 32],
        initial_content_root: Some(RecordPayloadV1::External(blob_p1.clone()).content_root()),
    };
    alice_fab
        .create_object(
            domain,
            obj_spec,
            Some(RecordPayloadV1::External(blob_p1.clone())),
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(blob_p1.clone())]).expect("refs"),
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
        .expect("bob reads post-join blob");
    assert_eq!(read_by_bob.as_slice(), payload_alice);

    // Bob writes a blob; Alice MUST read it cleanly too!
    let payload_bob = b"bob-writes-back-post-join-blob";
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
        dag_policy: DagPolicy::mergeable(16).expect("cap"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: bob_u.user_id(),
        creation_nonce: [8; 32],
        initial_content_root: Some(RecordPayloadV1::External(blob_bob.clone()).content_root()),
    };
    bob_fab
        .create_object(
            domain,
            obj_bob,
            Some(RecordPayloadV1::External(blob_bob.clone())),
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(blob_bob.clone())]).expect("refs"),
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

    // Unattached P0 blob chunk is not present locally on Bob (MissingBlobChunk).
    assert!(bob_local.read_blob_range(&blob_p0, 0, 24).await.is_err());

    for t in alice_t.into_iter().chain(bob_t) {
        t.abort();
    }
}

#[tokio::test]
async fn retire_device_preserves_historical_domain_control_replay_and_rejects_unknown_retire() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4002, 1_700_000_000_000));

    let alice_u = UserIdentity::from_seed([0x21; 32]);
    let dev1 = DeviceIdentity::from_seed(alice_u.user_id(), [0x22; 32]);
    let dev2 = DeviceIdentity::from_seed(alice_u.user_id(), [0x23; 32]);
    let bogus_dev = DeviceIdentity::from_seed(alice_u.user_id(), [0x24; 32]);

    let uc0 = UserControlRecordV1::sign_genesis(
        &alice_u,
        UserControlOp::AuthorizeDevice {
            device: dev1.device_id(),
            hpke_pubkey: dev1.hpke_public_key(),
        },
    );
    let uc1 = UserControlRecordV1::sign_next(
        &alice_u,
        &uc0,
        UserControlOp::AuthorizeDevice {
            device: dev2.device_id(),
            hpke_pubkey: dev2.hpke_public_key(),
        },
    );
    let uc_bogus_retire = UserControlRecordV1::sign_next(
        &alice_u,
        &uc1,
        UserControlOp::RetireDevice {
            device: bogus_dev.device_id(),
        },
    );
    let uc2_retire_dev1 = UserControlRecordV1::sign_next(
        &alice_u,
        &uc1,
        UserControlOp::RetireDevice {
            device: dev1.device_id(),
        },
    );

    let dom = AccessDomainId::from_bytes([0xB2; 32]);
    let dc0 = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: dom,
            topology: DomainTopology::Root,
            founder: alice_u.user_id(),
        },
        BTreeMap::new(),
        node_substrate::ContentHash::from_bytes([0xB3; 32]),
        None,
        &dev1,
    );
    let dc1 = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(dc0.control_id()).expect("s"),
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

    // Uncertified lone control records signed by a retired device MUST be rejected on live intake!
    assert!(matches!(
        node.apply_domain_control(dc0.clone()).await,
        Err(NodeError::Kernel(KernelError::DeviceRetired))
    ));
    // Once certified by a subsequent control record signed by an active device (`dev2`),
    // the hash-chained historical prefix `[dc0, dc1]` becomes replayable under certified batch sync!
    let dc2 = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(dc1.control_id()).expect("s"),
        2,
        0,
        None,
        DomainControlOp::SetDomainMeta {
            label: Some("Rotated on Active Dev2".into()),
            app_tag: None,
        },
        &dev2,
    );
    let batch = [dc0, dc1, dc2];
    let certified = node.certified_replay_prefix_ids(&batch).expect("certified");
    for dc in batch {
        let replay = certified.contains(&dc.control_id());
        node.apply_domain_control_with_fabric_ops_mode(dc, Vec::new(), replay)
            .await
            .expect("certified historical replay");
    }
}

#[tokio::test]
async fn strict_hierarchy_transfer_ownership_dag_merge_and_chunked_seal_converge() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4003, 1_700_000_000_000));

    let u_parent = UserIdentity::from_seed([0x31; 32]);
    let d_parent = DeviceIdentity::from_seed(u_parent.user_id(), [0x41; 32]);
    let u_mgr_a = UserIdentity::from_seed([0x32; 32]);
    let d_mgr_a = DeviceIdentity::from_seed(u_mgr_a.user_id(), [0x42; 32]);
    let u_mgr_b = UserIdentity::from_seed([0x33; 32]);
    let d_mgr_b = DeviceIdentity::from_seed(u_mgr_b.user_id(), [0x43; 32]);
    let u_member = UserIdentity::from_seed([0x34; 32]);
    let d_member = DeviceIdentity::from_seed(u_member.user_id(), [0x44; 32]);

    let ucs = vec![
        UserControlRecordV1::sign_genesis(
            &u_parent,
            UserControlOp::AuthorizeDevice {
                device: d_parent.device_id(),
                hpke_pubkey: d_parent.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign_genesis(
            &u_mgr_a,
            UserControlOp::AuthorizeDevice {
                device: d_mgr_a.device_id(),
                hpke_pubkey: d_mgr_a.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign_genesis(
            &u_mgr_b,
            UserControlOp::AuthorizeDevice {
                device: d_mgr_b.device_id(),
                hpke_pubkey: d_mgr_b.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign_genesis(
            &u_member,
            UserControlOp::AuthorizeDevice {
                device: d_member.device_id(),
                hpke_pubkey: d_member.hpke_public_key(),
            },
        ),
    ];

    let p_dom = AccessDomainId::from_bytes([0xC1; 32]);
    let c_dom = AccessDomainId::from_bytes([0xC2; 32]);

    let p0 = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: p_dom,
            topology: DomainTopology::Root,
            founder: u_parent.user_id(),
        },
        BTreeMap::from([
            (u_mgr_a.user_id(), GrantableRole::Manager),
            (u_mgr_b.user_id(), GrantableRole::Manager),
            (u_member.user_id(), GrantableRole::Editor),
        ]),
        node_substrate::ContentHash::from_bytes([0xC3; 32]),
        None,
        &d_parent,
    );
    let p0_id = p0.control_id();
    // Parent Owner creates ManagedChild with parent's current owner as sovereign owner.
    let c0 = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: c_dom,
            topology: DomainTopology::ManagedChild {
                parent_domain: p_dom,
                parent_control_anchor: p0_id,
            },
            founder: u_parent.user_id(),
        },
        BTreeMap::from([
            (u_mgr_a.user_id(), GrantableRole::Manager),
            (u_mgr_b.user_id(), GrantableRole::Manager),
            (u_member.user_id(), GrantableRole::Editor),
        ]),
        node_substrate::ContentHash::from_bytes([0xC4; 32]),
        None,
        &d_parent,
    );
    let c0_id = c0.control_id();

    // Two concurrent Managers act offline from c0, creating a 2-tip control DAG!
    let c1_a = DomainControlRecordV1::sign(
        c_dom,
        BoundedCanonicalSet::singleton(c0_id).expect("s"),
        1,
        0,
        Some(p0_id),
        DomainControlOp::SetDomainMeta {
            label: Some("Branch A".into()),
            app_tag: None,
        },
        &d_mgr_a,
    );
    let c1_b = sign_rotating_control(
        c_dom,
        BoundedCanonicalSet::singleton(c0_id).expect("s"),
        1,
        0,
        Some(p0_id),
        DomainControlOp::RemoveMember {
            user: u_member.user_id(),
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
        &PhaseSecret::from_bytes([0xB1; 32]),
        &[&d_parent, &d_mgr_a, &d_mgr_b],
        &d_mgr_b,
        0xB1,
    );
    let c1_a_id = c1_a.control_id();
    let c1_b_id = c1_b.control_id();

    // Owner stages a chunked HistorySeal and merges both concurrent tips with RotatePhase.
    let chunk_frontiers: Vec<node_substrate::ObjectFrontierTipV1> = Vec::new();
    let seal_root = derive_history_seal_root(&[chunk_frontiers]);
    let total_chunks = SealChunkCount::new(1).expect("nz");
    let coord = SealChunkCoord::new(0, total_chunks).expect("coord");
    let c_chunk = DomainControlRecordV1::sign(
        c_dom,
        BoundedCanonicalSet::singleton(c1_a_id).expect("s"),
        2,
        0,
        Some(p0_id),
        DomainControlOp::SealHistoryChunk {
            seal_root,
            coord,
            frontiers: BoundedCanonicalSet::default(),
        },
        &d_parent,
    );
    let c_chunk_id = c_chunk.control_id();
    let c_merge = sign_rotating_control(
        c_dom,
        BoundedCanonicalSet::try_new(vec![c_chunk_id, c1_b_id]).expect("merge parents"),
        3,
        0,
        Some(p0_id),
        DomainControlOp::RotatePhase,
        Some(HistorySealV1::Chunked {
            seal_root,
            total_chunks,
        }),
        &PhaseSecret::from_bytes([0xB2; 32]),
        &[&d_parent, &d_mgr_a, &d_mgr_b],
        &d_parent,
        0xB2,
    );

    // Parent Owner transfers Root Space ownership to u_mgr_a (owner_epoch = 1).
    let p1_transfer = sign_rotating_control(
        p_dom,
        BoundedCanonicalSet::singleton(p0_id).expect("s"),
        1,
        1,
        None,
        DomainControlOp::TransferOwnership {
            new_owner: u_mgr_a.user_id(),
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
        &PhaseSecret::from_bytes([0xB3; 32]),
        &[&d_parent, &d_mgr_a, &d_mgr_b, &d_member],
        &d_parent,
        0xB3,
    );
    let p1_id = p1_transfer.control_id();
    // Stale owner_epoch replay MUST fail!
    let p1_stale_epoch = DomainControlRecordV1::sign_with_seal(
        p_dom,
        BoundedCanonicalSet::singleton(p1_id).expect("s"),
        2,
        1,
        None,
        DomainControlOp::TransferOwnership {
            new_owner: u_mgr_b.user_id(),
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
        &d_mgr_a,
    );
    // New parent Owner advances child parent_control_anchor and immediately inherits child sovereignty!
    let c_advance = DomainControlRecordV1::sign(
        c_dom,
        BoundedCanonicalSet::singleton(c_merge.control_id()).expect("s"),
        4,
        1,
        Some(p1_id),
        DomainControlOp::AdvanceParentAnchor,
        &d_mgr_a,
    );

    let node_a = LocalNode::boot_from_store(
        d_mgr_a.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xE1; 32])),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0xE1; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("node_a");
    let node_b = LocalNode::boot_from_store(
        d_mgr_a.clone(),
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

    // Order A: branch A before branch B, child ops before parent TransferOwnership.
    for dc in [
        &p0,
        &c0,
        &c1_a,
        &c1_b,
        &c_chunk,
        &c_merge,
        &p1_transfer,
        &c_advance,
    ] {
        node_a.apply_domain_control(dc.clone()).await.expect("a dc");
    }
    assert!(
        node_a
            .apply_domain_control(p1_stale_epoch.clone())
            .await
            .is_err(),
        "stale owner_epoch TransferOwnership MUST fail"
    );

    // Order B: branch B before branch A, parent TransferOwnership arrives BEFORE child merge!
    for dc in [
        &p0,
        &c0,
        &p1_transfer,
        &c1_b,
        &c1_a,
        &c_chunk,
        &c_merge,
        &c_advance,
    ] {
        node_b.apply_domain_control(dc.clone()).await.expect("b dc");
    }
    assert!(node_b.apply_domain_control(p1_stale_epoch).await.is_err());

    let pa = node_a.domain_state(p_dom).expect("pa").expect("pa");
    let pb = node_b.domain_state(p_dom).expect("pb").expect("pb");
    assert_eq!(pa.current_owner(), u_mgr_a.user_id());
    assert_eq!(pb.current_owner(), u_mgr_a.user_id());

    let sa = node_a.domain_state(c_dom).expect("sa").expect("sa");
    let sb = node_b.domain_state(c_dom).expect("sb").expect("sb");
    assert_eq!(sa.current_owner(), u_mgr_a.user_id());
    assert_eq!(sb.current_owner(), u_mgr_a.user_id());
    assert_eq!(sa.members(), sb.members());
    assert_eq!(sa.head(), sb.head());
    assert!(!sa.members().contains_key(&u_member.user_id()));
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
        .user_control_records(user.user_id())
        .expect("ucs")
        .into_iter()
        .next()
        .expect("uc0");

    // L1: phase_secret_commit cryptographically binds PhaseSecret to DomainControlRecordV1!
    let dom = AccessDomainId::from_bytes([0x55; 32]);
    let good_sec = PhaseSecret::from_bytes([0x77; 32]);
    let wrong_sec = PhaseSecret::from_bytes([0x88; 32]);
    let commit = derive_phase_secret_commit(dom, &good_sec);
    let dc0 = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: dom,
            topology: DomainTopology::Root,
            founder: user.user_id(),
        },
        BTreeMap::new(),
        commit,
        None,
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
        node.adopt_device_identity(user.user_id(), [0x52; 32], vec![uc0], Vec::new())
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
async fn pending_dep_pruning_historical_seal_snapshot_and_role_guards() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4005, 1_700_000_000_000));
    let owner_u = UserIdentity::from_seed([0x61; 32]);
    let owner_d = DeviceIdentity::from_seed(owner_u.user_id(), [0x62; 32]);
    let mgr_u = UserIdentity::from_seed([0x63; 32]);
    let mgr_d = DeviceIdentity::from_seed(mgr_u.user_id(), [0x64; 32]);
    let viewer_u = UserIdentity::from_seed([0x65; 32]);
    let viewer_d = DeviceIdentity::from_seed(viewer_u.user_id(), [0x66; 32]);
    let outsider_u = UserIdentity::from_seed([0x67; 32]);
    let outsider_d = DeviceIdentity::from_seed(outsider_u.user_id(), [0x68; 32]);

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
        let uc = UserControlRecordV1::sign_genesis(
            u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        node.apply_user_control(uc).await.expect("uc");
    }

    let dom = AccessDomainId::from_bytes([0x6B; 32]);
    let sec0 = PhaseSecret::from_bytes([0x6C; 32]);
    let dc0 = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: dom,
            topology: DomainTopology::Root,
            founder: owner_u.user_id(),
        },
        BTreeMap::from([
            (mgr_u.user_id(), GrantableRole::Manager),
            (viewer_u.user_id(), GrantableRole::Viewer),
        ]),
        derive_phase_secret_commit(dom, &sec0),
        None,
        &owner_d,
    );
    let c0 = node.apply_domain_control(dc0).await.expect("dc0");
    node.register_phase_secret(dom, c0, sec0.clone())
        .await
        .expect("sec0");

    // Owner cannot self-downgrade via SetMemberRole!
    let self_downgrade = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(c0).expect("s"),
        1,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: owner_u.user_id(),
            role: GrantableRole::Manager,
        },
        &owner_d,
    );
    assert!(matches!(
        node.apply_domain_control(self_downgrade).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // Manager cannot mint a Manager-level JoinGrant!
    let mgr_grant_id = InvitationId::from_bytes([0x6D; 32]);
    let mgr_escalate = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(c0).expect("s"),
        1,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: JoinGrantSpec {
                grant_id: mgr_grant_id,
                issuer: mgr_d.device_ref(),
                role: GrantableRole::Manager,
                audience: GrantAudience::Open {
                    max_uses: Some(NonZeroU32::MIN),
                },
                expires_at_unix_secs: None,
            },
        },
        &mgr_d,
    );
    assert!(matches!(
        node.apply_domain_control(mgr_escalate).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // Manager minting Viewer grant cannot demote another Manager via AdmitByGrant!
    let viewer_grant_id = InvitationId::from_bytes([0x6E; 32]);
    let issue_viewer = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(c0).expect("s"),
        1,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: JoinGrantSpec {
                grant_id: viewer_grant_id,
                issuer: mgr_d.device_ref(),
                role: GrantableRole::Viewer,
                audience: GrantAudience::Open { max_uses: None },
                expires_at_unix_secs: None,
            },
        },
        &mgr_d,
    );
    let c1 = node.apply_domain_control(issue_viewer).await.expect("c1");
    let demote_mgr = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(c1).expect("s"),
        2,
        0,
        None,
        DomainControlOp::AdmitByGrant {
            grant_id: viewer_grant_id,
            user: mgr_u.user_id(),
        },
        &mgr_d,
    );
    assert!(matches!(
        node.apply_domain_control(demote_mgr).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // Outsider submitting bogus policy_phase MUST NOT poison PendingDependency / block GC!
    let fake_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file").expect("type"),
        dag_policy: DagPolicy::mergeable(16).expect("cap"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: outsider_u.user_id(),
        creation_nonce: [0x6F; 32],
        initial_content_root: None,
    };
    let fake_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: fake_spec.derive_object_id(dom),
            parents: BoundedCanonicalSet::default(),
            policy_phase: node_substrate::DomainControlId::from_bytes([0xFA; 32]),
            author: outsider_d.device_ref(),
        },
        &RecordPlaintextV1::genesis(fake_spec, None, BoundedCanonicalSet::default())
            .expect("fake pt"),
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

    // viewer_u promoted to Editor at c2, writes R1 at c2, then removed at c3 sealing {R0, R1};
    // replaying R1 AFTER c3 MUST still admit R1!
    let obj_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file").expect("type"),
        dag_policy: DagPolicy::mergeable(16).expect("cap"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: owner_u.user_id(),
        creation_nonce: [0x71; 32],
        initial_content_root: None,
    };
    let oid = obj_spec.derive_object_id(dom);
    let dc2 = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(c1).expect("s"),
        2,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: viewer_u.user_id(),
            role: GrantableRole::Editor,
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
            parents: BoundedCanonicalSet::default(),
            policy_phase: c2,
            author: owner_d.device_ref(),
        },
        &RecordPlaintextV1::genesis(obj_spec, None, BoundedCanonicalSet::default()).expect("r0 pt"),
        &sec0,
        ObjectNonce::from_bytes([0x82; 24]),
        &owner_d,
    )
    .expect("r0");
    let payload1 = RecordPayloadV1::Inline(
        InlinePayload::new(b"editor-write-before-revoke".to_vec()).expect("p1"),
    );
    let r1 = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: oid,
            parents: BoundedCanonicalSet::singleton(r0.record_id()).expect("s"),
            policy_phase: c2,
            author: viewer_d.device_ref(),
        },
        &RecordPlaintextV1::append(None, payload1, BoundedCanonicalSet::default()).expect("r1 pt"),
        &sec0,
        ObjectNonce::from_bytes([0x83; 24]),
        &viewer_d,
    )
    .expect("r1");

    // Remove viewer_u at c3 while sealing {r0, r1} BEFORE r1 is even admitted!
    let dc3 = sign_rotating_control(
        dom,
        BoundedCanonicalSet::singleton(c2).expect("s"),
        3,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: viewer_u.user_id(),
        },
        Some(HistorySealV1::Inline(
            BoundedCanonicalSet::try_new(vec![node_substrate::ObjectFrontierTipV1 {
                object: r1.context.object,
                tip: r1.record_id(),
            }])
            .expect("seal"),
        )),
        &PhaseSecret::from_bytes([0x84; 32]),
        &[&owner_d],
        &owner_d,
        0x84,
    );
    node.apply_domain_control(dc3).await.expect("c3");

    // Before frontier tip `r1` is witnessed, `r0` alone is unresolved (fail-closed PendingTransient);
    // once `[r0, r1]` arrive together (or `r1` witnesses `r0`), BOTH admit cleanly after member removal!
    assert!(matches!(
        node.admit_record_with_fabric_ops(r0.clone(), AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("unwitnessed r0"),
        AcceptOutcome::PendingDependency { .. }
    ));
    let batch_outcomes = node
        .admit_record_batch(vec![r0, r1], AdmissionOrigin::Remote, Vec::new())
        .await
        .expect("admit sealed frontier batch [r0, r1]");
    assert_eq!(batch_outcomes.len(), 2);
    assert!(matches!(batch_outcomes[0], AcceptOutcome::Admitted { .. }));
    assert!(matches!(batch_outcomes[1], AcceptOutcome::Admitted { .. }));
}

#[tokio::test]
async fn fabric_multi_manager_dag_sync_auto_merges_on_owner_and_exposes_effective_role_at_phase() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4006, 1_700_000_000_000));

    let (owner_u, _owner_d, owner_ep, owner_local, owner_fab, t_o) =
        boot_pair(&hub, &env, [0x91; 32], [0xA1; 32], [0xB1; 32], [0xC1; 32]).await;
    let (mgr_a_u, _mgr_a_d, mgr_a_ep, mgr_a_local, mgr_a_fab, t_a) =
        boot_pair(&hub, &env, [0x92; 32], [0xA2; 32], [0xB2; 32], [0xC2; 32]).await;
    let (mgr_b_u, _mgr_b_d, mgr_b_ep, mgr_b_local, mgr_b_fab, t_b) =
        boot_pair(&hub, &env, [0x93; 32], [0xA3; 32], [0xB3; 32], [0xC3; 32]).await;
    let (ed_u, _ed_d, _ed_ep, ed_local, _ed_fab, t_e) =
        boot_pair(&hub, &env, [0x94; 32], [0xA4; 32], [0xB4; 32], [0xC4; 32]).await;

    for (src_u, src_local) in [
        (&owner_u, &owner_local),
        (&mgr_a_u, &mgr_a_local),
        (&mgr_b_u, &mgr_b_local),
        (&ed_u, &ed_local),
    ] {
        for uc in src_local.user_control_records(src_u.user_id()).expect("uc") {
            for dst in [&owner_local, &mgr_a_local, &mgr_b_local] {
                let _ = dst.apply_user_control(uc.clone()).await;
            }
        }
    }

    let dom = AccessDomainId::from_bytes([0xD4; 32]);
    owner_fab
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (mgr_a_u.user_id(), GrantableRole::Manager),
                (mgr_b_u.user_id(), GrantableRole::Manager),
                (ed_u.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create dom");
    let phase0 = owner_local
        .domain_state(dom)
        .expect("ds")
        .expect("some")
        .head();

    // Sync genesis to both Managers.
    mgr_a_fab
        .sync_with_peer(owner_ep, dom)
        .await
        .expect("a sync 0");
    mgr_b_fab
        .sync_with_peer(owner_ep, dom)
        .await
        .expect("b sync 0");

    // Partition all three nodes; Mgr A demotes Editor to Viewer while Mgr B sets domain meta!
    hub.set_partition(owner_ep, mgr_a_ep, true);
    hub.set_partition(owner_ep, mgr_b_ep, true);
    hub.set_partition(mgr_a_ep, mgr_b_ep, true);

    let phase_a = mgr_a_fab
        .apply_domain_control(
            dom,
            DomainControlOp::SetMemberRole {
                user: ed_u.user_id(),
                role: GrantableRole::Viewer,
            },
        )
        .await
        .expect("mgr_a demote");
    let phase_b = mgr_b_fab
        .apply_domain_control(
            dom,
            DomainControlOp::SetDomainMeta {
                label: Some("Concurrent Branch B".into()),
                app_tag: None,
            },
        )
        .await
        .expect("mgr_b meta");
    assert_ne!(phase_a, phase_b);

    // Heal partitions: Managers syncing with each other converge on the 2-tip DAG WITHOUT
    // ping-ponging auto-merge commits; Owner syncing with both auto-merges into a single tip!
    hub.set_partition(owner_ep, mgr_a_ep, false);
    hub.set_partition(owner_ep, mgr_b_ep, false);
    hub.set_partition(mgr_a_ep, mgr_b_ep, false);

    mgr_a_fab
        .sync_with_peer(mgr_b_ep, dom)
        .await
        .expect("mgr_a sync mgr_b");
    assert_eq!(
        mgr_a_local
            .domain_state(dom)
            .expect("ds")
            .expect("some")
            .tips()
            .len(),
        2,
        "Managers MUST NOT auto-merge concurrent tips (prevents ping-pong)"
    );

    owner_fab
        .sync_with_peer(mgr_a_ep, dom)
        .await
        .expect("owner syncs diverged DAG and auto-merges");
    let owner_state = owner_local.domain_state(dom).expect("ds").expect("some");
    assert_eq!(
        owner_state.tips().len(),
        1,
        "Owner MUST automatically merge multi-tip DAG into a single unified RotatePhase tip"
    );

    // Sync merged tip back to Managers and verify historical `effective_role_at_phase`!
    mgr_b_fab
        .sync_with_peer(owner_ep, dom)
        .await
        .expect("mgr_b sync merged");
    assert_eq!(
        mgr_b_local
            .domain_state(dom)
            .expect("ds")
            .expect("some")
            .head(),
        owner_state.head()
    );
    assert_eq!(
        owner_fab
            .effective_role_at_phase(dom, ed_u.user_id(), phase0)
            .await
            .expect("role at phase0"),
        Some(node_substrate::Role::Editor),
        "Historical role at phase0 MUST remain Editor"
    );
    assert_eq!(
        owner_fab
            .effective_role_at_phase(dom, ed_u.user_id(), owner_state.head())
            .await
            .expect("role at merged head"),
        Some(node_substrate::Role::Viewer),
        "Role at merged head MUST reflect Mgr A's demotion to Viewer"
    );

    for t in t_o.into_iter().chain(t_a).chain(t_b).chain(t_e) {
        t.abort();
    }
}

#[tokio::test]
async fn revoke_forward_secrecy_readmit_history_recovery_and_same_object_continuation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4011, 1_700_000_000_000));

    let (alice_u, _alice_d, alice_ep, alice_local, alice_fab, alice_t) =
        boot_pair(&hub, &env, [0x61; 32], [0x62; 32], [0x63; 32], [0x64; 32]).await;
    let (bob_u, _bob_d, bob_ep, bob_local, bob_fab, bob_t) =
        boot_pair(&hub, &env, [0x71; 32], [0x72; 32], [0x73; 32], [0x74; 32]).await;

    for (u, src) in [
        (alice_u.user_id(), &alice_local),
        (bob_u.user_id(), &bob_local),
    ] {
        for uc in src.user_control_records(u).expect("uc") {
            let _ = alice_local.apply_user_control(uc.clone()).await;
            let _ = bob_local.apply_user_control(uc).await;
        }
    }

    let domain = AccessDomainId::from_bytes([0xD5; 32]);
    let mut members = BTreeMap::new();
    members.insert(bob_u.user_id(), GrantableRole::Editor);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: members,
        })
        .await
        .expect("create domain");

    // Phase 0: create a shared object with an initial blob payload.
    let s0 = alice_fab
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .await
        .expect("s0");
    alice_fab
        .write_blob_chunk(s0, Bytes::from_static(b"phase-0-initial-file"))
        .await
        .expect("w0");
    let blob0 = alice_fab.commit_blob_write(s0).await.expect("c0");
    let p0 = RecordPayloadV1::External(blob0.clone());
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("type"),
        dag_policy: DagPolicy::mergeable(16).expect("cap"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: alice_u.user_id(),
        creation_nonce: [0xD6; 32],
        initial_content_root: Some(p0.content_root()),
    };
    let (oid, rid0) = alice_fab
        .create_object(
            domain,
            spec,
            Some(p0),
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(blob0)]).expect("refs"),
        )
        .await
        .expect("create obj");

    bob_fab
        .sync_with_peer(alice_ep, domain)
        .await
        .expect("bob sync p0");
    assert!(
        bob_fab
            .get_record(domain, rid0)
            .await
            .expect("get0")
            .is_some()
    );

    // Phase 1: Alice revokes Bob and writes a new version on the SAME object during Bob's exile.
    let phase1 = alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::RemoveMember {
                user: bob_u.user_id(),
            },
        )
        .await
        .expect("revoke bob");
    let rid1 = alice_fab
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: oid,
            parents: BoundedCanonicalSet::singleton(rid0).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                node_substrate::InlinePayload::from_slice(b"phase-1-while-revoked").expect("in"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("append phase 1");

    // While revoked: Bob MUST be denied sync and FetchPhaseSecrets, and MUST NOT possess Phase 1 secret or record!
    assert!(bob_fab.sync_with_peer(alice_ep, domain).await.is_err());
    assert_eq!(
        raw_peer_link_rpc(
            &bob_local,
            alice_ep,
            &peer_fabric::PeerLinkReq::FetchPhaseSecrets {
                domain,
                phases: vec![phase1],
            },
        )
        .await,
        peer_fabric::PeerLinkResp::Unauthorized
    );
    assert!(
        bob_local
            .domain_phase_secret(domain, phase1)
            .expect("sec1")
            .is_none()
    );
    assert!(
        bob_fab
            .get_record(domain, rid1)
            .await
            .expect("get1")
            .is_none()
    );

    // Phase 2: Owner explicitly re-admits Bob via non-rotating SetMemberRole AND initiates
    // directional push sync FIRST (so Bob already holds the latest control head before Bob pulls).
    alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::SetMemberRole {
                user: bob_u.user_id(),
                role: GrantableRole::Editor,
            },
        )
        .await
        .expect("re-admit bob");
    alice_fab
        .sync_with_peer(bob_ep, domain)
        .await
        .expect("owner directional push after non-rotating re-admission");
    bob_fab
        .sync_with_peer(alice_ep, domain)
        .await
        .expect("bob pull catch-up after directional push");

    assert!(
        bob_local
            .domain_phase_secret(domain, phase1)
            .expect("bob sec1")
            .is_some(),
        "re-admitted active member MUST recover Phase 1 history secret via FetchPhaseSecrets"
    );
    assert!(
        bob_fab
            .get_record(domain, rid1)
            .await
            .expect("bob get1")
            .is_some(),
        "re-admitted active member MUST decrypt Phase 1 record on the shared object"
    );
    let rid2 = bob_fab
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: oid,
            parents: BoundedCanonicalSet::singleton(rid1).expect("p1"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                node_substrate::InlinePayload::from_slice(b"phase-2-bob-resumed").expect("in2"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob appends directly onto Phase 1 parent");
    alice_fab
        .sync_with_peer(bob_ep, domain)
        .await
        .expect("alice sync bob continuation");
    assert!(
        alice_fab
            .get_record(domain, rid2)
            .await
            .expect("alice get2")
            .is_some()
    );

    for t in alice_t.into_iter().chain(bob_t) {
        t.abort();
    }
}

async fn raw_peer_link_rpc(
    client_node: &Arc<LocalNode>,
    target_ep: EndpointId,
    req: &peer_fabric::PeerLinkReq,
) -> peer_fabric::PeerLinkResp {
    use node_substrate::WireValue as _;
    let conn = client_node
        .raw_net()
        .connect(
            target_ep,
            node_substrate::AlpnId::try_from_bytes(peer_fabric::SPACEKERNEL_ALPN).expect("alpn"),
        )
        .await
        .expect("connect peer link");
    let stream0 = conn.open_bi().await.expect("open handshake stream");
    let caps = peer_fabric::PeerCaps::new(
        peer_fabric::StorageClass::Durable,
        NonZeroU32::new(256 * 1024).expect("nz"),
        peer_fabric::ProtocolFlags::V1,
    );
    let (init, hello) = client_node
        .start_handshake(target_ep, caps.to_canonical_bytes())
        .expect("hello");
    stream0
        .send_frame(Bytes::from(
            peer_fabric::ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let resp_bytes = stream0.recv_frame().await.expect("recv").expect("auth");
    let peer_fabric::PeerLinkServerHandshake::Auth(resp_auth) =
        peer_fabric::PeerLinkServerHandshake::from_canonical_bytes(&resp_bytes)
            .expect("decode auth")
    else {
        panic!("expected PeerLinkServerHandshake::Auth");
    };
    let (_, client_sig) = client_node
        .finish_initiator_handshake(init, &resp_auth)
        .expect("finish");
    stream0
        .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
        .await
        .expect("send sig");
    let ack_bytes = stream0.recv_frame().await.expect("recv ack").expect("ack");
    peer_fabric::SessionHandshakeAckV1::from_canonical_bytes(&ack_bytes).expect("decode ack");
    stream0.close().await;

    let rpc_stream = conn.open_bi().await.expect("open rpc stream");
    rpc_stream
        .send_frame(Bytes::from(
            peer_fabric::StreamOpenHeaderV1::ControlRpc.to_canonical_bytes(),
        ))
        .await
        .expect("send header");
    rpc_stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send req");
    let reply_bytes = rpc_stream.recv_frame().await.expect("recv").expect("reply");
    rpc_stream.close().await;
    conn.close().await;
    peer_fabric::PeerLinkResp::from_canonical_bytes(&reply_bytes).expect("decode reply")
}

#[tokio::test]
async fn child_invite_and_fetch_phase_secrets_enforce_revocation_parent_barrier_and_preemption() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4012, 1_700_000_000_000));

    let (alice_u, _alice_d, alice_ep, alice_local, alice_fab, alice_t) =
        boot_pair(&hub, &env, [0x81; 32], [0x82; 32], [0x83; 32], [0x84; 32]).await;
    let (bob_u, _bob_d, _bob_ep, bob_local, bob_fab, bob_t) =
        boot_pair(&hub, &env, [0x91; 32], [0x92; 32], [0x93; 32], [0x94; 32]).await;
    let (carol_u, _carol_d, carol_ep, carol_local, carol_fab, carol_t) =
        boot_pair(&hub, &env, [0xA1; 32], [0xA2; 32], [0xA3; 32], [0xA4; 32]).await;
    let (dave_u, _dave_d, dave_ep, dave_local, dave_fab, dave_t) =
        boot_pair(&hub, &env, [0xB1; 32], [0xB2; 32], [0xB3; 32], [0xB4; 32]).await;
    let (eve_u, _eve_d, _eve_ep, eve_local, eve_fab, eve_t) =
        boot_pair(&hub, &env, [0xC1; 32], [0xC2; 32], [0xC3; 32], [0xC4; 32]).await;

    let all_nodes = [
        (alice_u.user_id(), &alice_local),
        (bob_u.user_id(), &bob_local),
        (carol_u.user_id(), &carol_local),
        (dave_u.user_id(), &dave_local),
        (eve_u.user_id(), &eve_local),
    ];
    for (u, src) in &all_nodes {
        for uc in src.user_control_records(*u).expect("uc") {
            for (_, dst) in &all_nodes {
                let _ = dst.apply_user_control(uc.clone()).await;
            }
        }
    }

    // Part A: Preempted Manager branch secret MUST NEVER be served by domain_all_phase_secrets
    // or FetchPhaseSecrets.
    let parent_dom = AccessDomainId::from_bytes([0xE1; 32]);
    let mut parent_members = BTreeMap::new();
    parent_members.insert(bob_u.user_id(), GrantableRole::Editor);
    parent_members.insert(carol_u.user_id(), GrantableRole::Manager);
    parent_members.insert(dave_u.user_id(), GrantableRole::Viewer);
    parent_members.insert(eve_u.user_id(), GrantableRole::Editor);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: parent_dom,
            parent_domain: None,
            initial_members: parent_members,
        })
        .await
        .expect("create parent");

    for fab in [&bob_fab, &carol_fab, &dave_fab, &eve_fab] {
        fab.sync_with_peer(alice_ep, parent_dom)
            .await
            .expect("sync parent");
    }

    // Construct a concurrent preempted Manager branch on a dedicated root domain so Alice
    // genuinely holds the raw phase_secret row AND the phase is preempted in DomainState.
    let preempt_dom = AccessDomainId::from_bytes([0xE2; 32]);
    let mut pm = BTreeMap::new();
    pm.insert(bob_u.user_id(), GrantableRole::Editor);
    pm.insert(carol_u.user_id(), GrantableRole::Manager);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: preempt_dom,
            parent_domain: None,
            initial_members: pm,
        })
        .await
        .expect("create preempt_dom");
    bob_fab
        .sync_with_peer(alice_ep, preempt_dom)
        .await
        .expect("bob sync preempt_dom");
    carol_fab
        .sync_with_peer(alice_ep, preempt_dom)
        .await
        .expect("carol sync preempt_dom");
    let p_head0 = alice_local
        .domain_state(preempt_dom)
        .expect("st")
        .expect("some")
        .head();
    let rogue_cid = carol_fab
        .apply_domain_control(preempt_dom, DomainControlOp::RotatePhase)
        .await
        .expect("carol concurrent rotate");
    let rogue_dc = carol_local
        .domain_control_records(preempt_dom)
        .expect("dcs")
        .into_iter()
        .find(|dc| dc.control_id() == rogue_cid)
        .expect("rogue dc");
    let rogue_sec = carol_local
        .domain_phase_secret(preempt_dom, rogue_cid)
        .expect("sec")
        .expect("some");
    // Alice applies Carol's branch & caches its secret FIRST, then revokes Carol on a concurrent
    // parent `p_head0` (so `rogue_cid` becomes preempted while its secret row remains cached!).
    alice_local
        .apply_domain_control(rogue_dc)
        .await
        .expect("alice apply rogue");
    alice_local
        .register_phase_secret(preempt_dom, rogue_cid, rogue_sec.clone())
        .await
        .expect("alice cache rogue sec");
    let alice_revoke_carol = sign_rotating_control(
        preempt_dom,
        BoundedCanonicalSet::singleton(p_head0).expect("p0"),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: carol_u.user_id(),
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
        &PhaseSecret::from_bytes([0xE9; 32]),
        &[
            &alice_local.local_device().expect("ad"),
            &bob_local.local_device().expect("bd"),
        ],
        &alice_local.local_device().expect("ad"),
        0xE8,
    );
    alice_local
        .apply_domain_control(alice_revoke_carol)
        .await
        .expect("alice revoke carol concurrently");
    assert!(
        alice_local
            .domain_state(preempt_dom)
            .expect("st")
            .expect("some")
            .is_phase_preempted(rogue_cid),
        "rogue_cid MUST be preempted after concurrent Owner RemoveMember(carol)"
    );
    assert!(
        !alice_local
            .domain_all_phase_secrets(preempt_dom)
            .expect("all secrets")
            .contains_key(&rogue_cid),
        "domain_all_phase_secrets MUST exclude preempted phase secrets"
    );
    let _ = rogue_sec;
    let preempt_resp = raw_peer_link_rpc(
        &bob_local,
        alice_ep,
        &peer_fabric::PeerLinkReq::FetchPhaseSecrets {
            domain: preempt_dom,
            phases: vec![rogue_cid],
        },
    )
    .await;
    assert_eq!(
        preempt_resp,
        peer_fabric::PeerLinkResp::PhaseSecrets {
            phase_secret_envelopes: Vec::new(),
        },
        "FetchPhaseSecrets MUST NOT serve secrets for preempted phases"
    );

    // Part B: Managed child domain `invite_child_members` active-member gate, parent revocation
    // barrier, and `FetchPhaseSecrets` parent-revocation barrier.
    let child_dom = AccessDomainId::from_bytes([0xE3; 32]);
    let mut child_members = BTreeMap::new();
    child_members.insert(bob_u.user_id(), GrantableRole::Editor);
    child_members.insert(carol_u.user_id(), GrantableRole::Editor);
    child_members.insert(eve_u.user_id(), GrantableRole::Editor);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: child_dom,
            parent_domain: Some(parent_dom),
            initial_members: child_members,
        })
        .await
        .expect("create child");
    let child_p0 = alice_local
        .domain_state(child_dom)
        .expect("cs")
        .expect("some")
        .head();
    eve_fab
        .sync_with_peer(alice_ep, child_dom)
        .await
        .expect("eve sync child");

    // Revoke Carol from child_dom (Carol is still in parent_dom, Dave is custodian on parent_dom).
    alice_fab.add_peer(dave_ep);
    alice_fab
        .apply_domain_control(
            child_dom,
            DomainControlOp::RemoveMember {
                user: carol_u.user_id(),
            },
        )
        .await
        .expect("revoke carol from child");
    alice_fab
        .invite_child_members(parent_dom, child_dom, vec![carol_u.user_id()])
        .await
        .expect("invite call skips non-member carol");
    let parent_head_before_bob_revoke = alice_local
        .domain_state(parent_dom)
        .expect("p")
        .expect("ex")
        .head();
    let parent_sec_before = alice_local
        .domain_phase_secret(parent_dom, parent_head_before_bob_revoke)
        .expect("sec")
        .expect("some");
    let carol_bucket =
        peer_fabric::derive_user_drop_bucket(parent_dom, &parent_sec_before, carol_u.user_id());
    let carol_drop_page = dave_local
        .fabric_kv()
        .scan_prefix(
            2,
            carol_bucket.as_bytes().to_vec(),
            None,
            NonZeroU32::new(16).expect("nz"),
        )
        .await
        .expect("scan carol drop");
    assert!(
        carol_drop_page.entries().is_empty(),
        "invite_child_members MUST NOT send ChildDomainInvite to revoked child member Carol"
    );

    // Revoke Bob from parent_dom WITHOUT rotating child_dom -> unrotated parent revocation barrier!
    alice_fab
        .apply_domain_control(
            parent_dom,
            DomainControlOp::RemoveMember {
                user: bob_u.user_id(),
            },
        )
        .await
        .expect("revoke bob from parent");
    assert!(
        alice_fab
            .invite_child_members(parent_dom, child_dom, vec![eve_u.user_id()])
            .await
            .is_err(),
        "invite_child_members MUST fail closed while unrotated parent revocation barrier is active"
    );
    let barrier_resp = raw_peer_link_rpc(
        &eve_local,
        alice_ep,
        &peer_fabric::PeerLinkReq::FetchPhaseSecrets {
            domain: child_dom,
            phases: vec![child_p0],
        },
    )
    .await;
    assert_eq!(
        barrier_resp,
        peer_fabric::PeerLinkResp::PhaseSecrets {
            phase_secret_envelopes: Vec::new(),
        },
        "FetchPhaseSecrets MUST return empty envelopes while unrotated parent revocation barrier is active"
    );

    // After rotating child_dom to clear the parent barrier, active child member Eve can both
    // pull historical child_p0 via FetchPhaseSecrets AND receive full history via invite_child_members.
    alice_fab
        .apply_domain_control(child_dom, DomainControlOp::AdvanceParentAnchor)
        .await
        .expect("advance child parent anchor");
    let post_barrier_resp = raw_peer_link_rpc(
        &eve_local,
        alice_ep,
        &peer_fabric::PeerLinkReq::FetchPhaseSecrets {
            domain: child_dom,
            phases: vec![child_p0],
        },
    )
    .await;
    match post_barrier_resp {
        peer_fabric::PeerLinkResp::PhaseSecrets {
            phase_secret_envelopes,
        } => {
            assert_eq!(
                phase_secret_envelopes.len(),
                1,
                "active child member MUST receive historical child_p0 once parent barrier clears"
            );
        }
        other => panic!("expected PhaseSecrets, got {other:?}"),
    }
    alice_fab
        .invite_child_members(parent_dom, child_dom, vec![eve_u.user_id()])
        .await
        .expect("invite active child member eve");
    let parent_head_after = alice_local
        .domain_state(parent_dom)
        .expect("p")
        .expect("ex")
        .head();
    let parent_sec_after = alice_local
        .domain_phase_secret(parent_dom, parent_head_after)
        .expect("sec")
        .expect("some");
    let eve_bucket =
        peer_fabric::derive_user_drop_bucket(parent_dom, &parent_sec_after, eve_u.user_id());
    let eve_drop_page = dave_local
        .fabric_kv()
        .scan_prefix(
            2,
            eve_bucket.as_bytes().to_vec(),
            None,
            NonZeroU32::new(16).expect("nz"),
        )
        .await
        .expect("scan eve drop");
    assert!(
        !eve_drop_page.entries().is_empty(),
        "invite_child_members MUST deliver ChildDomainInvite to active child member Eve"
    );

    let _ = carol_ep;
    for t in alice_t
        .into_iter()
        .chain(bob_t)
        .chain(carol_t)
        .chain(dave_t)
        .chain(eve_t)
    {
        t.abort();
    }
}
