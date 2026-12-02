//! Multi-peer Merkle B-tree Blob recursive backfill & honest DurableAckV1 test.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::RawStorePort;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BlobCompressionPolicy, BlobCompressionPreset, BlobRef,
    BoundedCanonicalSet, ChunkDescriptor, DagPolicy, DeviceIdentity, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainIndexKey, DomainTopology, EndpointId,
    GrantableRole, LocalNode, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD,
    ManifestBranchNodeV1, ObjectFlags, ObjectGenesisV1, ObjectNonce, PhaseSecret, RecordContextV1,
    RecordPayloadV1, RecordPlaintextV1, RetentionRef, SignedRecordV1, StorageEpoch, TypeId,
    UserControlOp, UserControlRecordV1, UserIdentity, WireValue, WritePolicy, seal_chunk,
    seal_manifest_branch,
};
use peer_fabric::{FabricDataPlane, FabricNode, PeerCaps, ProtocolFlags, StorageClass};

async fn boot_peer(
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
    Arc<InMemoryRawStore>,
    Arc<LocalNode>,
    Arc<FabricNode>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let user = UserIdentity::from_seed(user_seed);
    let dev = DeviceIdentity::from_seed(user.user_id(), dev_seed);
    let ep = EndpointId::from_bytes(ep_seed);
    let store = Arc::new(InMemoryRawStore::new());
    let local = LocalNode::boot_from_store(
        dev.clone(),
        hub.register_endpoint(ep),
        Arc::clone(&store) as Arc<dyn RawStorePort>,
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
    local.apply_user_control(uc).await.expect("uc");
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
    (user, dev, ep, store, local, fab, tasks)
}

#[tokio::test]
async fn multi_peer_merkle_btree_recursive_backfill_converges_end_to_end() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_700_000_000_000));

    let (alice_u, alice_d, alice_ep, alice_store, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, bob_d, bob_ep, bob_store, bob_node, bob_fab, bob_tasks) =
        boot_peer(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;

    // Cross-register user controls so PeerLink handshake authenticates both peers.
    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        bob_node
            .apply_user_control(uc)
            .await
            .expect("bob apply a uc");
    }
    for uc in bob_node
        .user_control_records(bob_u.user_id())
        .expect("b uc")
    {
        alice_node
            .apply_user_control(uc)
            .await
            .expect("alice apply b uc");
    }

    let dom = AccessDomainId::from_bytes([0x77; 32]);
    let secret = PhaseSecret::from_bytes([0x88; 32]);
    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_u.user_id(), GrantableRole::Editor);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("alice dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("alice secret");
    let _ = bob_node.apply_domain_control(d_gen).await.expect("bob dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("bob secret");
    let _ = bob_d;

    // Build a height-3 Merkle B-tree blob on Alice (root -> mid -> 2 leaves -> 8 data chunks).
    let index = DomainIndexKey::derive_from_phase_secret(dom, &secret);
    let mut descs: Vec<ChunkDescriptor> = Vec::new();
    let mut expected_bytes = Vec::new();
    for i in 0u8..8 {
        let mut pt = vec![i.wrapping_mul(29).wrapping_add(7); 8192];
        pt[0] = i;
        pt[8191] = i ^ 0x5A;
        let sealed = seal_chunk(
            &index,
            &pt,
            BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast),
            |_| None,
            [i + 1; 32],
            ObjectNonce::from_bytes([i + 20; 24]),
        )
        .expect("seal");
        let (Some(obj), desc) = sealed.into_parts() else {
            panic!("fresh");
        };
        alice_store
            .put_blob_chunk(desc.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
            .await
            .expect("put data");
        descs.push(desc);
        expected_bytes.extend_from_slice(&pt);
    }

    let (l0_obj, l0_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Leaf(descs[0..4].to_vec()),
        [0x11; 32],
        ObjectNonce::from_bytes([0x21; 24]),
    )
    .expect("l0");
    let (l1_obj, l1_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Leaf(descs[4..8].to_vec()),
        [0x12; 32],
        ObjectNonce::from_bytes([0x22; 24]),
    )
    .expect("l1");
    let (mid_obj, mid_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Internal(vec![l0_ref.clone(), l1_ref.clone()]),
        [0x13; 32],
        ObjectNonce::from_bytes([0x23; 24]),
    )
    .expect("mid");
    let (root_obj, root_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Internal(vec![mid_ref.clone()]),
        [0x14; 32],
        ObjectNonce::from_bytes([0x24; 24]),
    )
    .expect("root");
    for (obj, bref) in [
        (&l0_obj, &l0_ref),
        (&l1_obj, &l1_ref),
        (&mid_obj, &mid_ref),
        (&root_obj, &root_ref),
    ] {
        alice_store
            .put_blob_chunk(bref.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
            .await
            .expect("put branch");
    }

    let tree_blob = BlobRef::from_tree(dom, root_ref).expect("tree blob");
    let payload = RecordPayloadV1::External(tree_blob.clone());
    let genesis = ObjectGenesisV1 {
        type_id: TypeId::new("sys.treefile").expect("type"),
        creator_user: alice_d.user_id(),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::default(),
        initial_content_root: Some(payload.content_root()),
        creation_nonce: [0x33; 32],
    };
    let obj_id = genesis.derive_object_id(dom);
    let ctx = RecordContextV1 {
        domain: dom,
        object: obj_id,
        author: alice_d.device_ref(),
        policy_phase: phase_id,
        parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(Vec::new())
            .expect("parents"),
    };
    let refs =
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![RetentionRef::Blob(
            tree_blob.clone(),
        )])
        .expect("refs");
    let pt = RecordPlaintextV1::genesis(StorageEpoch(1), genesis, Some(payload), refs).expect("pt");
    let rec = SignedRecordV1::seal_and_sign(
        ctx,
        &pt,
        &secret,
        ObjectNonce::from_bytes([0x34; 24]),
        &alice_d,
    )
    .expect("seal rec");
    let gen_rid = rec.record_id();
    alice_node
        .admit_record_with_fabric_ops(rec, node_substrate::AdmissionOrigin::Local, Vec::new())
        .await
        .expect("alice admit");

    // Bob syncs with Alice: recursive backfill MUST pull root -> mid -> l0/l1 -> all 8 data chunks!
    bob_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("bob sync with alice");

    // Verify Bob has ZERO missing blob chunks across the entire Merkle B-tree!
    let bob_missing = bob_node
        .missing_blob_chunks_for_domain(dom, None)
        .await
        .expect("bob missing");
    assert!(
        bob_missing.is_empty(),
        "Bob must have complete recursive closure of all branches and data chunks, still missing: {bob_missing:?}"
    );
    assert_eq!(
        bob_fab
            .read_blob_range(&tree_blob, 0, expected_bytes.len() as u64)
            .await
            .expect("bob read full tree blob"),
        expected_bytes
    );
    assert_eq!(
        bob_fab
            .read_blob_range(&tree_blob, 5 * 8192 - 17, 400)
            .await
            .expect("bob read cross-leaf range"),
        expected_bytes[(5 * 8192 - 17)..(5 * 8192 - 17 + 400)]
    );
    // Verify Bob's store actually holds all 4 branch chunks + 8 data chunks = 12 chunks.
    assert_eq!(
        bob_store.list_blob_chunk_ids().await.expect("ids").len(),
        12
    );

    // 5. REAL responder `FinalizeSync` full-closure pin survival under GC after causal supersession!
    //    Have Alice initiate `sync_with_peer(bob_ep, dom)` so `FinalizeSync` runs on BOB and pins
    //    ALL 12 chunks (4 branches + 8 leaf data chunks) via Bob's real production `FinalizeSync`
    //    handler (NO manual `pin_retention`!).
    alice_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("alice sync with bob so bob FinalizeSync pins all 12 chunks");
    let bob_chunks_before_gc = bob_store
        .list_blob_chunk_ids()
        .await
        .expect("ids before gc");
    assert_eq!(bob_chunks_before_gc.len(), 12);
    let bob_pin_before = bob_node
        .domain_live_blob_closure_async(dom, None)
        .await
        .expect("closure")
        .expect("complete closure");
    assert_eq!(
        bob_pin_before.len(),
        12,
        "domain_live_blob_closure_async MUST cover all 12 chunks (4 branches + 8 leaves)"
    );

    // Before superseding, test partial-closure honesty via REAL `FinalizeSync` RPC:
    // Drop `l1_ref` on Bob while `tree_blob` IS STILL LIVE -> Bob's `domain_live_blob_closure_async`
    // MUST return `Ok(None)`, `missing_blob_chunks_for_domain` MUST contain `l1_ref`, AND a raw
    // `PeerLinkReq::FinalizeSync` to Bob MUST honestly downgrade `durable_ack` to `RecordsOnly`!
    let l1_raw = bob_store
        .get_blob_chunk(l1_ref.chunk_id())
        .await
        .expect("get l1")
        .expect("l1 present on bob");
    bob_store
        .delete_blob_chunks(&[l1_ref.chunk_id()])
        .await
        .expect("drop l1 on bob");
    let bob_missing_after_drop = bob_node
        .missing_blob_chunks_for_domain(dom, None)
        .await
        .expect("bob missing after drop");
    assert!(
        bob_missing_after_drop.contains(&l1_ref.chunk_id()),
        "missing live ManifestBranch MUST be reported by missing_blob_chunks_for_domain"
    );
    assert!(
        bob_node
            .domain_live_blob_closure_async(dom, None)
            .await
            .expect("closure")
            .is_none(),
        "domain_live_blob_closure_async MUST return None when a live ManifestBranch is missing"
    );

    // Send raw authenticated `PeerLinkReq::FinalizeSync` from Alice to Bob while `l1_ref` is missing!
    let alpn =
        node_substrate::hal::AlpnId::try_from_bytes(peer_fabric::SPACEKERNEL_ALPN).expect("alpn");
    let conn = alice_node
        .raw_net()
        .connect(bob_ep, alpn)
        .await
        .expect("connect");
    let stream0 = conn.open_bi().await.expect("open handshake stream");
    let caps = PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(256 * 1024).expect("nz"),
        ProtocolFlags::V1,
    );
    let (init, hello) = alice_node
        .start_handshake(bob_ep, caps.to_canonical_bytes())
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
    let (_, client_sig) = alice_node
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
    let fin_req = peer_fabric::PeerLinkReq::FinalizeSync {
        domain: dom,
        aoi: peer_fabric::ObjectScope::All,
    };
    rpc_stream
        .send_frame(Bytes::from(fin_req.to_canonical_bytes()))
        .await
        .expect("send finalize");
    let fin_bytes = rpc_stream.recv_frame().await.expect("recv").expect("reply");
    rpc_stream.close().await;
    conn.close().await;
    match peer_fabric::PeerLinkResp::from_canonical_bytes(&fin_bytes).expect("decode finalize") {
        peer_fabric::PeerLinkResp::FinalizeSync(payload) => {
            let ack = payload
                .durable_ack
                .expect("durable peer must still return a DurableAckV1");
            assert_eq!(
                ack.scope(),
                peer_fabric::AckScope::Domain {
                    domain: dom,
                    coverage: peer_fabric::AckCoverageKind::RecordsOnly,
                },
                "FinalizeSync with missing live ManifestBranch MUST downgrade DurableAckV1 to RecordsOnly!"
            );
        }
        other => panic!("expected FinalizeSync response, got {other:?}"),
    }

    // Restore `l1_ref` on Bob, run `alice_fab.sync_with_peer(bob_ep, dom)` again so Bob's real
    // `FinalizeSync` issues a fresh `FullClosureWithBlobs` RetentionPin over all 12 chunks!
    bob_store
        .put_blob_chunk(l1_ref.chunk_id(), l1_raw)
        .await
        .expect("restore l1 on bob");
    alice_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("alice sync bob restores FullClosureWithBlobs pin");

    // Supersede the object with an inline record (zero retained refs!) and admit directly on Bob
    // (so causal retention drops ALL references to `tree_blob` while the real `FinalizeSync` pin is active!).
    let mut supersede_nonce = [0x99u8; 24];
    supersede_nonce[0] = 0x77;
    let supersede_pt = RecordPlaintextV1::append(
        StorageEpoch(2),
        None,
        RecordPayloadV1::Inline(
            node_substrate::InlinePayload::from_slice(b"superseded-tree-blob").expect("in"),
        ),
        BoundedCanonicalSet::try_new(Vec::new()).expect("empty refs"),
    )
    .expect("supersede pt");
    let supersede_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: obj_id,
            author: alice_d.device_ref(),
            policy_phase: phase_id,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(vec![
                gen_rid,
            ])
            .expect("p"),
        },
        &supersede_pt,
        &secret,
        ObjectNonce::from_bytes(supersede_nonce),
        &alice_d,
    )
    .expect("seal supersede");
    bob_node
        .admit_record_with_fabric_ops(
            supersede_rec,
            node_substrate::AdmissionOrigin::Remote,
            Vec::new(),
        )
        .await
        .expect("bob admit supersede");

    let gc_under_pin = bob_node
        .step_conservative_gc(64)
        .await
        .expect("gc under real FinalizeSync pin");
    assert!(
        matches!(gc_under_pin, node_substrate::GcStepOutcome::Complete { .. }),
        "GC under active real FinalizeSync full-closure pin must complete cleanly"
    );
    // Every single internal branch, leaf branch, and leaf data chunk MUST survive under the real FinalizeSync pin!
    for &cid in &bob_pin_before {
        assert!(
            bob_store
                .get_blob_chunk(cid)
                .await
                .expect("get pinned")
                .is_some(),
            "Real FinalizeSync DurableAckV1 full-closure pin MUST protect tree chunk {cid:?} from GC after supersession!"
        );
    }

    // Cross-domain internal ManifestBranch oracle resistance: a second domain on Alice MUST NOT
    // report ownership of `mid_ref` or `l1_ref` belonging to `dom`.
    let other_dom = AccessDomainId::from_bytes([0xCC; 32]);
    assert!(
        !alice_node
            .domain_owns_blob_chunk_async(other_dom, mid_ref.chunk_id())
            .await
            .expect("other dom mid")
    );
    assert!(
        !alice_node
            .domain_owns_blob_chunk_async(other_dom, l1_ref.chunk_id())
            .await
            .expect("other dom l1")
    );

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
    let _ = alice_fab;
}

#[tokio::test]
async fn range_selective_on_demand_merkle_btree_pull_fetches_only_intersecting_path() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(99, 1_700_000_000_000));

    let (alice_u, alice_d, alice_ep, alice_store, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [11; 32], [21; 32], [111; 32], [211; 32]).await;
    let (bob_u, _bob_d, _bob_ep, bob_store, bob_node, bob_fab, bob_tasks) =
        boot_peer(&hub, &env, [12; 32], [22; 32], [112; 32], [212; 32]).await;

    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        bob_node.apply_user_control(uc).await.expect("bob apply a");
    }
    for uc in bob_node
        .user_control_records(bob_u.user_id())
        .expect("b uc")
    {
        alice_node
            .apply_user_control(uc)
            .await
            .expect("alice apply b");
    }

    let dom = AccessDomainId::from_bytes([0x91; 32]);
    let secret = PhaseSecret::from_bytes([0x92; 32]);
    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_u.user_id(), GrantableRole::Editor);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("alice dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("alice secret");
    let _ = bob_node.apply_domain_control(d_gen).await.expect("bob dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("bob secret");
    bob_fab.add_peer(alice_ep);

    // Height-3 Merkle B-tree: root -> mid -> {l0 (chunks 0..4), l1 (chunks 4..8)} = 12 total chunks.
    let index = DomainIndexKey::derive_from_phase_secret(dom, &secret);
    let mut descs = Vec::new();
    let mut expected_bytes = Vec::new();
    for i in 0u8..8 {
        let mut pt = vec![i.wrapping_mul(37).wrapping_add(13); 8192];
        pt[0] = i;
        pt[8191] = i ^ 0xA5;
        let sealed = seal_chunk(
            &index,
            &pt,
            BlobCompressionPolicy::Off,
            |_| None,
            [i + 51; 32],
            ObjectNonce::from_bytes([i + 61; 24]),
        )
        .expect("seal");
        let (Some(obj), desc) = sealed.into_parts() else {
            panic!("fresh");
        };
        alice_store
            .put_blob_chunk(desc.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
            .await
            .expect("put data");
        descs.push(desc);
        expected_bytes.extend_from_slice(&pt);
    }

    let (l0_obj, l0_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Leaf(descs[0..4].to_vec()),
        [0x41; 32],
        ObjectNonce::from_bytes([0x51; 24]),
    )
    .expect("l0");
    let (l1_obj, l1_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Leaf(descs[4..8].to_vec()),
        [0x42; 32],
        ObjectNonce::from_bytes([0x52; 24]),
    )
    .expect("l1");
    let (mid_obj, mid_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Internal(vec![l0_ref.clone(), l1_ref.clone()]),
        [0x43; 32],
        ObjectNonce::from_bytes([0x53; 24]),
    )
    .expect("mid");
    let (root_obj, root_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Internal(vec![mid_ref.clone()]),
        [0x44; 32],
        ObjectNonce::from_bytes([0x54; 24]),
    )
    .expect("root");
    for (obj, bref) in [
        (&l0_obj, &l0_ref),
        (&l1_obj, &l1_ref),
        (&mid_obj, &mid_ref),
        (&root_obj, &root_ref),
    ] {
        alice_store
            .put_blob_chunk(bref.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
            .await
            .expect("put branch");
    }

    let tree_blob = BlobRef::from_tree(dom, root_ref.clone()).expect("tree blob");
    let payload = RecordPayloadV1::External(tree_blob.clone());
    let genesis = ObjectGenesisV1 {
        type_id: TypeId::new("sys.treefile").expect("type"),
        creator_user: alice_d.user_id(),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::default(),
        initial_content_root: Some(payload.content_root()),
        creation_nonce: [0x66; 32],
    };
    let obj_id = genesis.derive_object_id(dom);
    let ctx = RecordContextV1 {
        domain: dom,
        object: obj_id,
        author: alice_d.device_ref(),
        policy_phase: phase_id,
        parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(Vec::new())
            .expect("parents"),
    };
    let refs =
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![RetentionRef::Blob(
            tree_blob.clone(),
        )])
        .expect("refs");
    let pt = RecordPlaintextV1::genesis(StorageEpoch(1), genesis, Some(payload), refs).expect("pt");
    let rec = SignedRecordV1::seal_and_sign(
        ctx,
        &pt,
        &secret,
        ObjectNonce::from_bytes([0x67; 24]),
        &alice_d,
    )
    .expect("seal rec");
    alice_node
        .admit_record_with_fabric_ops(
            rec.clone(),
            node_substrate::AdmissionOrigin::Local,
            Vec::new(),
        )
        .await
        .expect("alice admit");
    // Deliver ONLY the record metadata to Bob (0 blob chunks stored locally!).
    bob_node
        .admit_record_with_fabric_ops(rec, node_substrate::AdmissionOrigin::Remote, Vec::new())
        .await
        .expect("bob admit metadata only");
    assert!(
        bob_store
            .list_blob_chunk_ids()
            .await
            .expect("bob empty")
            .is_empty()
    );

    // Bob seeks directly into chunk #5 (offset = 5 * 8192 + 123, len = 256).
    let off = 5 * 8192 + 123;
    let len = 256;
    let slice = bob_fab
        .read_blob_range(&tree_blob, off as u64, len as u64)
        .await
        .expect("range-selective on-demand pull must succeed");
    assert_eq!(slice.as_slice(), &expected_bytes[off..(off + len)]);

    // Bob MUST have fetched ONLY the 4 chunks on the intersecting path (root, mid, l1, data[5])
    // — NEVER sibling leaf `l0` or unrelated data chunks `0..5` / `6..8`!
    let fetched_ids: std::collections::BTreeSet<_> = bob_store
        .list_blob_chunk_ids()
        .await
        .expect("bob ids")
        .into_iter()
        .collect();
    let expected_ids: std::collections::BTreeSet<_> = [
        root_ref.chunk_id(),
        mid_ref.chunk_id(),
        l1_ref.chunk_id(),
        descs[5].chunk_id(),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        fetched_ids, expected_ids,
        "range seek must pull ONLY intersecting Merkle branch path + target leaf chunk"
    );

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
    let _ = alice_fab;
}

#[tokio::test]
async fn intermittent_peer_sync_skips_full_tree_closure_and_pulls_range_on_demand() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(99, 1_700_000_000_000));

    let (alice_u, alice_d, alice_ep, alice_store, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [5; 32], [55; 32], [105; 32], [205; 32]).await;

    // Boot Bob as `StorageClass::Intermittent` (Web PWA / Mobile thin client).
    let bob_u = UserIdentity::from_seed([6; 32]);
    let bob_d = DeviceIdentity::from_seed(bob_u.user_id(), [66; 32]);
    let bob_ep = EndpointId::from_bytes([106; 32]);
    let bob_store = Arc::new(InMemoryRawStore::new());
    let bob_node = LocalNode::boot_from_store(
        bob_d.clone(),
        hub.register_endpoint(bob_ep),
        Arc::clone(&bob_store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([206; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot bob");
    let bob_uc = UserControlRecordV1::sign_genesis(
        &bob_u,
        UserControlOp::AuthorizeDevice {
            device: bob_d.device_id(),
            hpke_pubkey: bob_d.hpke_public_key(),
        },
    );
    bob_node.apply_user_control(bob_uc).await.expect("bob uc");
    let bob_fab = FabricNode::boot(
        Arc::clone(&bob_node),
        PeerCaps::new(
            StorageClass::Intermittent,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot bob fabric");
    let bob_tasks = bob_fab.spawn_handlers();
    bob_fab.add_peer(alice_ep);
    alice_fab.add_peer(bob_ep);

    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        bob_node.apply_user_control(uc).await.expect("b a uc");
    }
    for uc in bob_node
        .user_control_records(bob_u.user_id())
        .expect("b uc")
    {
        alice_node.apply_user_control(uc).await.expect("a b uc");
    }

    let dom = AccessDomainId::from_bytes([0xBB; 32]);
    let secret = PhaseSecret::from_bytes([0xCC; 32]);
    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_u.user_id(), GrantableRole::Editor);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("alice dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("alice secret");
    let _ = bob_node.apply_domain_control(d_gen).await.expect("bob dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("bob secret");

    // Create BOTH a small Inline blob (chat image) AND a Height-3 Tree blob (large video) on Alice.
    let index = DomainIndexKey::derive_from_phase_secret(dom, &secret);
    let inline_bytes = b"chat-thumbnail-inline-blob".to_vec();
    let inline_sealed = seal_chunk(
        &index,
        &inline_bytes,
        BlobCompressionPolicy::Off,
        |_| None,
        [0xE1; 32],
        ObjectNonce::from_bytes([0xE2; 24]),
    )
    .expect("seal inline");
    let (Some(inline_obj), inline_desc) = inline_sealed.into_parts() else {
        panic!("fresh inline");
    };
    alice_store
        .put_blob_chunk(
            inline_desc.chunk_id(),
            Bytes::from(inline_obj.to_canonical_bytes()),
        )
        .await
        .expect("put inline");
    let inline_blob = BlobRef::new(dom, vec![inline_desc.clone()]).expect("inline ref");
    let inline_payload = RecordPayloadV1::External(inline_blob.clone());
    let inline_gen = ObjectGenesisV1 {
        type_id: TypeId::new("sys.inlineimg").expect("type"),
        creator_user: alice_d.user_id(),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::default(),
        initial_content_root: Some(inline_payload.content_root()),
        creation_nonce: [0xE3; 32],
    };
    let inline_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: inline_gen.derive_object_id(dom),
            author: alice_d.device_ref(),
            policy_phase: phase_id,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::default(),
        },
        &RecordPlaintextV1::genesis(
            StorageEpoch(1),
            inline_gen,
            Some(inline_payload),
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(inline_blob.clone())]).expect("r"),
        )
        .expect("pt"),
        &secret,
        ObjectNonce::from_bytes([0xE4; 24]),
        &alice_d,
    )
    .expect("seal inline rec");
    alice_node
        .admit_record_with_fabric_ops(
            inline_rec,
            node_substrate::AdmissionOrigin::Local,
            Vec::new(),
        )
        .await
        .expect("admit inline");

    let mut descs = Vec::new();
    let mut expected_bytes = Vec::new();
    for i in 0u8..8 {
        let pt = vec![i.wrapping_mul(31).wrapping_add(11); 8192];
        let sealed = seal_chunk(
            &index,
            &pt,
            BlobCompressionPolicy::Off,
            |_| None,
            [i + 0x51; 32],
            ObjectNonce::from_bytes([i + 0x61; 24]),
        )
        .expect("seal");
        let (Some(obj), desc) = sealed.into_parts() else {
            panic!("fresh");
        };
        alice_store
            .put_blob_chunk(desc.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
            .await
            .expect("put data");
        descs.push(desc);
        expected_bytes.extend_from_slice(&pt);
    }
    let (l0_obj, l0_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Leaf(descs[0..4].to_vec()),
        [0x71; 32],
        ObjectNonce::from_bytes([0x81; 24]),
    )
    .expect("l0");
    let (l1_obj, l1_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Leaf(descs[4..8].to_vec()),
        [0x72; 32],
        ObjectNonce::from_bytes([0x82; 24]),
    )
    .expect("l1");
    let (mid_obj, mid_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Internal(vec![l0_ref.clone(), l1_ref.clone()]),
        [0x73; 32],
        ObjectNonce::from_bytes([0x83; 24]),
    )
    .expect("mid");
    let (root_obj, root_ref) = seal_manifest_branch(
        dom,
        &ManifestBranchNodeV1::Internal(vec![mid_ref.clone()]),
        [0x74; 32],
        ObjectNonce::from_bytes([0x84; 24]),
    )
    .expect("root");
    for (obj, bref) in [
        (&l0_obj, &l0_ref),
        (&l1_obj, &l1_ref),
        (&mid_obj, &mid_ref),
        (&root_obj, &root_ref),
    ] {
        alice_store
            .put_blob_chunk(bref.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
            .await
            .expect("put branch");
    }
    let tree_blob = BlobRef::from_tree(dom, root_ref.clone()).expect("tree");
    let tree_payload = RecordPayloadV1::External(tree_blob.clone());
    let tree_gen = ObjectGenesisV1 {
        type_id: TypeId::new("sys.treevideo").expect("type"),
        creator_user: alice_d.user_id(),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::default(),
        initial_content_root: Some(tree_payload.content_root()),
        creation_nonce: [0x91; 32],
    };
    let tree_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: tree_gen.derive_object_id(dom),
            author: alice_d.device_ref(),
            policy_phase: phase_id,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::default(),
        },
        &RecordPlaintextV1::genesis(
            StorageEpoch(2),
            tree_gen,
            Some(tree_payload),
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(tree_blob.clone())]).expect("r"),
        )
        .expect("pt"),
        &secret,
        ObjectNonce::from_bytes([0x92; 24]),
        &alice_d,
    )
    .expect("seal tree rec");
    alice_node
        .admit_record_with_fabric_ops(tree_rec, node_substrate::AdmissionOrigin::Local, Vec::new())
        .await
        .expect("admit tree");

    // Bob (`Intermittent`) runs full `sync_with_peer`: MUST pull inline blob + ONLY tree root (2 chunks),
    // NEVER pulling the 11 inner branches & data chunks of the Tree blob!
    bob_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("bob intermittent sync");
    let after_sync: std::collections::BTreeSet<_> = bob_store
        .list_blob_chunk_ids()
        .await
        .expect("bob ids")
        .into_iter()
        .collect();
    let expected_after_sync: std::collections::BTreeSet<_> =
        [inline_desc.chunk_id(), root_ref.chunk_id()]
            .into_iter()
            .collect();
    assert_eq!(
        after_sync, expected_after_sync,
        "Intermittent sync MUST pull inline blobs + tree root only (never full tree data closure)"
    );
    assert_eq!(
        bob_fab
            .read_blob_range(&inline_blob, 0, inline_bytes.len() as u64)
            .await
            .expect("inline immediately readable locally"),
        inline_bytes
    );

    // Seeking into chunk #2 of the Tree blob transparently pulls ONLY mid + l0 + data[2]!
    let off = 2 * 8192 + 77;
    let len = 128;
    let slice = bob_fab
        .read_blob_range(&tree_blob, off as u64, len as u64)
        .await
        .expect("on-demand tree range read");
    assert_eq!(slice.as_slice(), &expected_bytes[off..(off + len)]);
    let after_seek: std::collections::BTreeSet<_> = bob_store
        .list_blob_chunk_ids()
        .await
        .expect("bob ids after seek")
        .into_iter()
        .collect();
    let expected_after_seek: std::collections::BTreeSet<_> = [
        inline_desc.chunk_id(),
        root_ref.chunk_id(),
        mid_ref.chunk_id(),
        l0_ref.chunk_id(),
        descs[2].chunk_id(),
    ]
    .into_iter()
    .collect();
    assert_eq!(after_seek, expected_after_seek);

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
}
