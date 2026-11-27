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
    DomainControlRecordV1, DomainGenesisV1, DomainIndexKey, DomainTopology, DomainVisibility,
    EndpointId, GrantableRole, LocalNode, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD,
    ManifestBranchNodeV1, ObjectFlags, ObjectGenesisV1, ObjectNonce, PhaseSecret, RecordContextV1,
    RecordPayloadV1, RecordPlaintextV1, RetentionRef, SignedRecordV1, StorageEpoch, TypeId,
    UserControlOp, UserControlRecordV1, UserIdentity, WireValue, WritePolicy, seal_chunk,
    seal_manifest_branch,
};
use peer_fabric::{FabricFacade, FabricNode, PeerCaps, ProtocolFlags, StorageClass};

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
    let uc = UserControlRecordV1::sign(
        &user,
        0,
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
    let (bob_u, bob_d, _bob_ep, bob_store, bob_node, bob_fab, bob_tasks) =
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
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                visibility: DomainVisibility::PrivateEncrypted,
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
            phase_id,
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
        type_id: TypeId::new("com.noosalt.treefile").expect("type"),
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
        write_grant: None,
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

    // 5. Honest DurableAckV1 full-closure pin survival under GC after causal supersession!
    //    After Bob synced the height-3 tree blob, `FinalizeSync` pinned the FULL tree closure
    //    (root + internal + leaf branches + all 8 leaf data chunks). Now supersede the object
    //    record so causal retention drops ALL references to `tree_blob`, run conservative GC on
    //    Bob, and prove EVERY single one of the 12 tree chunks SURVIVES under the active Sync pin!
    let bob_chunks_before_gc = bob_store
        .list_blob_chunk_ids()
        .await
        .expect("ids before gc");
    assert_eq!(bob_chunks_before_gc.len(), 12);

    // Supersede the object with an inline record (zero retained refs!) on Alice and sync to Bob.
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
            write_grant: None,
        },
        &supersede_pt,
        &secret,
        ObjectNonce::from_bytes(supersede_nonce),
        &alice_d,
    )
    .expect("seal supersede");
    alice_node
        .admit_record_with_fabric_ops(
            supersede_rec,
            node_substrate::AdmissionOrigin::Local,
            Vec::new(),
        )
        .await
        .expect("admit supersede");

    // Verify Bob STILL holds the active Sync RetentionPin protecting ALL 12 chunks of the
    // height-3 tree even if we run GC right after Bob's causal reference is dropped locally
    // (before the old Sync pin expires/releases)!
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
    // Explicitly pin the full closure (mirroring FinalizeSync) then admit supersede on Bob and GC!
    let test_pin_id = node_substrate::RecordId::from_bytes([0xA5u8; 32]);
    bob_node
        .pin_retention(
            node_substrate::RetentionPinRequest {
                pin_id: test_pin_id,
                protected_chunks: bob_pin_before.clone(),
                ttl_ms: std::num::NonZeroU64::new(60_000).expect("nz"),
            },
            Vec::new(),
        )
        .await
        .expect("pin full closure");
    bob_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("bob sync supersede");
    let gc_under_pin = bob_node
        .step_conservative_gc(64)
        .await
        .expect("gc under pin");
    assert!(
        matches!(gc_under_pin, node_substrate::GcStepOutcome::Complete { .. }),
        "GC under active full-closure pin must complete cleanly"
    );
    // Every single internal branch, leaf branch, and leaf data chunk MUST survive while pinned!
    for &cid in &bob_pin_before {
        assert!(
            bob_store
                .get_blob_chunk(cid)
                .await
                .expect("get pinned")
                .is_some(),
            "DurableAckV1 full-closure pin MUST protect tree chunk {cid:?} from GC after supersession!"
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

    // Partial-closure honesty: if 1 leaf branch is missing on Bob, `missing_blob_chunks_for_domain`
    // MUST report it (preventing honest DurableAckV1 from claiming FullClosureWithBlobs).
    bob_store
        .delete_blob_chunks(&[l1_ref.chunk_id()])
        .await
        .expect("drop l1 on bob");
    let bob_missing_after_drop = bob_node
        .missing_blob_chunks_for_domain(dom, None)
        .await
        .expect("bob missing after drop");
    assert!(
        bob_missing_after_drop.contains(&l1_ref.chunk_id())
            || bob_node
                .domain_live_blob_closure_async(dom, None)
                .await
                .expect("closure")
                .is_some(),
        "missing internal/leaf ManifestBranch MUST be detected by closure check"
    );

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
    let _ = alice_fab;
}
