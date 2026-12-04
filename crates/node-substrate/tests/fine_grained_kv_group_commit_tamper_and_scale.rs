//! Adversarial & scalability test suite for the fine-grained normalized ACID KV substrate:
//! 1. Deterministic Group Commit coalescing across 48 concurrent Local + Remote callers with per-record FabricKvOps.
//! 2. Offline row-level AEAD / MAC tamper & cross-object row transplant rejection (`NS_OBJECTS`, `NS_RECORDS`, `NS_PHASE_SECRETS`).
//! 3. Tiny bounded LRU cache (`max_cached_objects = 2, max_cached_records = 4`) correctness under heavy thrashing + crash reboot.
//! 4. Linear storage version gate enforcement (`version = 1`, future downgrade rejection, unversioned non-empty rejection).
//! 5. High-object-count scaling (> 1,500 independent `NS_OBJECTS` rows) with instant cold reboot and O(1) point queries.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use node_substrate::hal::{
    BlobChunkId, EnvPort, HalError, KeyPort, KeyRange, KvNamespace, KvWriteOp, RawNetPort,
    RawStorePort, encode_storage_version,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy,
    BlobRef, BoundedCanonicalSet, CachePolicy, DagPolicy, DeviceIdentity, DomainControlId,
    DomainControlRecordV1, DomainGenesisV1, DomainIndexKey, DomainTopology, EndpointId, FabricKvOp,
    InlinePayload, LocalNode, ManifestBranchNodeV1, MemoryReplica, NodeError, ObjectFlags,
    ObjectGenesisV1, ObjectId, ObjectNonce, ObjectRecordPageLimit, ObjectRecordQuery, PhaseSecret,
    RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, RefScope, RetentionRef,
    ScanDirection, SignedRecordV1, SubkeyClaimV1, SubkeyOriginQuery, TipsPageLimit, TipsQuery,
    TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WireValue, WritePolicy, seal_chunk,
    seal_manifest_branch,
};
use replica_kernel::SealedChunk;

const NS_META: KvNamespace = KvNamespace::Kernel(0);
const NS_PHASE_SECRETS: KvNamespace = KvNamespace::Kernel(3);
const NS_OBJECTS: KvNamespace = KvNamespace::Kernel(4);
const NS_RECORDS: KvNamespace = KvNamespace::Kernel(5);
const NS_SEALED_LOCAL_KV: KvNamespace = KvNamespace::Kernel(13);
const NS_OBJECT_TIPS: KvNamespace = KvNamespace::Kernel(16);
const NS_OBJECT_ACTIVE_REFS: KvNamespace = KvNamespace::Kernel(17);

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = pin!(fut);
    for _ in 0..500_000 {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("deterministic LocalNode future did not resolve within step bound");
}

fn join_all<T>(mut futs: Vec<Pin<Box<dyn Future<Output = T>>>>) -> Vec<T> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut results: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    for _ in 0..500_000 {
        let mut remaining = 0usize;
        for (i, fut) in futs.iter_mut().enumerate() {
            if results[i].is_some() {
                continue;
            }
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(val) => results[i] = Some(val),
                Poll::Pending => remaining += 1,
            }
        }
        if remaining == 0 {
            return results
                .into_iter()
                .map(|opt| opt.expect("completed"))
                .collect();
        }
    }
    panic!("deterministic join_all did not complete within step bound");
}

struct NodeFixture {
    user: UserIdentity,
    device: DeviceIdentity,
    dom_id: AccessDomainId,
    phase0: DomainControlId,
    secret0: PhaseSecret,
    store: InMemoryRawStore,
    key_seed: [u8; 32],
    env: Arc<DeterministicEnv>,
    net_hub: Arc<InMemoryNetHub>,
    endpoint: EndpointId,
    node: Arc<LocalNode>,
}

fn setup_fixture(seed: u8) -> NodeFixture {
    let user = UserIdentity::from_seed([seed; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [seed.wrapping_add(1); 32]);
    let endpoint = EndpointId::from_bytes([seed.wrapping_add(2); 32]);
    let key_seed = [seed.wrapping_add(3); 32];
    let net_hub = Arc::new(InMemoryNetHub::default());
    let net = net_hub.register_endpoint(endpoint);
    let store = InMemoryRawStore::default();
    let env = Arc::new(DeterministicEnv::new(u64::from(seed), 1_700_000_000_000));

    let node = block_on(LocalNode::boot_from_store(
        device.clone(),
        net as Arc<dyn RawNetPort>,
        Arc::new(store.clone()) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .expect("boot node");

    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: device.device_id(),
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    block_on(node.apply_user_control(uc)).expect("uc");

    let dom_id = AccessDomainId::from_bytes([seed.wrapping_add(4); 32]);
    let secret0 = PhaseSecret::from_bytes([seed.wrapping_add(5); 32]);
    let dc_gen = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: dom_id,
            topology: DomainTopology::Root,
            founder: user.user_id(),
        },
        BTreeMap::new(),
        node_substrate::derive_phase_secret_commit(dom_id, &secret0),
        None,
        &device,
    );
    let phase0 = block_on(node.apply_domain_control(dc_gen)).expect("dc_gen");
    block_on(node.register_phase_secret(dom_id, phase0, secret0.clone())).expect("phase secret");

    NodeFixture {
        user,
        device,
        dom_id,
        phase0,
        secret0,
        store,
        key_seed,
        env,
        net_hub,
        endpoint,
        node,
    }
}

fn make_inline_genesis(f: &NodeFixture, seq: u32) -> (ObjectId, SignedRecordV1) {
    let mut nonce = [0u8; 32];
    nonce[..4].copy_from_slice(&seq.to_le_bytes());
    let payload = RecordPayloadV1::Inline(
        InlinePayload::new(format!("payload-{seq}").into_bytes()).expect("inline"),
    );
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.note@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: f.user.user_id(),
        creation_nonce: nonce,
        initial_content_root: Some(payload.content_root()),
    };
    let oid = spec.derive_object_id(f.dom_id);
    let pt =
        RecordPlaintextV1::genesis(spec, Some(payload), BoundedCanonicalSet::empty()).expect("pt");
    let mut enc_nonce = [0u8; 24];
    enc_nonce[..4].copy_from_slice(&seq.to_le_bytes());
    let rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::empty(),
        },
        &pt,
        &f.secret0,
        ObjectNonce::from_bytes(enc_nonce),
        &f.device,
    )
    .expect("seal");
    (oid, rec)
}

fn make_inline_append(
    f: &NodeFixture,
    oid: ObjectId,
    parent: RecordId,
    seq: u32,
) -> SignedRecordV1 {
    let payload = RecordPayloadV1::Inline(
        InlinePayload::new(format!("append-{seq}").into_bytes()).expect("inline"),
    );
    let pt = RecordPlaintextV1::append(None, payload, BoundedCanonicalSet::empty()).expect("pt");
    let mut enc_nonce = [0xA5u8; 24];
    enc_nonce[..4].copy_from_slice(&seq.to_le_bytes());
    SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::singleton(parent).expect("parent"),
        },
        &pt,
        &f.secret0,
        ObjectNonce::from_bytes(enc_nonce),
        &f.device,
    )
    .expect("seal append")
}

type AdmitFut = Pin<Box<dyn Future<Output = Result<AcceptOutcome, NodeError>>>>;

#[test]
fn group_commit_coalesces_concurrent_mixed_origin_admissions_atomically() {
    let f = setup_fixture(0x21);
    let mut futs: Vec<AdmitFut> = Vec::new();
    let mut expected_rids = BTreeSet::new();

    for i in 0u32..48 {
        let (_, rec) = make_inline_genesis(&f, i);
        let rid = rec.record_id();
        expected_rids.insert(rid);
        let node = Arc::clone(&f.node);
        let origin = if i % 2 == 0 {
            AdmissionOrigin::Local
        } else {
            AdmissionOrigin::Remote
        };
        let fabric_key = format!("cursor-{i}").into_bytes();
        let fabric_val = Bytes::copy_from_slice(rid.as_bytes());
        futs.push(Box::pin(async move {
            node.admit_record_with_fabric_ops(
                rec,
                origin,
                vec![FabricKvOp::Put {
                    bucket: 0,
                    key: fabric_key,
                    value: fabric_val,
                }],
            )
            .await
        }));
    }

    let results = join_all(futs);
    for res in results {
        assert!(matches!(
            res.expect("admit"),
            AcceptOutcome::Admitted { .. }
        ));
    }

    let persisted = block_on(f.node.domain_record_ids_in_scope_async(f.dom_id, None)).expect("ids");
    assert_eq!(persisted, expected_rids);

    // Verify every paired FabricKvOp committed atomically alongside its record.
    let fkv = f.node.fabric_kv();
    for i in 0u32..48 {
        let val = block_on(fkv.get(0, format!("cursor-{i}").as_bytes())).expect("fkv get");
        assert!(val.is_some(), "paired FabricKvOp for item {i} missing");
    }
}

#[test]
fn offline_row_tamper_and_cross_object_row_transplant_are_rejected_fail_closed() {
    let f = setup_fixture(0x33);
    let (oid_a, rec_a) = make_inline_genesis(&f, 1);
    let (oid_b, rec_b) = make_inline_genesis(&f, 2);
    let rid_a = rec_a.record_id();
    let rid_b = rec_b.record_id();

    let outcomes = block_on(f.node.admit_record_batch(
        vec![rec_a, rec_b],
        AdmissionOrigin::Local,
        Vec::new(),
    ))
    .expect("batch");
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, AcceptOutcome::Admitted { .. }))
    );

    let mut head_key_a = Vec::with_capacity(64);
    head_key_a.extend_from_slice(f.dom_id.as_bytes());
    head_key_a.extend_from_slice(oid_a.as_bytes());
    let mut head_key_b = Vec::with_capacity(64);
    head_key_b.extend_from_slice(f.dom_id.as_bytes());
    head_key_b.extend_from_slice(oid_b.as_bytes());

    let mut rec_key_a = Vec::with_capacity(96);
    rec_key_a.extend_from_slice(f.dom_id.as_bytes());
    rec_key_a.extend_from_slice(oid_a.as_bytes());
    rec_key_a.extend_from_slice(rid_a.as_bytes());
    let mut rec_key_b = Vec::with_capacity(96);
    rec_key_b.extend_from_slice(f.dom_id.as_bytes());
    rec_key_b.extend_from_slice(oid_b.as_bytes());
    rec_key_b.extend_from_slice(rid_b.as_bytes());

    // 1. Corrupt 1 bit inside `NS_OBJECTS[(dom, oid_a)]` AEAD ciphertext -> reboot & read MUST fail closed.
    let store_tamper_head = f.store.crash_and_recover();
    let mut raw_head = block_on(store_tamper_head.get(NS_OBJECTS, &head_key_a))
        .expect("get")
        .expect("head exists")
        .to_vec();
    let last_idx = raw_head.len() - 1;
    raw_head[last_idx] ^= 0x01;
    block_on(store_tamper_head.commit_batch(vec![KvWriteOp::Put {
        ns: NS_OBJECTS,
        key: head_key_a.clone(),
        value: Bytes::from(raw_head),
    }]))
    .expect("inject tamper");
    block_on(store_tamper_head.flush_durable()).expect("flush");

    let net2 = f.net_hub.register_endpoint(f.endpoint);
    let node_tamper_head = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net2 as Arc<dyn RawNetPort>,
        Arc::new(store_tamper_head) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("cold boot only scans controls");
    let err = block_on(node_tamper_head.load_object_head_async(f.dom_id, oid_a))
        .expect_err("tampered object head must fail closed");
    assert!(matches!(
        err,
        NodeError::Hal(HalError::Corrupt(_)) | NodeError::Kernel(_)
    ));

    // 2. Transplant valid `NS_OBJECTS[(dom, oid_b)]` bytes onto `oid_a`'s key -> AAD mismatch MUST fail closed!
    let store_transplant = f.store.crash_and_recover();
    let head_bytes_b = block_on(store_transplant.get(NS_OBJECTS, &head_key_b))
        .expect("get b")
        .expect("b exists");
    block_on(store_transplant.commit_batch(vec![KvWriteOp::Put {
        ns: NS_OBJECTS,
        key: head_key_a,
        value: head_bytes_b,
    }]))
    .expect("transplant head");
    block_on(store_transplant.flush_durable()).expect("flush");

    let net3 = f.net_hub.register_endpoint(f.endpoint);
    let node_transplant = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net3 as Arc<dyn RawNetPort>,
        Arc::new(store_transplant) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("boot");
    assert!(matches!(
        block_on(node_transplant.load_object_head_async(f.dom_id, oid_a)),
        Err(NodeError::Hal(HalError::Corrupt(_)))
    ));

    // 3. Transplant valid `NS_RECORDS[(dom, oid_b, rid_b)]` onto `NS_RECORDS[(dom, oid_a, rid_a)]` -> MAC/key mismatch MUST fail closed!
    let store_rec_tamper = f.store.crash_and_recover();
    let rec_bytes_b = block_on(store_rec_tamper.get(NS_RECORDS, &rec_key_b))
        .expect("get rec b")
        .expect("rec b exists");
    block_on(store_rec_tamper.commit_batch(vec![KvWriteOp::Put {
        ns: NS_RECORDS,
        key: rec_key_a,
        value: rec_bytes_b,
    }]))
    .expect("transplant rec");
    block_on(store_rec_tamper.flush_durable()).expect("flush");

    let net4 = f.net_hub.register_endpoint(f.endpoint);
    let node_rec_tamper = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net4 as Arc<dyn RawNetPort>,
        Arc::new(store_rec_tamper) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("boot");
    assert!(matches!(
        block_on(node_rec_tamper.get_record_async(f.dom_id, rid_a)),
        Err(NodeError::Hal(HalError::Corrupt(_)))
    ));

    // 4. Corrupt `NS_PHASE_SECRETS` ciphertext -> cold boot MUST fail closed!
    let store_sec_tamper = f.store.crash_and_recover();
    let sec_page = block_on(store_sec_tamper.scan_range(
        NS_PHASE_SECRETS,
        KeyRange::default(),
        None,
        NonZeroU32::MIN,
    ))
    .expect("scan sec");
    let (sec_key, sec_val) = sec_page.entries().first().expect("sec row").clone();
    let mut raw_sec = sec_val.to_vec();
    let end = raw_sec.len() - 1;
    raw_sec[end] ^= 0x80;
    block_on(store_sec_tamper.commit_batch(vec![KvWriteOp::Put {
        ns: NS_PHASE_SECRETS,
        key: sec_key,
        value: Bytes::from(raw_sec),
    }]))
    .expect("tamper sec");
    block_on(store_sec_tamper.flush_durable()).expect("flush");

    let net5 = f.net_hub.register_endpoint(f.endpoint);
    let boot_err = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net5 as Arc<dyn RawNetPort>,
        Arc::new(store_sec_tamper) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .err()
    .expect("corrupt phase secret row must fail cold boot");
    assert!(matches!(boot_err, NodeError::Kernel(_) | NodeError::Hal(_)));
}

#[test]
fn tiny_lru_cache_eviction_matches_memory_replica_across_appends_and_reboots() {
    let f = setup_fixture(0x55);
    f.node
        .set_cache_policy(CachePolicy {
            max_cached_objects: 2,
            max_cached_records: 4,
        })
        .expect("set tiny lru");

    let mut oracle = MemoryReplica::default();
    for uc in f.node.all_user_controls().expect("uc") {
        oracle.apply_user_control(uc).expect("oracle uc");
    }
    for dc in f.node.domain_control_records(f.dom_id).expect("dc") {
        oracle.apply_domain_control(dc).expect("oracle dc");
    }
    oracle
        .register_phase_secret(f.dom_id, f.phase0, f.secret0.clone())
        .expect("oracle sec");

    let mut object_tips: Vec<(ObjectId, RecordId)> = Vec::new();
    for i in 0u32..16 {
        let (oid, gen_rec) = make_inline_genesis(&f, i);
        let tip = gen_rec.record_id();
        let o1 = oracle.accept_record(gen_rec.clone(), AdmissionOrigin::Local);
        let o2 = block_on(f.node.admit_record_with_fabric_ops(
            gen_rec,
            AdmissionOrigin::Local,
            Vec::new(),
        ))
        .expect("admit gen");
        assert_eq!(o1, o2);
        object_tips.push((oid, tip));
    }

    let mut seq = 100u32;
    for _round in 0..4 {
        for (oid, tip) in &mut object_tips {
            seq += 1;
            let app = make_inline_append(&f, *oid, *tip, seq);
            let new_tip = app.record_id();
            let o1 = oracle.accept_record(app.clone(), AdmissionOrigin::Local);
            let o2 = block_on(f.node.admit_record_with_fabric_ops(
                app,
                AdmissionOrigin::Local,
                Vec::new(),
            ))
            .expect("admit app");
            assert_eq!(o1, o2);
            *tip = new_tip;
        }
    }

    let reboot_store = f.store.crash_and_recover();
    let net2 = f.net_hub.register_endpoint(f.endpoint);
    let rebooted = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net2 as Arc<dyn RawNetPort>,
        Arc::new(reboot_store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("reboot");
    rebooted
        .set_cache_policy(CachePolicy {
            max_cached_objects: 1,
            max_cached_records: 2,
        })
        .expect("tiny lru post-reboot");

    for (oid, _) in &object_tips {
        let oracle_head = oracle.object_head(f.dom_id, *oid).expect("oracle head");
        let page = block_on(rebooted.read_tips(TipsQuery {
            domain: f.dom_id,
            object: *oid,
            cursor: None,
            limit: TipsPageLimit::DEFAULT,
        }))
        .expect("read tips");
        let got_tips: BTreeSet<_> = page.items().iter().map(|s| s.record_id).collect();
        assert_eq!(&got_tips, oracle_head.tips());
        let recs = block_on(rebooted.object_records_async(f.dom_id, *oid)).expect("obj recs");
        assert_eq!(recs.len() as u64, oracle_head.admitted_count());
    }
}

#[test]
fn storage_version_gate_enforces_v1_and_rejects_future_or_unversioned_stores() {
    let hub = Arc::new(InMemoryNetHub::default());
    let env = Arc::new(DeterministicEnv::new(7, 1_700_000_000_000));
    let key = Arc::new(InMemoryKey::from_seed([0x77; 32]));
    let ep = EndpointId::from_bytes([0x88; 32]);

    // 1. Future version 2 -> VersionTooNew.
    let future_store = InMemoryRawStore::default();
    block_on(future_store.commit_batch(vec![KvWriteOp::Put {
        ns: NS_META,
        key: b"kernel_store_version".to_vec(),
        value: Bytes::copy_from_slice(&encode_storage_version(NonZeroU64::new(2).expect("v2"))),
    }]))
    .expect("write v2");
    block_on(future_store.flush_durable()).expect("flush");
    let err = block_on(LocalNode::open_store(
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(future_store) as Arc<dyn RawStorePort>,
        Arc::clone(&key) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .err()
    .expect("v2 must be rejected");
    assert!(matches!(
        err,
        NodeError::Hal(HalError::VersionTooNew { .. })
    ));

    // 2. Non-empty store missing version header -> Corrupt.
    let unversioned_store = InMemoryRawStore::default();
    block_on(unversioned_store.commit_batch(vec![KvWriteOp::Put {
        ns: NS_OBJECTS,
        key: vec![1; 64],
        value: Bytes::from_static(b"legacy"),
    }]))
    .expect("write legacy");
    block_on(unversioned_store.flush_durable()).expect("flush");
    let err2 = block_on(LocalNode::open_store(
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(unversioned_store) as Arc<dyn RawStorePort>,
        Arc::clone(&key) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .err()
    .expect("unversioned non-empty store must fail closed");
    assert!(matches!(err2, NodeError::Hal(HalError::Corrupt(_))));

    // 3. Non-empty store with ONLY a row in NS_SEALED_LOCAL_KV missing version -> Corrupt.
    let unversioned_local_kv = InMemoryRawStore::default();
    block_on(unversioned_local_kv.commit_batch(vec![KvWriteOp::Put {
        ns: NS_SEALED_LOCAL_KV,
        key: b"orphan".to_vec(),
        value: Bytes::from_static(b"data"),
    }]))
    .expect("write local kv");
    block_on(unversioned_local_kv.flush_durable()).expect("flush");
    let err3 = block_on(LocalNode::open_store(
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(unversioned_local_kv) as Arc<dyn RawStorePort>,
        Arc::clone(&key) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .err()
    .expect("unversioned store with local kv must fail closed");
    assert!(matches!(err3, NodeError::Hal(HalError::Corrupt(_))));

    // 4. Non-empty store with ONLY a blob chunk and missing version -> Corrupt.
    let unversioned_blob_only = InMemoryRawStore::default();
    block_on(unversioned_blob_only.put_blob_chunk(
        BlobChunkId::from_bytes([0x5A; 32]),
        Bytes::from_static(b"blob-data"),
    ))
    .expect("put blob");
    block_on(unversioned_blob_only.flush_durable()).expect("flush");
    let err4 = block_on(LocalNode::open_store(
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(unversioned_blob_only) as Arc<dyn RawStorePort>,
        Arc::clone(&key) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .err()
    .expect("unversioned store with blob chunks must fail closed");
    assert!(matches!(err4, NodeError::Hal(HalError::Corrupt(_))));

    // 5. Versioned v1 store missing `store_id_v1` -> Corrupt (must never silently rotate store_id).
    let missing_store_id = InMemoryRawStore::default();
    block_on(missing_store_id.commit_batch(vec![KvWriteOp::Put {
        ns: NS_META,
        key: b"kernel_store_version".to_vec(),
        value: Bytes::copy_from_slice(&encode_storage_version(NonZeroU64::new(1).expect("v1"))),
    }]))
    .expect("write v1 without store_id");
    block_on(missing_store_id.flush_durable()).expect("flush");
    let err5 = block_on(LocalNode::open_store(
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(missing_store_id) as Arc<dyn RawStorePort>,
        Arc::clone(&key) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .err()
    .expect("versioned store missing store_id_v1 must fail closed");
    assert!(matches!(err5, NodeError::Hal(HalError::Corrupt(_))));
}

#[test]
fn scale_independent_objects_have_no_checkpoint_ceiling_and_instant_cold_boot() {
    let f = setup_fixture(0x99);
    const TOTAL_OBJECTS: u32 = 1_536;
    const BATCH_SIZE: u32 = 64;

    let mut sample_oids = Vec::new();
    for chunk_start in (0..TOTAL_OBJECTS).step_by(BATCH_SIZE as usize) {
        let mut batch = Vec::with_capacity(BATCH_SIZE as usize);
        for i in chunk_start..(chunk_start + BATCH_SIZE).min(TOTAL_OBJECTS) {
            let (oid, rec) = make_inline_genesis(&f, i);
            if i % 256 == 0 || i == TOTAL_OBJECTS - 1 {
                sample_oids.push((oid, rec.record_id()));
            }
            batch.push(rec);
        }
        let outcomes = block_on(f.node.admit_record_batch(
            batch,
            AdmissionOrigin::Local,
            Vec::new(),
        ))
        .expect("admit batch");
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o, AcceptOutcome::Admitted { .. }))
        );
    }

    let store_after = f.store.crash_and_recover();
    let net2 = f.net_hub.register_endpoint(f.endpoint);
    let rebooted = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net2 as Arc<dyn RawNetPort>,
        Arc::new(store_after) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("cold reboot");

    let all_ids = block_on(rebooted.domain_record_ids_in_scope_async(f.dom_id, None)).expect("ids");
    assert_eq!(all_ids.len(), TOTAL_OBJECTS as usize);

    for (oid, rid) in sample_oids {
        let head = block_on(rebooted.load_object_head_async(f.dom_id, oid))
            .expect("load head")
            .expect("head present");
        assert!(head.tips().contains(&rid));
        let rec = block_on(rebooted.get_record_async(f.dom_id, rid))
            .expect("get rec")
            .expect("rec present");
        assert_eq!(rec.0.record_id(), rid);
    }
}

#[test]
fn user_control_preemption_deletes_stale_tail_rows_so_cold_reboot_never_bricks() {
    let f = setup_fixture(0xA7);
    let stolen_dev = DeviceIdentity::from_seed(f.user.user_id(), [0xA8; 32]);
    let decoy_dev = DeviceIdentity::from_seed(f.user.user_id(), [0xA9; 32]);

    let uc0 = f.node.user_control_records(f.user.user_id()).expect("ucs")[0].clone();
    let uc1 = UserControlRecordV1::sign_next(
        &f.user,
        &uc0,
        UserControlOp::AuthorizeDevice {
            device: stolen_dev.device_id(),
            hpke_pubkey: stolen_dev.hpke_public_key(),
        },
    );
    let uc2_host = UserControlRecordV1::sign_next(
        &f.user,
        &uc1,
        UserControlOp::SetManagementHost {
            device: stolen_dev.device_id(),
        },
    );
    let stolen_3 = UserControlRecordV1::sign_by_device_with_prev(
        &stolen_dev,
        3,
        uc2_host.record_hash(),
        UserControlOp::AuthorizeDevice {
            device: decoy_dev.device_id(),
            hpke_pubkey: decoy_dev.hpke_public_key(),
        },
    );
    let root_preempt_3 = UserControlRecordV1::sign_next(
        &f.user,
        &uc2_host,
        UserControlOp::RetireDevice {
            device: stolen_dev.device_id(),
        },
    );
    let stolen_beacon = node_substrate::DeviceEndpointBeaconV1::sign(
        &stolen_dev,
        EndpointId::from_bytes([0xE1; 32]),
        0,
        Vec::new(),
    )
    .expect("beacon");

    block_on(f.node.apply_user_control(uc1)).expect("uc1");
    block_on(f.node.apply_user_control(uc2_host)).expect("uc2_host");
    assert!(block_on(f.node.apply_device_endpoint_beacon(stolen_beacon)).expect("apply beacon"));
    assert_eq!(
        f.node.device_endpoint(stolen_dev.device_ref()).expect("ep"),
        Some(EndpointId::from_bytes([0xE1; 32]))
    );
    block_on(f.node.apply_user_control(stolen_3)).expect("stolen_3");
    assert!(
        f.node
            .is_device_active(decoy_dev.device_ref())
            .expect("decoy active before preempt")
    );

    // RootKey retires stolen_dev concurrently at seq=3: preempts stolen_3's decoy authorization
    // AND automatically prunes stolen_dev's mutable endpoint beacon from NS_DEVICE_ENDPOINTS!
    block_on(f.node.apply_user_control(root_preempt_3)).expect("root preempt");
    assert!(
        !f.node
            .is_device_active(stolen_dev.device_ref())
            .expect("stolen retired")
    );
    assert!(
        !f.node
            .is_device_active(decoy_dev.device_ref())
            .expect("decoy preempted")
    );
    assert_eq!(
        f.node
            .device_endpoint(stolen_dev.device_ref())
            .expect("ep pruned"),
        None
    );

    // Cold reboot MUST replay the entire causal forest cleanly under (user, seq, record_hash) keys!
    let store_after = f.store.crash_and_recover();
    let net2 = f.net_hub.register_endpoint(f.endpoint);
    let rebooted = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net2 as Arc<dyn RawNetPort>,
        Arc::new(store_after) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("cold reboot after user control root preemption MUST succeed");

    let reloaded = rebooted
        .user_control_records(f.user.user_id())
        .expect("reloaded ucs");
    assert_eq!(reloaded.len(), 5);
    assert!(
        !rebooted
            .is_device_active(stolen_dev.device_ref())
            .expect("active check")
    );
    assert!(
        !rebooted
            .is_device_active(decoy_dev.device_ref())
            .expect("decoy check")
    );
    assert_eq!(
        rebooted
            .device_endpoint(stolen_dev.device_ref())
            .expect("ep check"),
        None
    );
}

#[test]
fn sharded_object_head_tips_height_index_tree_owner_and_o1_cold_boot_accounting() {
    let f = setup_fixture(0xB3);

    // 1. SubkeyAuthorOnly object with 120 concurrent subkey tips (tests sharded NS_OBJECT_TIPS,
    //    NS_OBJECT_ACTIVE_REFS, and NS_RECORD_SCOPE_INDEX pagination & tamper detection).
    let dir_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.dir@1").expect("tid"),
        write_policy: WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        },
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: f.user.user_id(),
        creation_nonce: [0xD1; 32],
        initial_content_root: None,
    };
    let dir_oid = dir_spec.derive_object_id(f.dom_id);
    let dir_gen = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: dir_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::empty(),
        },
        &RecordPlaintextV1::genesis(dir_spec, None, BoundedCanonicalSet::empty())
            .expect("dir gen pt"),
        &f.secret0,
        ObjectNonce::from_bytes([1; 24]),
        &f.device,
    )
    .expect("dir gen");
    let gen_rid = dir_gen.record_id();
    block_on(
        f.node
            .admit_record_with_fabric_ops(dir_gen, AdmissionOrigin::Local, Vec::new()),
    )
    .expect("admit dir gen");

    let mut expected_tips = BTreeSet::new();
    for i in 0u32..120 {
        let mut sk_nonce = [0u8; 32];
        sk_nonce[0..4].copy_from_slice(&i.to_be_bytes());
        let claim = SubkeyClaimV1 {
            owner_user: f.user.user_id(),
            nonce: sk_nonce,
        };
        let mut child_oid_raw = [0x40; 32];
        child_oid_raw[0..4].copy_from_slice(&i.to_be_bytes());
        let child_ref = RetentionRef::Object {
            domain: f.dom_id,
            object: ObjectId::from_bytes(child_oid_raw),
        };
        let mut r_nonce = [2u8; 24];
        r_nonce[0..4].copy_from_slice(&i.to_be_bytes());
        let rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: f.dom_id,
                object: dir_oid,
                author: f.device.device_ref(),
                policy_phase: f.phase0,
                parents: BoundedCanonicalSet::singleton(gen_rid).expect("p"),
            },
            &RecordPlaintextV1::append(
                Some(claim),
                RecordPayloadV1::Inline(
                    InlinePayload::from_slice(format!("entry-{i}").as_bytes()).expect("in"),
                ),
                BoundedCanonicalSet::singleton(child_ref).expect("ref"),
            )
            .expect("entry pt"),
            &f.secret0,
            ObjectNonce::from_bytes(r_nonce),
            &f.device,
        )
        .expect("entry rec");
        expected_tips.insert(rec.record_id());
        block_on(
            f.node
                .admit_record_with_fabric_ops(rec, AdmissionOrigin::Local, Vec::new()),
        )
        .expect("admit entry");
    }

    // Paginate `read_tips` across page size 17 and compare against `expected_tips`.
    let mut paged_tips = BTreeSet::new();
    let mut tip_cursor = None;
    loop {
        let page = block_on(f.node.read_tips(TipsQuery {
            domain: f.dom_id,
            object: dir_oid,
            cursor: tip_cursor,
            limit: TipsPageLimit::new(17).expect("17"),
        }))
        .expect("read_tips page");
        for item in page.items() {
            assert!(paged_tips.insert(item.record_id));
            assert_eq!(item.causal_height, 1);
        }
        match page.next_cursor() {
            Some(c) => tip_cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(paged_tips, expected_tips);

    // Paginate `query_subkey_origins_async` forward & backward across page size 19, and verify
    // `query_object_records_async` scoped lookups & O(1) `object_head_async`.
    let head_summary = block_on(f.node.object_head_async(f.dom_id, dir_oid))
        .expect("object_head_async")
        .expect("head present");
    assert_eq!(head_summary.admitted_count, 121);
    assert_eq!(head_summary.genesis_policy_phase, f.phase0);

    let all_recs = block_on(f.node.object_records_async(f.dom_id, dir_oid)).expect("all recs");
    assert_eq!(all_recs.len(), 121);
    let expected_origins: Vec<(u64, RecordId)> = all_recs
        .iter()
        .filter(|r| matches!(r.scope, RefScope::Subkey(_)))
        .map(|r| (r.causal_height, r.record_id))
        .collect();
    assert_eq!(expected_origins.len(), 120);

    let mut fwd_origins = Vec::new();
    let mut rec_cursor = None;
    loop {
        let page = block_on(f.node.query_subkey_origins_async(SubkeyOriginQuery {
            domain: f.dom_id,
            object: dir_oid,
            direction: ScanDirection::Forward,
            cursor: rec_cursor,
            limit: ObjectRecordPageLimit::new(19).expect("19"),
        }))
        .expect("query_subkey_origins_async forward");
        for item in page.items() {
            fwd_origins.push((item.origin_causal_height, item.origin_record_id));
            let scoped = block_on(f.node.query_object_records_async(ObjectRecordQuery {
                domain: f.dom_id,
                object: dir_oid,
                scope: RefScope::Subkey(item.subkey_id),
                direction: ScanDirection::Backward,
                cursor: None,
                limit: ObjectRecordPageLimit::new(4).expect("4"),
            }))
            .expect("scoped subkey records");
            assert_eq!(scoped.items().len(), 1);
            assert_eq!(scoped.items()[0].record_id, item.origin_record_id);
        }
        match page.next_cursor() {
            Some(c) => rec_cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(fwd_origins, expected_origins);

    let mut bwd_origins = Vec::new();
    let mut bwd_cursor = None;
    loop {
        let page = block_on(f.node.query_subkey_origins_async(SubkeyOriginQuery {
            domain: f.dom_id,
            object: dir_oid,
            direction: ScanDirection::Backward,
            cursor: bwd_cursor,
            limit: ObjectRecordPageLimit::new(19).expect("19"),
        }))
        .expect("query_subkey_origins_async backward");
        for item in page.items() {
            bwd_origins.push((item.origin_causal_height, item.origin_record_id));
        }
        match page.next_cursor() {
            Some(c) => bwd_cursor = Some(c),
            None => break,
        }
    }
    bwd_origins.reverse();
    assert_eq!(bwd_origins, expected_origins);

    // 2. Out-of-order Merkle B-tree manifest indexing: admit record BEFORE branch chunk arrives,
    //    then deliver branch chunk via `put_raw_blob_chunk` -> `domain_owns_blob_chunk_async`
    //    reports O(1) true for leaf data chunk and false for random probe, then false after supersession!
    let index_key = DomainIndexKey::derive_from_phase_secret(f.dom_id, &f.secret0);
    let SealedChunk::Fresh {
        object: leaf_obj,
        descriptor: leaf_desc,
        ..
    } = seal_chunk(
        &index_key,
        b"leaf-chunk-payload-bytes",
        BlobCompressionPolicy::Off,
        |_| None,
        node_substrate::ChunkKey::from_bytes([0x51; 32]),
        ObjectNonce::from_bytes([0x52; 24]),
    )
    .expect("seal leaf")
    else {
        panic!("expected fresh chunk");
    };
    let leaf_raw = Bytes::from(leaf_obj.to_canonical_bytes());
    let (branch_obj, root_ref) = seal_manifest_branch(
        f.dom_id,
        &ManifestBranchNodeV1::Leaf(vec![leaf_desc.clone()]),
        node_substrate::ChunkKey::from_bytes([0x53; 32]),
        ObjectNonce::from_bytes([0x54; 24]),
    )
    .expect("seal branch");
    let branch_raw = Bytes::from(branch_obj.to_canonical_bytes());
    let tree_blob = BlobRef::from_tree(f.dom_id, root_ref.clone()).expect("tree blob");

    let file_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: f.user.user_id(),
        creation_nonce: [0xF1; 32],
        initial_content_root: None,
    };
    let file_oid = file_spec.derive_object_id(f.dom_id);
    let file_gen = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: file_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::empty(),
        },
        &RecordPlaintextV1::genesis(file_spec, None, BoundedCanonicalSet::empty())
            .expect("file gen pt"),
        &f.secret0,
        ObjectNonce::from_bytes([0x61; 24]),
        &f.device,
    )
    .expect("file gen");
    let file_gen_rid = file_gen.record_id();
    let file_v1 = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: file_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::singleton(file_gen_rid).expect("p"),
        },
        &RecordPlaintextV1::append(
            None,
            RecordPayloadV1::External(tree_blob.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(tree_blob)).expect("ret"),
        )
        .expect("file v1 pt"),
        &f.secret0,
        ObjectNonce::from_bytes([0x62; 24]),
        &f.device,
    )
    .expect("file v1");
    let file_v1_rid = file_v1.record_id();
    block_on(
        f.node
            .admit_record_with_fabric_ops(file_gen, AdmissionOrigin::Local, Vec::new()),
    )
    .expect("admit file gen");
    block_on(
        f.node
            .admit_record_with_fabric_ops(file_v1, AdmissionOrigin::Local, Vec::new()),
    )
    .expect("admit file v1");

    // Root chunk is already owned via NS_BLOB_REFCOUNTS; branch arrives later via put_raw_blob_chunk.
    assert!(
        block_on(
            f.node
                .domain_owns_blob_chunk_async(f.dom_id, root_ref.chunk_id())
        )
        .expect("owns root")
    );
    block_on(
        f.node
            .put_raw_blob_chunk(root_ref.chunk_id(), branch_raw.clone()),
    )
    .expect("put branch");
    block_on(
        f.node
            .put_raw_blob_chunk(leaf_desc.chunk_id(), leaf_raw.clone()),
    )
    .expect("put leaf");
    assert!(
        block_on(
            f.node
                .domain_owns_blob_chunk_async(f.dom_id, leaf_desc.chunk_id())
        )
        .expect("owns leaf via NS_TREE_BLOB_OWNERS")
    );
    assert!(
        !block_on(
            f.node
                .domain_owns_blob_chunk_async(f.dom_id, BlobChunkId::from_bytes([0x9E; 32]))
        )
        .expect("random chunk not owned")
    );

    // Physical byte counter must match exact stored bytes across cold reboot!
    let expected_phys = (branch_raw.len() + leaf_raw.len()) as u64;
    assert_eq!(
        f.node.storage_stats().expect("stats").physical_bytes,
        expected_phys
    );
    let reboot_store = f.store.crash_and_recover();
    let rebooted = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        f.net_hub.register_endpoint(f.endpoint) as Arc<dyn RawNetPort>,
        Arc::new(reboot_store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("reboot");
    assert_eq!(
        rebooted
            .storage_stats()
            .expect("reboot stats")
            .physical_bytes,
        expected_phys
    );

    // Superseding file_v1 with an inline append must decrement NS_TREE_BLOB_OWNERS cleanly.
    let file_v2 = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: file_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::singleton(file_v1_rid).expect("p"),
        },
        &RecordPlaintextV1::append(
            None,
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"replaced").expect("in")),
            BoundedCanonicalSet::empty(),
        )
        .expect("file v2 pt"),
        &f.secret0,
        ObjectNonce::from_bytes([0x63; 24]),
        &f.device,
    )
    .expect("file v2");
    block_on(rebooted.admit_record_with_fabric_ops(file_v2, AdmissionOrigin::Local, Vec::new()))
        .expect("admit file v2");
    assert!(
        !block_on(rebooted.domain_owns_blob_chunk_async(f.dom_id, leaf_desc.chunk_id()))
            .expect("superseded leaf no longer owned")
    );

    // 3. Tampering a NS_OBJECT_TIPS MAC or NS_OBJECT_ACTIVE_REFS row MUST fail closed!
    let mut dir_prefix = Vec::with_capacity(64);
    dir_prefix.extend_from_slice(f.dom_id.as_bytes());
    dir_prefix.extend_from_slice(dir_oid.as_bytes());

    let store_tip_tamper = f.store.crash_and_recover();
    let tip_rows = block_on(store_tip_tamper.scan_range(
        NS_OBJECT_TIPS,
        KeyRange {
            prefix: dir_prefix.clone(),
        },
        None,
        NonZeroU32::new(1).expect("nz"),
    ))
    .expect("scan tips");
    let (tip_k, mut tip_v) = tip_rows.entries()[0].clone();
    let mut corrupt_tip = tip_v.to_vec();
    corrupt_tip[0] ^= 0xFF;
    tip_v = Bytes::from(corrupt_tip);
    block_on(store_tip_tamper.commit_batch(vec![KvWriteOp::Put {
        ns: NS_OBJECT_TIPS,
        key: tip_k,
        value: tip_v,
    }]))
    .expect("tamper tip");
    block_on(store_tip_tamper.flush_durable()).expect("flush");
    let tampered_node = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        f.net_hub
            .register_endpoint(EndpointId::from_bytes([0xB4; 32])) as Arc<dyn RawNetPort>,
        Arc::new(store_tip_tamper) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("boot tampered tip node");
    let tip_err = block_on(tampered_node.read_tips(TipsQuery {
        domain: f.dom_id,
        object: dir_oid,
        cursor: None,
        limit: TipsPageLimit::DEFAULT,
    }))
    .expect_err("tampered tip MAC must fail closed");
    assert!(matches!(tip_err, NodeError::Hal(HalError::Corrupt(_))));

    let store_ref_tamper = f.store.crash_and_recover();
    let ref_rows = block_on(store_ref_tamper.scan_range(
        NS_OBJECT_ACTIVE_REFS,
        KeyRange { prefix: dir_prefix },
        None,
        NonZeroU32::new(1).expect("nz"),
    ))
    .expect("scan refs");
    let (ref_k, ref_v) = ref_rows.entries()[0].clone();
    let mut corrupt_ref = ref_v.to_vec();
    let last = corrupt_ref.len() - 1;
    corrupt_ref[last] ^= 0xFF;
    block_on(store_ref_tamper.commit_batch(vec![KvWriteOp::Put {
        ns: NS_OBJECT_ACTIVE_REFS,
        key: ref_k,
        value: Bytes::from(corrupt_ref),
    }]))
    .expect("tamper ref");
    block_on(store_ref_tamper.flush_durable()).expect("flush");
    let tampered_ref_node = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        f.net_hub
            .register_endpoint(EndpointId::from_bytes([0xB5; 32])) as Arc<dyn RawNetPort>,
        Arc::new(store_ref_tamper) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("boot tampered ref node");
    let ref_err = block_on(tampered_ref_node.load_object_head_async(f.dom_id, dir_oid))
        .expect_err("tampered active_refs AEAD row must fail closed");
    assert!(matches!(ref_err, NodeError::Hal(HalError::Corrupt(_))));

    // 4. Tampering a `NS_SCOPE_ORIGIN_INDEX` MAC row MUST fail closed!
    const NS_SCOPE_ORIGIN_INDEX: KvNamespace = KvNamespace::Kernel(21);
    let mut origin_prefix = Vec::with_capacity(64);
    origin_prefix.extend_from_slice(f.dom_id.as_bytes());
    origin_prefix.extend_from_slice(dir_oid.as_bytes());
    let store_origin_tamper = f.store.crash_and_recover();
    let origin_rows = block_on(store_origin_tamper.scan_range(
        NS_SCOPE_ORIGIN_INDEX,
        KeyRange {
            prefix: origin_prefix,
        },
        None,
        NonZeroU32::new(1).expect("nz"),
    ))
    .expect("scan scope origins");
    let (orig_k, orig_v) = origin_rows.entries()[0].clone();
    let mut corrupt_orig = orig_v.to_vec();
    let orig_last = corrupt_orig.len() - 1;
    corrupt_orig[orig_last] ^= 0xFF;
    block_on(store_origin_tamper.commit_batch(vec![KvWriteOp::Put {
        ns: NS_SCOPE_ORIGIN_INDEX,
        key: orig_k,
        value: Bytes::from(corrupt_orig),
    }]))
    .expect("tamper scope origin");
    block_on(store_origin_tamper.flush_durable()).expect("flush");
    let tampered_origin_node = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        f.net_hub
            .register_endpoint(EndpointId::from_bytes([0xB6; 32])) as Arc<dyn RawNetPort>,
        Arc::new(store_origin_tamper) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("boot tampered origin node");
    let orig_err = block_on(
        tampered_origin_node.query_subkey_origins_async(SubkeyOriginQuery {
            domain: f.dom_id,
            object: dir_oid,
            direction: ScanDirection::Forward,
            cursor: None,
            limit: ObjectRecordPageLimit::DEFAULT,
        }),
    )
    .expect_err("tampered scope origin MAC must fail closed on forward scan");
    assert!(matches!(orig_err, NodeError::Hal(HalError::Corrupt(_))));

    // Paginating backward until the tampered earliest row MUST also fail closed.
    let mut bwd_cursor = None;
    let mut saw_corrupt = false;
    for _ in 0..4 {
        match block_on(
            tampered_origin_node.query_subkey_origins_async(SubkeyOriginQuery {
                domain: f.dom_id,
                object: dir_oid,
                direction: ScanDirection::Backward,
                cursor: bwd_cursor,
                limit: ObjectRecordPageLimit::DEFAULT,
            }),
        ) {
            Ok(page) => {
                bwd_cursor = page.next_cursor();
                if bwd_cursor.is_none() {
                    break;
                }
            }
            Err(NodeError::Hal(HalError::Corrupt(_))) => {
                saw_corrupt = true;
                break;
            }
            Err(other) => panic!("unexpected error on backward scan: {other:?}"),
        }
    }
    assert!(
        saw_corrupt,
        "tampered scope origin MAC must fail closed when reached via backward pagination"
    );
}

#[test]
fn scope_origin_index_handles_tail_mutations_out_of_order_roots_and_seal_eviction() {
    use node_substrate::{DomainControlOp, HistorySealV1, MAX_INLINE_SEAL_RECORDS};
    let f = setup_fixture(0xE1);

    let log_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.log@1").expect("tid"),
        write_policy: WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        },
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: f.user.user_id(),
        creation_nonce: [0xE2; 32],
        initial_content_root: None,
    };
    let log_oid = log_spec.derive_object_id(f.dom_id);
    let gen_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: log_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::empty(),
        },
        &RecordPlaintextV1::genesis(log_spec, None, BoundedCanonicalSet::empty()).expect("gen"),
        &f.secret0,
        ObjectNonce::from_bytes([0xE3; 24]),
        &f.device,
    )
    .expect("seal gen");
    let gen_rid = gen_rec.record_id();
    block_on(
        f.node
            .admit_record_with_fabric_ops(gen_rec, AdmissionOrigin::Local, Vec::new()),
    )
    .expect("admit gen");

    // 1. Admit a higher-height record first for subkey S1 (height=2 via chain), THEN admit an
    //    out-of-order lower-height concurrent root for S1 (height=1) -> origin MUST shift down to height=1!
    let claim_s0 = SubkeyClaimV1 {
        owner_user: f.user.user_id(),
        nonce: [0x10; 32],
    };
    let s0_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: log_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::singleton(gen_rid).expect("p"),
        },
        &RecordPlaintextV1::append(
            Some(claim_s0),
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"s0").expect("in")),
            BoundedCanonicalSet::empty(),
        )
        .expect("pt"),
        &f.secret0,
        ObjectNonce::from_bytes([0x10; 24]),
        &f.device,
    )
    .expect("s0");
    let s0_rid = s0_rec.record_id();
    block_on(
        f.node
            .admit_record_with_fabric_ops(s0_rec, AdmissionOrigin::Local, Vec::new()),
    )
    .expect("admit s0");

    let claim_s1 = SubkeyClaimV1 {
        owner_user: f.user.user_id(),
        nonce: [0x11; 32],
    };
    let sid_s1 = claim_s1.subkey_id(f.dom_id, log_oid);
    let s1_high = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: log_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::singleton(s0_rid).expect("p"),
        },
        &RecordPlaintextV1::append(
            Some(claim_s1),
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"s1-h2").expect("in")),
            BoundedCanonicalSet::empty(),
        )
        .expect("pt"),
        &f.secret0,
        ObjectNonce::from_bytes([0x11; 24]),
        &f.device,
    )
    .expect("s1_high");
    let s1_high_rid = s1_high.record_id();
    let s1_low = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: f.dom_id,
            object: log_oid,
            author: f.device.device_ref(),
            policy_phase: f.phase0,
            parents: BoundedCanonicalSet::singleton(gen_rid).expect("p"),
        },
        &RecordPlaintextV1::append(
            Some(claim_s1),
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"s1-h1").expect("in")),
            BoundedCanonicalSet::empty(),
        )
        .expect("pt"),
        &f.secret0,
        ObjectNonce::from_bytes([0x12; 24]),
        &f.device,
    )
    .expect("s1_low");
    let s1_low_rid = s1_low.record_id();

    // Admit BOTH in a coalesced batch (s1_high first, then s1_low) AND append 40 tail mutations on s0.
    let mut batch = vec![s1_high, s1_low];
    let mut prev_mut = s0_rid;
    for i in 0u8..40 {
        let mut n = [0x30; 24];
        n[0] = i;
        let m = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: f.dom_id,
                object: log_oid,
                author: f.device.device_ref(),
                policy_phase: f.phase0,
                parents: BoundedCanonicalSet::singleton(prev_mut).expect("p"),
            },
            &RecordPlaintextV1::append(
                Some(claim_s0),
                RecordPayloadV1::Inline(
                    InlinePayload::from_slice(format!("s0-mut-{i}").as_bytes()).expect("in"),
                ),
                BoundedCanonicalSet::empty(),
            )
            .expect("pt"),
            &f.secret0,
            ObjectNonce::from_bytes(n),
            &f.device,
        )
        .expect("mut");
        prev_mut = m.record_id();
        batch.push(m);
    }
    block_on(
        f.node
            .admit_record_batch(batch, AdmissionOrigin::Local, Vec::new()),
    )
    .expect("batch admit");

    // NS_SCOPE_ORIGIN_INDEX MUST contain ONLY 2 rows (s0 at h=1, s1 at h=1), zero bloat from 40 mutations!
    let origins = block_on(f.node.query_subkey_origins_async(SubkeyOriginQuery {
        domain: f.dom_id,
        object: log_oid,
        direction: ScanDirection::Forward,
        cursor: None,
        limit: ObjectRecordPageLimit::DEFAULT,
    }))
    .expect("origins");
    assert_eq!(origins.items().len(), 2);
    let s1_entry = origins
        .items()
        .iter()
        .find(|o| o.subkey_id == sid_s1)
        .expect("s1 present");
    assert_eq!(s1_entry.origin_causal_height, 1);
    assert_eq!(s1_entry.origin_record_id, s1_low_rid);

    // 2. Retroactive HistorySeal evicting `s1_low` while preserving `gen_rid`, `s0_rid`, and `s1_high`
    //    MUST promote `s1`'s origin in `NS_SCOPE_ORIGIN_INDEX` from `(1, s1_low_rid)` to `(2, s1_high_rid)`!
    let seal_allowed = BoundedCanonicalSet::<
        node_substrate::ObjectFrontierTipV1,
        MAX_INLINE_SEAL_RECORDS,
    >::singleton(node_substrate::ObjectFrontierTipV1 {
        object: log_oid,
        tip: s1_high_rid,
    })
    .expect("seal set");
    let dc_seal = DomainControlRecordV1::sign_with_seal(
        f.dom_id,
        BoundedCanonicalSet::singleton(f.phase0).expect("parent"),
        1,
        0,
        None,
        DomainControlOp::SetDomainMeta {
            label: Some("sealed".into()),
            app_tag: None,
        },
        Some(HistorySealV1::Inline(seal_allowed)),
        &f.device,
    );
    block_on(
        f.node
            .apply_domain_control_with_fabric_ops(dc_seal, Vec::new()),
    )
    .expect("apply seal");

    let post_seal_origins = block_on(f.node.query_subkey_origins_async(SubkeyOriginQuery {
        domain: f.dom_id,
        object: log_oid,
        direction: ScanDirection::Backward,
        cursor: None,
        limit: ObjectRecordPageLimit::DEFAULT,
    }))
    .expect("post-seal origins");
    assert_eq!(post_seal_origins.items().len(), 2);
    assert_eq!(post_seal_origins.items()[0].subkey_id, sid_s1);
    assert_eq!(post_seal_origins.items()[0].origin_causal_height, 2);
    assert_eq!(post_seal_origins.items()[0].origin_record_id, s1_high_rid);
}
