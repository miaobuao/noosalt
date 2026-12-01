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
    EnvPort, HalError, KeyPort, KeyRange, KvNamespace, KvWriteOp, RawNetPort, RawStorePort,
    encode_storage_version,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BoundedCanonicalSet,
    CachePolicy, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, EndpointId, FabricKvOp, InlinePayload,
    LocalNode, MemoryReplica, NodeError, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectNonce,
    PhaseSecret, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, SignedRecordV1,
    StorageEpoch, TipsPageLimit, TipsQuery, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WritePolicy,
};

const NS_META: KvNamespace = KvNamespace::Kernel(0);
const NS_PHASE_SECRETS: KvNamespace = KvNamespace::Kernel(3);
const NS_OBJECTS: KvNamespace = KvNamespace::Kernel(4);
const NS_RECORDS: KvNamespace = KvNamespace::Kernel(5);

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
    let dc_gen = DomainControlRecordV1::sign(
        dom_id,
        BoundedCanonicalSet::empty(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom_id,
                topology: DomainTopology::Root,
                founder: user.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        &device,
    );
    let phase0 = block_on(node.apply_domain_control(dc_gen)).expect("dc_gen");
    let secret0 = PhaseSecret::from_bytes([seed.wrapping_add(5); 32]);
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
    let pt = RecordPlaintextV1::genesis(
        StorageEpoch(1),
        spec,
        Some(payload),
        BoundedCanonicalSet::empty(),
    )
    .expect("pt");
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
    let pt =
        RecordPlaintextV1::append(StorageEpoch(1), None, payload, BoundedCanonicalSet::empty())
            .expect("pt");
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

    let uc0 = f.node.user_control_records(f.user.user_id()).expect("ucs")[0].clone();
    let uc1 = UserControlRecordV1::sign_next(
        &f.user,
        &uc0,
        UserControlOp::AuthorizeDevice {
            device: stolen_dev.device_id(),
            hpke_pubkey: stolen_dev.hpke_public_key(),
        },
    );
    let stolen_2 = UserControlRecordV1::sign_by_device_with_prev(
        &stolen_dev,
        2,
        uc1.record_hash(),
        UserControlOp::SetDeviceEndpoint {
            device: stolen_dev.device_id(),
            endpoint: EndpointId::from_bytes([0xE1; 32]),
        },
    );
    let stolen_3 = UserControlRecordV1::sign_by_device_with_prev(
        &stolen_dev,
        3,
        stolen_2.record_hash(),
        UserControlOp::SetDeviceEndpoint {
            device: stolen_dev.device_id(),
            endpoint: EndpointId::from_bytes([0xE2; 32]),
        },
    );
    let root_preempt_2 = UserControlRecordV1::sign_next(
        &f.user,
        &uc1,
        UserControlOp::RetireDevice {
            device: stolen_dev.device_id(),
        },
    );

    block_on(f.node.apply_user_control(uc1)).expect("uc1");
    block_on(f.node.apply_user_control(stolen_2)).expect("stolen_2");
    block_on(f.node.apply_user_control(stolen_3)).expect("stolen_3");
    assert_eq!(
        f.node
            .user_control_records(f.user.user_id())
            .expect("ucs before preempt")
            .len(),
        4
    );

    // RootKey preempts at seq=2, truncating seq=3 from both RAM and persisted NS_USERS.
    block_on(f.node.apply_user_control(root_preempt_2)).expect("root preempt");
    assert_eq!(
        f.node
            .user_control_records(f.user.user_id())
            .expect("ucs after preempt")
            .len(),
        3
    );

    // Cold reboot MUST replay only seq 0..=2 cleanly without tripping on orphaned seq=3!
    let store_after = f.store.crash_and_recover();
    let net2 = f.net_hub.register_endpoint(f.endpoint);
    let rebooted = block_on(LocalNode::boot_from_store(
        f.device.clone(),
        net2 as Arc<dyn RawNetPort>,
        Arc::new(store_after) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(f.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&f.env) as Arc<dyn EnvPort>,
    ))
    .expect("cold reboot after user control tail truncation MUST succeed");

    let reloaded = rebooted
        .user_control_records(f.user.user_id())
        .expect("reloaded ucs");
    assert_eq!(reloaded.len(), 3);
    assert!(
        !rebooted
            .is_device_active(stolen_dev.device_ref())
            .expect("active check")
    );
}
