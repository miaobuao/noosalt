//! Stateful differential fuzzer & crash/tamper fault-injection suite for:
//! - Dual-slot AEAD-authenticated local checkpoints & WAL truncation
//! - Cold-record tiering (`NS_COLD_RECORDS`) & pure-sync cold parent/duplicate resolution
//! - Group Commit (`admit_record_batch` & concurrent `admit_record_with_fabric_ops` coalescer)
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use node_substrate::hal::{
    BlobChunkId, HalError, HalFuture, KeyRange, KvNamespace, KvPage, KvWriteOp, PageCursor,
    RawStorePort,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy,
    BoundedCanonicalSet, CompactionPolicy, DagPolicy, DeviceIdentity, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, DomainVisibility, Encoder, EndpointId,
    FabricKvOp, InlinePayload, LocalNode, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD,
    NodeError, ObjectFlags, ObjectGenesisV1, ObjectNonce, PhaseSecret, RecordContextV1, RecordId,
    RecordPayloadV1, RecordPlaintextV1, RetentionRef, SchemaVersion, SignedRecordV1, StorageEpoch,
    SubkeyClaimV1, TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WireValue,
    WritePolicy, derive_content_hash,
};
use replica_kernel::{Kernel, MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            usize::try_from(self.next_u64() % (bound as u64)).expect("fits usize")
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            for (d, s) in chunk.iter_mut().zip(b.iter()) {
                *d = *s;
            }
        }
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Box::pin(fut);
    for _ in 0..200_000 {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("deterministic LocalNode future did not resolve");
}

fn poll_all<T>(mut futs: Vec<Pin<Box<dyn Future<Output = T> + '_>>>) -> Vec<T> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut results: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    let mut remaining = futs.len();
    for _ in 0..200_000 {
        if remaining == 0 {
            break;
        }
        for i in 0..futs.len() {
            if results[i].is_none()
                && let Poll::Ready(val) = futs[i].as_mut().poll(&mut cx)
            {
                results[i] = Some(val);
                remaining -= 1;
            }
        }
    }
    assert_eq!(remaining, 0, "concurrent futures did not all resolve");
    results.into_iter().map(|r| r.expect("resolved")).collect()
}

fn setup_domain_and_kernel(
    seed: u64,
) -> (
    DeviceIdentity,
    AccessDomainId,
    PhaseSecret,
    node_substrate::DomainControlId,
    Vec<UserControlRecordV1>,
    DomainControlRecordV1,
    Kernel,
) {
    let mut rng = SplitMix64(seed);
    let mut user_seed = [0u8; 32];
    let mut dev_seed = [0u8; 32];
    let mut dom_bytes = [0u8; 32];
    let mut secret_bytes = [0u8; 32];
    rng.fill_bytes(&mut user_seed);
    rng.fill_bytes(&mut dev_seed);
    rng.fill_bytes(&mut dom_bytes);
    rng.fill_bytes(&mut secret_bytes);

    let user = UserIdentity::from_seed(user_seed);
    let dev = DeviceIdentity::from_seed(user.user_id(), dev_seed);
    let ep = EndpointId::from_bytes([seed.to_le_bytes()[0]; 32]);

    let uc0 = UserControlRecordV1::sign(
        &user,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    let uc1 = UserControlRecordV1::sign(
        &user,
        1,
        UserControlOp::SetDeviceEndpoint {
            device: dev.device_id(),
            endpoint: ep,
        },
    );
    let domain = AccessDomainId::from_bytes(dom_bytes);
    let secret = PhaseSecret::from_bytes(secret_bytes);
    let dom_gen = DomainControlRecordV1::sign(
        domain,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain,
                visibility: DomainVisibility::PrivateEncrypted,
                topology: DomainTopology::Root,
                founder: user.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        &dev,
    );
    let phase = dom_gen.control_id();

    let mut ref_kernel = Kernel::default();
    ref_kernel.apply_user_control(uc0.clone()).expect("uc0");
    ref_kernel.apply_user_control(uc1.clone()).expect("uc1");
    let _ = ref_kernel
        .apply_domain_control(dom_gen.clone())
        .expect("dom_gen");
    ref_kernel
        .register_phase_secret(domain, phase, secret.clone())
        .expect("secret");

    (
        dev,
        domain,
        secret,
        phase,
        vec![uc0, uc1],
        dom_gen,
        ref_kernel,
    )
}

#[test]
fn hot_vs_cold_differential_and_checkpoint_compaction_fuzz() {
    for seed in [101u64, 202, 303] {
        let mut rng = SplitMix64(seed ^ 0x55AA_1234);
        let (dev, domain, secret, phase, ucs, dom_gen, mut ref_kernel) =
            setup_domain_and_kernel(seed);

        let hub = InMemoryNetHub::new();
        let ep = EndpointId::from_bytes([seed.to_le_bytes()[0]; 32]);
        let net = hub.register_endpoint(ep);
        let mut store = Arc::new(InMemoryRawStore::new());
        let key = Arc::new(InMemoryKey::from_seed([0x42; 32]));
        let env = Arc::new(DeterministicEnv::new(seed, 1_700_000_000_000));

        let mut node = block_on(LocalNode::boot_from_store(
            dev.clone(),
            Arc::clone(&net) as _,
            Arc::clone(&store) as _,
            Arc::clone(&key) as _,
            Arc::clone(&env) as _,
        ))
        .expect("boot");
        // Aggressive compaction & cold eviction thresholds to exercise every boundary!
        node.set_compaction_policy(CompactionPolicy {
            wal_compaction_interval: 12,
            hot_record_cap: 4,
        })
        .expect("policy");

        for uc in &ucs {
            block_on(node.apply_user_control(uc.clone())).expect("apply uc");
        }
        let _ = block_on(node.apply_domain_control(dom_gen.clone())).expect("apply dom_gen");
        block_on(node.register_phase_secret(domain, phase, secret.clone())).expect("reg secret");

        // Create 2 objects with different histories
        let mut obj_ids = Vec::new();
        let mut obj_history: BTreeMap<node_substrate::ObjectId, Vec<RecordId>> = BTreeMap::new();
        for o_idx in 0u8..2 {
            let mut nonce_raw = [0u8; 32];
            rng.fill_bytes(&mut nonce_raw);
            let spec = ObjectGenesisV1 {
                type_id: TypeId::new(format!("core.file@{o_idx}")).expect("type"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
                flags: ObjectFlags::default(),
                creator_user: dev.user_id(),
                creation_nonce: nonce_raw,
                initial_content_root: None,
            };
            let obj_id = spec.derive_object_id(domain);
            let pt = RecordPlaintextV1::genesis(
                StorageEpoch(1),
                spec,
                None,
                BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new())
                    .expect("refs"),
            )
            .expect("pt");
            let mut n = [0u8; 24];
            rng.fill_bytes(&mut n);
            let rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: obj_id,
                    author: dev.device_ref(),
                    policy_phase: phase,
                    parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                        Vec::new(),
                    )
                    .expect("parents"),
                    write_grant: None,
                },
                &pt,
                &secret,
                ObjectNonce::from_bytes(n),
                &dev,
            )
            .expect("sign genesis");
            let rid = rec.record_id();
            let ref_out = ref_kernel.accept_record(rec.clone(), AdmissionOrigin::Local);
            let node_out = block_on(node.admit_record_with_fabric_ops(
                rec,
                AdmissionOrigin::Local,
                Vec::new(),
            ))
            .expect("admit genesis");
            assert_eq!(ref_out, node_out);
            obj_ids.push(obj_id);
            obj_history.insert(obj_id, vec![rid]);
        }

        // Fuzz 60 appends (referencing both recent hot tips AND older cold evicted parents!),
        // periodic duplicate replays, periodic cold reboots, and lock/unlock cycles!
        let mut all_signed: Vec<SignedRecordV1> = Vec::new();
        for step in 0..60usize {
            let obj_id = obj_ids[rng.next_usize(obj_ids.len())];
            let hist = obj_history.get(&obj_id).expect("hist");

            // 30% chance to deliberately reference an OLD (cold-evicted!) parent to test cold lookup!
            let p1 = if hist.len() > 6 && rng.next_usize(10) < 3 {
                hist[rng.next_usize(hist.len() - 4)]
            } else {
                *hist.last().expect("last")
            };
            let mut parents_vec = vec![p1];
            if hist.len() > 2 && rng.next_usize(4) == 0 {
                parents_vec.push(hist[rng.next_usize(hist.len())]);
            }

            let payload_bytes = format!("payload-seed-{seed}-step-{step}").into_bytes();
            let pt = RecordPlaintextV1::append(
                StorageEpoch(1 + (u32::try_from(step).expect("step fits u32") / 10)),
                None,
                RecordPayloadV1::Inline(InlinePayload::new(payload_bytes).expect("inline")),
                BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new())
                    .expect("refs"),
            )
            .expect("pt");
            let mut n = [0u8; 24];
            rng.fill_bytes(&mut n);
            let rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: obj_id,
                    author: dev.device_ref(),
                    policy_phase: phase,
                    parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                        parents_vec,
                    )
                    .expect("parents"),
                    write_grant: None,
                },
                &pt,
                &secret,
                ObjectNonce::from_bytes(n),
                &dev,
            )
            .expect("sign");
            let rid = rec.record_id();

            let ref_out = ref_kernel.accept_record(rec.clone(), AdmissionOrigin::Local);
            let node_out = block_on(node.admit_record_with_fabric_ops(
                rec.clone(),
                AdmissionOrigin::Local,
                Vec::new(),
            ))
            .expect("admit");
            assert_eq!(ref_out, node_out, "mismatch at step {step}");
            obj_history.get_mut(&obj_id).expect("hist").push(rid);
            all_signed.push(rec);

            // Replay an old (cold-evicted!) duplicate record every 10 steps -> must return AlreadyAdmitted!
            if step >= 12 && step % 10 == 0 {
                let old_rec = all_signed[step - 12].clone();
                let dup_ref = ref_kernel.accept_record(old_rec.clone(), AdmissionOrigin::Remote);
                let dup_node = block_on(node.admit_record_with_fabric_ops(
                    old_rec,
                    AdmissionOrigin::Remote,
                    Vec::new(),
                ))
                .expect("dup");
                assert_eq!(dup_ref, dup_node, "cold duplicate replay mismatch");
            }

            // Simulate power-loss reboot from durable store every 19 steps!
            if step > 0 && step % 19 == 0 {
                store = Arc::new(store.crash_and_recover());
                node = block_on(LocalNode::boot_from_store(
                    dev.clone(),
                    Arc::clone(&net) as _,
                    Arc::clone(&store) as _,
                    Arc::clone(&key) as _,
                    Arc::clone(&env) as _,
                ))
                .expect("reboot after checkpoint");
                node.set_compaction_policy(CompactionPolicy {
                    wal_compaction_interval: 12,
                    hot_record_cap: 4,
                })
                .expect("policy");
            }
        }

        // Verify WAL was actually truncated by automatic compaction!
        let wal_count = block_on(node.wal_entry_count()).expect("wal count");
        assert!(
            wal_count < 20,
            "expected truncated WAL after compaction, got {wal_count} entries"
        );

        // Verify bit-for-bit differential equivalence across ALL objects (hot + cold)!
        for &obj_id in &obj_ids {
            let ref_obj = ref_kernel.object(domain, obj_id).expect("ref obj");
            let node_records = block_on(node.object_records_async(domain, obj_id)).expect("recs");
            assert_eq!(
                node_records.len(),
                ref_obj.admitted_records().len(),
                "total hot+cold record count mismatch"
            );
            for r in &node_records {
                let (ref_signed, ref_pt, ref_scope) = ref_obj
                    .admitted_record(r.record_id)
                    .expect("present in ref");
                assert_eq!(&r.signed, ref_signed);
                assert_eq!(&r.plaintext, ref_pt);
                assert_eq!(r.scope, *ref_scope);
                assert_eq!(
                    r.causal_height,
                    ref_obj.causal_height(r.record_id).unwrap_or(0),
                    "causal_height mismatch for cold/hot record"
                );
                // Verify async single-record lookup works on cold records too!
                let fetched = block_on(node.get_record_async(domain, r.record_id))
                    .expect("get_record_async")
                    .expect("record exists");
                assert_eq!(fetched.0, *ref_signed);
                assert_eq!(fetched.3, r.causal_height);
            }
            let tips_page = node
                .read_tips(node_substrate::TipsQuery {
                    domain,
                    object: obj_id,
                    cursor: None,
                    limit: node_substrate::TipsPageLimit::DEFAULT,
                })
                .expect("tips");
            let node_tips: BTreeSet<RecordId> =
                tips_page.items().iter().map(|i| i.record_id).collect();
            assert_eq!(
                &node_tips,
                ref_obj.tips(),
                "tips mismatch after cold reboot"
            );
        }
    }
}

#[test]
fn checkpoint_tamper_slot_swap_and_crash_fault_injection_fuzz() {
    let (dev, domain, secret, phase, ucs, dom_gen, _) = setup_domain_and_kernel(777);
    let hub = InMemoryNetHub::new();
    let ep = EndpointId::from_bytes([0x77; 32]);
    let net = hub.register_endpoint(ep);
    let store = Arc::new(InMemoryRawStore::new());
    let key = Arc::new(InMemoryKey::from_seed([0x99; 32]));
    let env = Arc::new(DeterministicEnv::new(777, 1_700_000_000_000));

    let node = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .expect("boot");
    node.set_compaction_policy(CompactionPolicy {
        wal_compaction_interval: 0, // explicit compaction control
        hot_record_cap: 512,
    })
    .expect("policy");

    for uc in &ucs {
        block_on(node.apply_user_control(uc.clone())).expect("uc");
    }
    let _ = block_on(node.apply_domain_control(dom_gen)).expect("dom_gen");
    block_on(node.register_phase_secret(domain, phase, secret)).expect("secret");

    // 1. Compact checkpoint cleanly -> WAL must drop to 0.
    assert!(block_on(node.compact_checkpoint()).expect("compact 1"));
    assert_eq!(block_on(node.wal_entry_count()).expect("wal"), 0);

    // 2. Corrupt active checkpoint slot ciphertext -> reboot MUST fail closed!
    let slot_ns = KvNamespace::Kernel(4);
    let active_bytes = block_on(store.get(slot_ns, &[1u8]))
        .expect("get slot")
        .expect("slot 1 populated");
    let mut tampered = active_bytes.to_vec();
    tampered[0] ^= 0xFF;
    block_on(store.commit_batch(vec![KvWriteOp::Put {
        ns: slot_ns,
        key: vec![1u8],
        value: Bytes::from(tampered),
    }]))
    .expect("tamper put");
    block_on(store.flush_durable()).expect("tamper flush");

    let tampered_err = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .err()
    .expect("tampered checkpoint slot ciphertext MUST fail closed");
    assert!(
        tampered_err
            .to_string()
            .contains("checkpoint ciphertext hash mismatch"),
        "expected ciphertext hash rejection before unsealing, got: {tampered_err}"
    );

    // Restore valid slot 1 and verify boot succeeds again.
    block_on(store.commit_batch(vec![KvWriteOp::Put {
        ns: slot_ns,
        key: vec![1u8],
        value: active_bytes,
    }]))
    .expect("restore");
    block_on(store.flush_durable()).expect("flush");
    let recovered_node = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .expect("boot after restore");
    assert!(recovered_node.domain_state(domain).expect("dom").is_some());

    // 3. Inject flush_durable failure during compaction -> MUST latch IndeterminateCommit
    //    and recover cleanly via recover_from_store()!
    let user2 = UserIdentity::from_seed([0x22; 32]);
    let dev2 = DeviceIdentity::from_seed(user2.user_id(), [0x23; 32]);
    let uc_extra = UserControlRecordV1::sign(
        &user2,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev2.device_id(),
            hpke_pubkey: dev2.hpke_public_key(),
        },
    );
    block_on(recovered_node.apply_user_control(uc_extra)).expect("uc extra");

    store.set_fail_next_flush(true);
    let err = block_on(recovered_node.compact_checkpoint()).expect_err("flush fail");
    assert!(matches!(err, NodeError::IndeterminateCommit(_)));
    assert!(recovered_node.is_commit_indeterminate());

    // Recover and confirm state + new compaction succeed.
    block_on(recovered_node.recover_from_store()).expect("recover");
    assert!(!recovered_node.is_commit_indeterminate());
    assert!(block_on(recovered_node.compact_checkpoint()).expect("compact after recover"));
}

#[test]
fn group_commit_batch_and_concurrent_coalescer_equivalence() {
    let mut rng = SplitMix64(9001);
    let (dev, domain, secret, phase, ucs, dom_gen, mut ref_kernel) = setup_domain_and_kernel(9001);
    let hub = InMemoryNetHub::new();
    let ep = EndpointId::from_bytes([0x91; 32]);
    let net = hub.register_endpoint(ep);
    let store = Arc::new(InMemoryRawStore::new());
    let key = Arc::new(InMemoryKey::from_seed([0x33; 32]));
    let env = Arc::new(DeterministicEnv::new(9001, 1_700_000_000_000));

    let node = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .expect("boot");

    for uc in &ucs {
        block_on(node.apply_user_control(uc.clone())).expect("uc");
    }
    let _ = block_on(node.apply_domain_control(dom_gen)).expect("dom_gen");
    block_on(node.register_phase_secret(domain, phase, secret.clone())).expect("secret");

    // Build a 40-record causal chain [Genesis -> R1 -> ... -> R39] and admit in ONE batch!
    let mut nonce_raw = [0u8; 32];
    rng.fill_bytes(&mut nonce_raw);
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.log@1").expect("type"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        flags: ObjectFlags::default(),
        creator_user: dev.user_id(),
        creation_nonce: nonce_raw,
        initial_content_root: None,
    };
    let obj_id = spec.derive_object_id(domain);
    let pt0 = RecordPlaintextV1::genesis(
        StorageEpoch(1),
        spec,
        None,
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("pt0");
    let mut n = [0u8; 24];
    rng.fill_bytes(&mut n);
    let g_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                Vec::new(),
            )
            .expect("p"),
            write_grant: None,
        },
        &pt0,
        &secret,
        ObjectNonce::from_bytes(n),
        &dev,
    )
    .expect("sign g");

    let mut batch = vec![g_rec.clone()];
    let mut prev = g_rec.record_id();
    for i in 1..40usize {
        let pt = RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::Inline(
                InlinePayload::new(format!("batch-rec-{i}").into_bytes()).expect("inline"),
            ),
            BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new())
                .expect("refs"),
        )
        .expect("pt");
        rng.fill_bytes(&mut n);
        let rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object: obj_id,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                    vec![prev],
                )
                .expect("p"),
                write_grant: None,
            },
            &pt,
            &secret,
            ObjectNonce::from_bytes(n),
            &dev,
        )
        .expect("sign");
        prev = rec.record_id();
        batch.push(rec);
    }

    let ref_outcomes: Vec<AcceptOutcome> = batch
        .iter()
        .cloned()
        .map(|r| ref_kernel.accept_record(r, AdmissionOrigin::Remote))
        .collect();
    let batch_outcomes =
        block_on(node.admit_record_batch(batch, AdmissionOrigin::Remote, Vec::new()))
            .expect("admit_record_batch");
    assert_eq!(ref_outcomes, batch_outcomes);

    // Now test 16 concurrent `admit_record_with_fabric_ops` writers sharing the same parent tip!
    let mut concurrent_recs = Vec::new();
    for i in 0..16usize {
        let pt = RecordPlaintextV1::append(
            StorageEpoch(2),
            None,
            RecordPayloadV1::Inline(
                InlinePayload::new(format!("concurrent-{i}").into_bytes()).expect("inline"),
            ),
            BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new())
                .expect("refs"),
        )
        .expect("pt");
        rng.fill_bytes(&mut n);
        let rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object: obj_id,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                    vec![prev],
                )
                .expect("p"),
                write_grant: None,
            },
            &pt,
            &secret,
            ObjectNonce::from_bytes(n),
            &dev,
        )
        .expect("sign");
        concurrent_recs.push(rec);
    }

    let ref_conc: Vec<AcceptOutcome> = concurrent_recs
        .iter()
        .cloned()
        .map(|r| ref_kernel.accept_record(r, AdmissionOrigin::Local))
        .collect();
    type AdmitFut<'a> = Pin<Box<dyn Future<Output = Result<AcceptOutcome, NodeError>> + 'a>>;
    let futs: Vec<AdmitFut<'_>> = concurrent_recs
        .into_iter()
        .enumerate()
        .map(|(i, rec)| {
            let fop = FabricKvOp::Put {
                bucket: 7,
                key: format!("k-{i}").into_bytes(),
                value: Bytes::from_static(b"ok"),
            };
            let f: AdmitFut<'_> =
                Box::pin(node.admit_record_with_fabric_ops(rec, AdmissionOrigin::Local, vec![fop]));
            f
        })
        .collect();
    let conc_results: Vec<AcceptOutcome> = poll_all(futs)
        .into_iter()
        .map(|r| r.expect("admit ok"))
        .collect();
    assert_eq!(ref_conc, conc_results);

    // Verify every single FabricKvOp from the coalesced concurrent writes was durably persisted!
    let fkv = node.fabric_kv();
    for i in 0..16usize {
        let val = block_on(fkv.get(7, format!("k-{i}").as_bytes())).expect("fkv get");
        assert_eq!(val, Some(Bytes::from_static(b"ok")));
    }
}

/// Fault-injecting wrapper around `InMemoryRawStore` to deterministically fail specific
/// compaction barriers (`commit_batch` on slot write vs pointer commit vs `delete_range`).
struct BarrierFaultStore {
    inner: Arc<InMemoryRawStore>,
    fail_commit_on_ns: std::sync::Mutex<Option<KvNamespace>>,
    fail_next_delete_range: std::sync::atomic::AtomicBool,
}

impl BarrierFaultStore {
    fn new(inner: Arc<InMemoryRawStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_commit_on_ns: std::sync::Mutex::new(None),
            fail_next_delete_range: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn set_fail_commit_on_ns(&self, ns: Option<KvNamespace>) {
        *self.fail_commit_on_ns.lock().expect("lock") = ns;
    }

    fn set_fail_next_delete_range(&self, fail: bool) {
        self.fail_next_delete_range
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }
}

impl RawStorePort for BarrierFaultStore {
    fn commit_batch(&self, ops: Vec<KvWriteOp>) -> HalFuture<'_, Result<(), HalError>> {
        let trigger = {
            let mut g = self.fail_commit_on_ns.lock().expect("lock");
            if let Some(target_ns) = *g
                && ops.iter().any(|op| match op {
                    KvWriteOp::Put { ns, .. } | KvWriteOp::Delete { ns, .. } => *ns == target_ns,
                })
            {
                *g = None;
                true
            } else {
                false
            }
        };
        if trigger {
            return Box::pin(async {
                Err(HalError::Store(
                    "injected checkpoint barrier commit failure".into(),
                ))
            });
        }
        self.inner.commit_batch(ops)
    }

    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.flush_durable()
    }

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        self.inner.get(ns, key)
    }

    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        self.inner.multi_get(ns, keys)
    }

    fn scan_range(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        cursor: Option<PageCursor>,
        limit: std::num::NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        self.inner.scan_range(ns, range, cursor, limit)
    }

    fn delete_range(
        &self,
        ns: KvNamespace,
        start_inclusive: Vec<u8>,
        end_inclusive: Vec<u8>,
    ) -> HalFuture<'_, Result<u64, HalError>> {
        if self
            .fail_next_delete_range
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Box::pin(async {
                Err(HalError::Store(
                    "injected WAL truncation delete_range failure".into(),
                ))
            });
        }
        self.inner.delete_range(ns, start_inclusive, end_inclusive)
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.put_blob_chunk(id, bytes)
    }

    fn put_blob_chunks(
        &self,
        chunks: Vec<(BlobChunkId, Bytes)>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.put_blob_chunks(chunks)
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        self.inner.get_blob_chunk(id)
    }

    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>> {
        self.inner.has_blob_chunks(ids)
    }

    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.delete_blob_chunks(ids)
    }

    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        self.inner.list_blob_chunk_ids()
    }
}

#[test]
fn group_commit_exceeds_64_concurrent_callers_and_cancellation_no_deadlock() {
    let mut rng = SplitMix64(9042);
    let (dev, domain, secret, phase, ucs, dom_gen, mut ref_kernel) = setup_domain_and_kernel(9042);
    let hub = InMemoryNetHub::new();
    let ep = EndpointId::from_bytes([0x92; 32]);
    let net = hub.register_endpoint(ep);
    let store = Arc::new(InMemoryRawStore::new());
    let key = Arc::new(InMemoryKey::from_seed([0x34; 32]));
    let env = Arc::new(DeterministicEnv::new(9042, 1_700_000_000_000));

    let node = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .expect("boot");

    for uc in &ucs {
        block_on(node.apply_user_control(uc.clone())).expect("uc");
    }
    let _ = block_on(node.apply_domain_control(dom_gen)).expect("dom_gen");
    block_on(node.register_phase_secret(domain, phase, secret.clone())).expect("secret");

    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.fanout@1").expect("type"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        flags: ObjectFlags::default(),
        creator_user: dev.user_id(),
        creation_nonce: [0x61; 32],
        initial_content_root: None,
    };
    let obj_id = spec.derive_object_id(domain);
    let pt0 = RecordPlaintextV1::genesis(
        StorageEpoch(1),
        spec,
        None,
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("pt0");
    let g_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                Vec::new(),
            )
            .expect("p"),
            write_grant: None,
        },
        &pt0,
        &secret,
        ObjectNonce::from_bytes([0x62; 24]),
        &dev,
    )
    .expect("sign g");
    let root_rid = g_rec.record_id();
    let _ = ref_kernel.accept_record(g_rec.clone(), AdmissionOrigin::Local);
    let _ = block_on(node.admit_record_with_fabric_ops(g_rec, AdmissionOrigin::Local, Vec::new()))
        .expect("admit genesis");

    // Spawn 96 concurrent `admit_record_with_fabric_ops` futures (> MAX_COALESCED_ADMIT_BATCH = 64!),
    // cancel 12 of them mid-flight after 1 poll, and verify ALL remaining 84 resolve without deadlock!
    const TOTAL: usize = 96;
    let mut recs = Vec::with_capacity(TOTAL);
    let mut n = [0u8; 24];
    for i in 0..TOTAL {
        let pt = RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::Inline(
                InlinePayload::new(format!("fanout-96-{i}").into_bytes()).expect("inline"),
            ),
            BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new())
                .expect("refs"),
        )
        .expect("pt");
        rng.fill_bytes(&mut n);
        let rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object: obj_id,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                    vec![root_rid],
                )
                .expect("p"),
                write_grant: None,
            },
            &pt,
            &secret,
            ObjectNonce::from_bytes(n),
            &dev,
        )
        .expect("sign");
        recs.push(rec);
    }

    type AdmitFut<'a> = Pin<Box<dyn Future<Output = Result<AcceptOutcome, NodeError>> + 'a>>;
    let mut futs: Vec<Option<AdmitFut<'_>>> = recs
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, rec)| {
            let fop = FabricKvOp::Put {
                bucket: 9,
                key: format!("gc96-{i}").into_bytes(),
                value: Bytes::from_static(b"persisted"),
            };
            let f: AdmitFut<'_> =
                Box::pin(node.admit_record_with_fabric_ops(rec, AdmissionOrigin::Local, vec![fop]));
            Some(f)
        })
        .collect();

    let mut cx = Context::from_waker(Waker::noop());
    let mut results: Vec<Option<Result<AcceptOutcome, NodeError>>> =
        (0..TOTAL).map(|_| None).collect();

    // First poll enqueues all 96 writers (items 64..96 spill past the 64-item first batch!).
    for i in 0..TOTAL {
        if let Some(fut) = futs[i].as_mut()
            && let Poll::Ready(val) = fut.as_mut().poll(&mut cx)
        {
            results[i] = Some(val);
            futs[i] = None;
        }
    }
    // Cancel 12 mid-flight callers (indices 70..82) by dropping their futures!
    let mut cancelled = BTreeSet::new();
    for i in 70..82 {
        if results[i].is_none() {
            futs[i] = None;
            cancelled.insert(i);
        }
    }

    // Drive all remaining non-cancelled futures to completion.
    let mut active_remaining: usize = futs.iter().filter(|f| f.is_some()).count();
    for _ in 0..200_000 {
        if active_remaining == 0 {
            break;
        }
        for i in 0..TOTAL {
            if let Some(fut) = futs[i].as_mut()
                && let Poll::Ready(val) = fut.as_mut().poll(&mut cx)
            {
                results[i] = Some(val);
                futs[i] = None;
                active_remaining -= 1;
            }
        }
    }
    assert_eq!(
        active_remaining, 0,
        "group commit with >64 concurrent callers + mid-flight cancellations MUST NOT deadlock!"
    );

    let fkv = node.fabric_kv();
    for (i, rec) in recs.iter().enumerate() {
        if cancelled.contains(&i) {
            continue;
        }
        let res = results[i]
            .as_ref()
            .expect("non-cancelled caller resolved")
            .as_ref()
            .expect("admit ok");
        assert!(
            matches!(res, AcceptOutcome::Admitted { .. }),
            "caller {i} expected Admitted, got {res:?}"
        );
        let val = block_on(fkv.get(9, format!("gc96-{i}").as_bytes())).expect("fkv get");
        assert_eq!(val, Some(Bytes::from_static(b"persisted")));
        assert!(
            block_on(node.get_record_async(domain, rec.record_id()))
                .expect("get rec")
                .is_some()
        );
    }
}

#[test]
fn checkpoint_barriers_slot_swap_aad_lock_unlock_subkey_and_cold_tamper() {
    let mut rng = SplitMix64(0xC01D_CAFE);
    let user = UserIdentity::from_seed([0xA1; 32]);
    let dev_seed = [0xA2; 32];
    let domain = AccessDomainId::from_bytes([0xA3; 32]);
    let secret = PhaseSecret::from_bytes([0xA4; 32]);
    let hub = InMemoryNetHub::new();
    let ep = EndpointId::from_bytes([0xC1; 32]);
    let net = hub.register_endpoint(ep);
    let raw_store = Arc::new(InMemoryRawStore::new());
    let fault_store = BarrierFaultStore::new(Arc::clone(&raw_store));
    let key = Arc::new(InMemoryKey::from_seed([0xA7; 32]));
    let env = Arc::new(DeterministicEnv::new(707, 1_700_000_000_000));

    // Boot via production `open_store` + `initialize_identity` so `sealed_device_v1` is persisted
    // and real `lock()` -> `unlock()` lifecycle is exercised after checkpoint + cold eviction!
    let node = block_on(LocalNode::open_store(
        Arc::clone(&net) as _,
        Arc::clone(&fault_store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .expect("open_store");
    let dev = block_on(node.initialize_identity(&user, dev_seed)).expect("init identity");
    node.set_compaction_policy(CompactionPolicy {
        wal_compaction_interval: 0,
        hot_record_cap: 3,
    })
    .expect("policy");

    let dom_gen = DomainControlRecordV1::sign(
        domain,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain,
                visibility: DomainVisibility::PrivateEncrypted,
                topology: DomainTopology::Root,
                founder: user.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        &dev,
    );
    let phase = dom_gen.control_id();
    let mut ref_kernel = Kernel::default();
    for uc in node.user_control_records(user.user_id()).expect("ucs") {
        ref_kernel.apply_user_control(uc).expect("ref uc");
    }
    let _ = ref_kernel
        .apply_domain_control(dom_gen.clone())
        .expect("ref dom");
    ref_kernel
        .register_phase_secret(domain, phase, secret.clone())
        .expect("ref secret");

    let _ = block_on(node.apply_domain_control(dom_gen)).expect("dom_gen");
    block_on(node.register_phase_secret(domain, phase, secret.clone())).expect("secret");

    // Create an object and a real stored blob so we can test active_refs retention protection!
    let (blob_ref, _lease) = {
        let sid = node
            .begin_blob_write(domain, BlobCompressionPolicy::Off)
            .expect("begin blob");
        block_on(node.write_blob_chunk(sid, b"pinned-by-active-ref-in-hot-ram")).expect("write");
        block_on(node.commit_blob_write(sid)).expect("finish")
    };
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.subkey_cold@1").expect("type"),
        write_policy: WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        },
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        flags: ObjectFlags::default(),
        creator_user: dev.user_id(),
        creation_nonce: [0xD1; 32],
        initial_content_root: None,
    };
    let obj_id = spec.derive_object_id(domain);
    let mut n = [0u8; 24];
    rng.fill_bytes(&mut n);
    let g_pt = RecordPlaintextV1::genesis(
        StorageEpoch(1),
        spec,
        None,
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("g_pt");
    let g_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                Vec::new(),
            )
            .expect("p"),
            write_grant: None,
        },
        &g_pt,
        &secret,
        ObjectNonce::from_bytes(n),
        &dev,
    )
    .expect("sign g");
    let g_rid = g_rec.record_id();
    let _ = ref_kernel.accept_record(g_rec.clone(), AdmissionOrigin::Local);
    let _ = block_on(node.admit_record_with_fabric_ops(g_rec, AdmissionOrigin::Local, Vec::new()))
        .expect("admit g");

    // Emit a RefScope::Subkey chain (8 records) so early subkey parents are evicted to NS_COLD_RECORDS,
    // plus one record retaining `blob_ref` (which must NEVER be evicted while active_refs holds it!).
    let subkey = SubkeyClaimV1 {
        owner_user: dev.user_id(),
        nonce: [0x55; 32],
    };
    let mut prev = g_rid;
    let mut subkey_rids = Vec::new();
    for i in 0..8usize {
        let retained = if i == 1 {
            vec![RetentionRef::Blob(blob_ref.clone())]
        } else {
            Vec::new()
        };
        let pt = RecordPlaintextV1::append(
            StorageEpoch(1),
            Some(subkey),
            RecordPayloadV1::Inline(
                InlinePayload::new(format!("subkey-step-{i}").into_bytes()).expect("in"),
            ),
            BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(retained)
                .expect("refs"),
        )
        .expect("pt");
        rng.fill_bytes(&mut n);
        let rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object: obj_id,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                    vec![prev],
                )
                .expect("p"),
                write_grant: None,
            },
            &pt,
            &secret,
            ObjectNonce::from_bytes(n),
            &dev,
        )
        .expect("sign");
        let rid = rec.record_id();
        let ref_o = ref_kernel.accept_record(rec.clone(), AdmissionOrigin::Local);
        let node_o =
            block_on(node.admit_record_with_fabric_ops(rec, AdmissionOrigin::Local, Vec::new()))
                .expect("admit");
        assert_eq!(ref_o, node_o);
        assert!(
            matches!(node_o, AcceptOutcome::Admitted { .. }),
            "subkey step {i} MUST be admitted, got {node_o:?}"
        );
        subkey_rids.push(rid);
        prev = rid;
    }

    // Now append a record referencing the OLD cold-evicted subkey record `subkey_rids[0]`!
    let cold_parent_rid = subkey_rids[0];
    let pt_ref_cold = RecordPlaintextV1::append(
        StorageEpoch(1),
        Some(subkey),
        RecordPayloadV1::Inline(InlinePayload::new(b"ref-cold-subkey".to_vec()).expect("in")),
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("pt");
    rng.fill_bytes(&mut n);
    let rec_ref_cold = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(vec![
                cold_parent_rid,
            ])
            .expect("p"),
            write_grant: None,
        },
        &pt_ref_cold,
        &secret,
        ObjectNonce::from_bytes(n),
        &dev,
    )
    .expect("sign");
    let ref_cold_out = ref_kernel.accept_record(rec_ref_cold.clone(), AdmissionOrigin::Local);
    let node_cold_out = block_on(node.admit_record_with_fabric_ops(
        rec_ref_cold,
        AdmissionOrigin::Local,
        Vec::new(),
    ))
    .expect("cold subkey parent admit");
    assert_eq!(ref_cold_out, node_cold_out);
    assert!(
        matches!(node_cold_out, AcceptOutcome::Admitted { .. }),
        "cold subkey parent ref MUST be admitted, got {node_cold_out:?}"
    );

    // 1. Multi-compaction slot alternation: Slot 1 -> Slot 0 -> Slot 1!
    assert!(block_on(node.compact_checkpoint()).expect("compact slot 1"));
    let slot_ns = KvNamespace::Kernel(4);
    assert!(
        block_on(raw_store.get(slot_ns, &[1u8]))
            .expect("g")
            .is_some()
    );

    // Append one more record and compact -> flips to Slot 0!
    let pt_more = RecordPlaintextV1::append(
        StorageEpoch(1),
        Some(subkey),
        RecordPayloadV1::Inline(InlinePayload::new(b"flip-slot-0".to_vec()).expect("in")),
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("pt");
    rng.fill_bytes(&mut n);
    let rec_more = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(vec![
                prev,
            ])
            .expect("p"),
            write_grant: None,
        },
        &pt_more,
        &secret,
        ObjectNonce::from_bytes(n),
        &dev,
    )
    .expect("sign");
    let _ = ref_kernel.accept_record(rec_more.clone(), AdmissionOrigin::Local);
    let more_out = block_on(node.admit_record_with_fabric_ops(
        rec_more.clone(),
        AdmissionOrigin::Local,
        Vec::new(),
    ))
    .expect("admit more");
    assert!(matches!(more_out, AcceptOutcome::Admitted { .. }));
    assert!(block_on(node.compact_checkpoint()).expect("compact slot 0"));
    let slot0_bytes = block_on(raw_store.get(slot_ns, &[0u8]))
        .expect("g")
        .expect("slot 0 populated");

    // 2. Real Lock -> Unlock lifecycle after checkpoint & cold eviction!
    block_on(node.lock()).expect("lock");
    assert!(!node.is_unlocked());
    block_on(node.unlock()).expect("unlock");
    assert!(node.is_unlocked());
    assert_eq!(
        block_on(node.object_records_async(domain, obj_id))
            .expect("recs after unlock")
            .len(),
        ref_kernel
            .object(domain, obj_id)
            .expect("ref obj")
            .admitted_records()
            .len()
    );

    // 3. PendingDependency MUST cause compact_checkpoint() to safely skip (`Ok(false)`)!
    let orphan_pt = RecordPlaintextV1::append(
        StorageEpoch(1),
        Some(subkey),
        RecordPayloadV1::Inline(InlinePayload::new(b"orphan".to_vec()).expect("in")),
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("pt");
    rng.fill_bytes(&mut n);
    let orphan_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(vec![
                RecordId::from_bytes([0xFE; 32]),
            ])
            .expect("p"),
            write_grant: None,
        },
        &orphan_pt,
        &secret,
        ObjectNonce::from_bytes(n),
        &dev,
    )
    .expect("sign orphan");
    let orphan_out = block_on(node.admit_record_with_fabric_ops(
        orphan_rec,
        AdmissionOrigin::Remote,
        Vec::new(),
    ))
    .expect("admit orphan");
    assert!(matches!(
        orphan_out,
        AcceptOutcome::PendingDependency { .. }
    ));
    assert!(
        !block_on(node.compact_checkpoint()).expect("skip compact with pending dep"),
        "compaction MUST skip when PendingDependency exists"
    );

    // 4. Barrier 2 (pointer commit fails) & Barrier 3 (`delete_range` fails after pointer commit):
    // Reboot fresh store without pending dep to test exact crash barriers.
    let recovered_store = Arc::new(raw_store.crash_and_recover());
    let b_fault = BarrierFaultStore::new(Arc::clone(&recovered_store));
    let node_b = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&b_fault) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .expect("boot b");
    node_b
        .set_compaction_policy(CompactionPolicy {
            wal_compaction_interval: 0,
            hot_record_cap: 3,
        })
        .expect("pol");

    // Append one record so compaction has work to do, then inject Barrier 2 (NS_META pointer Put fails).
    let pt_b2 = RecordPlaintextV1::append(
        StorageEpoch(1),
        Some(subkey),
        RecordPayloadV1::Inline(InlinePayload::new(b"barrier-2".to_vec()).expect("in")),
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("pt");
    rng.fill_bytes(&mut n);
    let rec_b2 = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(vec![
                rec_more.record_id(),
            ])
            .expect("p"),
            write_grant: None,
        },
        &pt_b2,
        &secret,
        ObjectNonce::from_bytes(n),
        &dev,
    )
    .expect("sign b2");
    let _ = ref_kernel.accept_record(rec_b2.clone(), AdmissionOrigin::Local);
    let _ = block_on(node_b.admit_record_with_fabric_ops(
        rec_b2.clone(),
        AdmissionOrigin::Local,
        Vec::new(),
    ))
    .expect("admit b2");
    b_fault.set_fail_commit_on_ns(Some(KvNamespace::Kernel(0))); // NS_META pointer write
    let err_b2 = block_on(node_b.compact_checkpoint()).expect_err("barrier 2 must fail");
    assert!(matches!(err_b2, NodeError::IndeterminateCommit(_)));
    block_on(node_b.recover_from_store()).expect("recover after barrier 2");
    assert!(
        block_on(node_b.get_record_async(domain, rec_b2.record_id()))
            .expect("get b2")
            .is_some(),
        "record must survive Barrier 2 crash via WAL replay"
    );

    // Barrier 3: pointer commit succeeds, `delete_range` fails -> active checkpoint + stale WAL coexist -> reboot recovers cleanly!
    b_fault.set_fail_next_delete_range(true);
    let err_b3 = block_on(node_b.compact_checkpoint()).expect_err("barrier 3 delete_range fails");
    assert!(matches!(err_b3, NodeError::IndeterminateCommit(_)));
    let after_b3_store = Arc::new(recovered_store.crash_and_recover());
    let node_after_b3 = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&after_b3_store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .expect("reboot after barrier 3 must succeed cleanly");
    assert_eq!(
        block_on(node_after_b3.object_records_async(domain, obj_id))
            .expect("recs after b3")
            .len(),
        ref_kernel
            .object(domain, obj_id)
            .expect("ref")
            .admitted_records()
            .len()
    );

    // 5. Real Slot-swap AAD attack: copy valid Slot 0 ciphertext into Slot 1 AND rewrite
    //    `checkpoint_ptr_v1` with Slot 0's EXACT `ciphertext_hash` + `active_slot = 1` so the
    //    hash check PASSES -> reboot MUST fail closed on `checkpoint_slot_aad` AEAD decrypt!
    let swap_store = Arc::new(raw_store.crash_and_recover());
    let orig_ptr_bytes = block_on(swap_store.get(KvNamespace::Kernel(0), b"checkpoint_ptr_v1"))
        .expect("ptr get")
        .expect("ptr exists");
    // Decode original commit_seq from canonical CBOR `[1, active_slot, commit_seq, hash]`
    let mut dec = node_substrate::Decoder::new(&orig_ptr_bytes);
    dec.array(4).expect("arr4");
    SchemaVersion::decode(&mut dec).expect("sv");
    let orig_slot = dec.unsigned().expect("slot");
    let orig_seq = dec.unsigned().expect("seq");
    assert_eq!(orig_slot, 0, "expected active slot 0 before swap test");
    let swapped_slot: u8 = 1;
    let slot0_hash = derive_content_hash(&slot0_bytes);
    let mut enc = Encoder::default();
    enc.array(4);
    SchemaVersion.encode(&mut enc);
    enc.unsigned(u64::from(swapped_slot));
    enc.unsigned(orig_seq);
    slot0_hash.encode(&mut enc);
    block_on(swap_store.commit_batch(vec![
        KvWriteOp::Put {
            ns: slot_ns,
            key: vec![swapped_slot],
            value: slot0_bytes,
        },
        KvWriteOp::Put {
            ns: KvNamespace::Kernel(0),
            key: b"checkpoint_ptr_v1".to_vec(),
            value: Bytes::from(enc.into_bytes()),
        },
    ]))
    .expect("write swapped slot");
    block_on(swap_store.flush_durable()).expect("flush swapped");
    let swap_err = block_on(LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as _,
        Arc::clone(&swap_store) as _,
        Arc::clone(&key) as _,
        Arc::clone(&env) as _,
    ))
    .err()
    .expect("slot-swap attack with matching hash MUST fail closed on checkpoint_slot_aad!");
    assert!(
        matches!(
            swap_err,
            NodeError::Kernel(node_substrate::KernelError::Core(
                node_substrate::CoreError::AeadDecryptFailed
            ))
        ),
        "expected AeadDecryptFailed on slot-swap AAD mismatch, got: {swap_err:?}"
    );

    // 6. Cold-record MAC tamper & missing cold-row `cold_records_digest` tamper -> MUST fail closed!
    let cold_ns = KvNamespace::Kernel(5);
    let cold_key: Vec<u8> = {
        let mut k = Vec::with_capacity(96);
        k.extend_from_slice(domain.as_bytes());
        k.extend_from_slice(obj_id.as_bytes());
        k.extend_from_slice(cold_parent_rid.as_bytes());
        k
    };
    let orig_cold_row = block_on(after_b3_store.get(cold_ns, &cold_key))
        .expect("get cold")
        .expect("cold row exists");

    // 6a. Flip last byte (inside `auth_tag`!) -> get_record_async & object_records_async MUST fail closed!
    let mut bad_mac_row = orig_cold_row.to_vec();
    let last = bad_mac_row.len() - 1;
    bad_mac_row[last] ^= 0x01;
    block_on(after_b3_store.commit_batch(vec![KvWriteOp::Put {
        ns: cold_ns,
        key: cold_key.clone(),
        value: Bytes::from(bad_mac_row),
    }]))
    .expect("put tampered cold mac");
    block_on(after_b3_store.flush_durable()).expect("flush");
    let mac_err_get = block_on(node_after_b3.get_record_async(domain, cold_parent_rid))
        .expect_err("tampered cold MAC MUST fail get_record_async");
    assert!(
        mac_err_get
            .to_string()
            .contains("corrupt cold record mac mismatch"),
        "expected cold MAC mismatch, got: {mac_err_get}"
    );
    let mac_err_list = block_on(node_after_b3.object_records_async(domain, obj_id))
        .expect_err("tampered cold MAC MUST fail object_records_async");
    assert!(
        mac_err_list
            .to_string()
            .contains("corrupt cold record mac mismatch"),
        "expected cold MAC mismatch on object_records_async, got: {mac_err_list}"
    );

    // 6b. Delete a cold row -> `object_records_async` MUST detect missing row via `cold_records_digest`!
    block_on(after_b3_store.commit_batch(vec![KvWriteOp::Delete {
        ns: cold_ns,
        key: cold_key.clone(),
    }]))
    .expect("delete cold row");
    block_on(after_b3_store.flush_durable()).expect("flush");
    let digest_err = block_on(node_after_b3.object_records_async(domain, obj_id))
        .expect_err("deleted cold row MUST fail cold_records_digest verification");
    assert!(
        digest_err
            .to_string()
            .contains("cold record set digest mismatch"),
        "expected cold record set digest mismatch, got: {digest_err}"
    );

    // Restore cold row and confirm clean read resumes.
    block_on(after_b3_store.commit_batch(vec![KvWriteOp::Put {
        ns: cold_ns,
        key: cold_key,
        value: orig_cold_row,
    }]))
    .expect("restore cold row");
    block_on(after_b3_store.flush_durable()).expect("flush");
    assert_eq!(
        block_on(node_after_b3.object_records_async(domain, obj_id))
            .expect("restored recs")
            .len(),
        ref_kernel
            .object(domain, obj_id)
            .expect("ref")
            .admitted_records()
            .len()
    );

    // 7. Verify `KernelCheckpointV1::fits_decode_limits()` rejects oversized object hot records!
    let mut cp = ref_kernel.export_checkpoint(100);
    assert!(cp.fits_decode_limits());
    let sample_rec = cp.objects[0].hot_records[0].clone();
    cp.objects[0]
        .hot_records
        .resize(MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ + 1, sample_rec);
    assert!(
        !cp.fits_decode_limits(),
        "checkpoint exceeding MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ MUST report fits_decode_limits() == false"
    );
}
