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
use node_substrate::hal::{KvNamespace, KvWriteOp, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BoundedCanonicalSet,
    CompactionPolicy, DagPolicy, DeviceIdentity, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainTopology, DomainVisibility, EndpointId, FabricKvOp, InlinePayload,
    LocalNode, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, NodeError, ObjectFlags,
    ObjectGenesisV1, ObjectNonce, PhaseSecret, RecordContextV1, RecordId, RecordPayloadV1,
    RecordPlaintextV1, SignedRecordV1, StorageEpoch, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WritePolicy,
};
use replica_kernel::Kernel;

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
