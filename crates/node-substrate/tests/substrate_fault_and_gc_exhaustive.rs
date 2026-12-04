//! Direct L2 `node-substrate` exhaustive fault-injection, WAL crash-recovery,
//! and concurrent step-bounded GC interleaving verification suite.
//!
//! Runs directly against production `LocalNode` + `InMemoryRawStore` + `DeterministicEnv`
//! with zero model-code drift.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use node_substrate::hal::{EnvPort, KeyPort, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobChunkId, BlobRef,
    BoundedCanonicalSet, ChunkDescriptor, ChunkEncoding, ChunkKey, ChunkLogicalLen, CipherHeaderV1,
    CipherKind, CipherObjectV1, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, EndpointId, GcStepOutcome, KernelError,
    LocalNode, MAX_RETENTION_PIN_CHUNKS, NodeError, ObjectFlags, ObjectGenesisV1, ObjectLease,
    ObjectNonce, PhaseSecret, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1,
    RetentionPinRequest, RetentionRef, SignedRecordV1, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WireValue, WritePolicy,
};

/// Deterministic synchronous executor for `LocalNode` futures (which only use in-memory
/// HAL + `tokio::sync::Mutex` and require zero async reactor).
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = pin!(fut);
    for _ in 0..10_000 {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("deterministic LocalNode future did not resolve within step bound");
}

#[derive(Clone, Copy, Debug)]
enum StorageFaultMode {
    CommitBatch,
    FlushBeforeDurable,
    FlushAfterDurable,
}

#[derive(Clone, Copy, Debug)]
enum RecoveryMode {
    InPlaceRecoverFromStore,
    PowerLossCrashReboot,
}

struct TestHarness {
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

fn setup_harness(seed: u8) -> TestHarness {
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

    TestHarness {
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

fn make_external_genesis_record(h: &TestHarness, tag: u8) -> (SignedRecordV1, BlobChunkId, Bytes) {
    let chunk_bytes = Bytes::from(vec![tag; 64]);
    let chunk_id = BlobChunkId::from_bytes([tag; 32]);
    let desc = ChunkDescriptor::new(
        chunk_id,
        h.dom_id,
        ChunkEncoding::none(ChunkLogicalLen::try_from_u32(64).expect("len")),
        ChunkKey::from_bytes([tag.wrapping_add(10); 32]),
        node_substrate::ContentHash::from_bytes([tag.wrapping_add(20); 32]),
    );
    let blob = BlobRef::new(h.dom_id, vec![desc]).expect("blob");
    let payload = RecordPayloadV1::External(blob.clone());
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: h.user.user_id(),
        creation_nonce: [tag; 32],
        initial_content_root: Some(payload.content_root()),
    };
    let oid = spec.derive_object_id(h.dom_id);
    let pt = RecordPlaintextV1::genesis(
        spec,
        Some(payload),
        BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("ref"),
    )
    .expect("pt");
    let rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: h.dom_id,
            object: oid,
            author: h.device.device_ref(),
            policy_phase: h.phase0,
            parents: BoundedCanonicalSet::empty(),
        },
        &pt,
        &h.secret0,
        ObjectNonce::from_bytes([tag; 24]),
        &h.device,
    )
    .expect("seal");
    (rec, chunk_id, chunk_bytes)
}

#[test]
fn indeterminate_commit_fault_matrix_blocks_writes_and_gc_until_recovery() {
    let fault_modes = [
        StorageFaultMode::CommitBatch,
        StorageFaultMode::FlushBeforeDurable,
        StorageFaultMode::FlushAfterDurable,
    ];
    let recovery_modes = [
        RecoveryMode::InPlaceRecoverFromStore,
        RecoveryMode::PowerLossCrashReboot,
    ];

    let mut seed = 0x10u8;
    for fault in fault_modes {
        for recovery in recovery_modes {
            seed = seed.wrapping_add(7);
            let h = setup_harness(seed);

            // 1. Commit baseline durable record `rec_base` cleanly.
            let (rec_base, cid_base, bytes_base) = make_external_genesis_record(&h, seed + 1);
            block_on(h.store.put_blob_chunk(cid_base, bytes_base)).expect("put base chunk");
            assert!(matches!(
                block_on(h.node.admit_record_with_fabric_ops(
                    rec_base.clone(),
                    AdmissionOrigin::Local,
                    Vec::new(),
                )),
                Ok(AcceptOutcome::Admitted { .. })
            ));

            // 2. Stage blob for `rec_fault`, inject the target storage fault, and attempt commit.
            let (rec_fault, cid_fault, bytes_fault) = make_external_genesis_record(&h, seed + 2);
            block_on(h.store.put_blob_chunk(cid_fault, bytes_fault)).expect("put fault chunk");
            match fault {
                StorageFaultMode::CommitBatch => h.store.set_fail_next_commit(true),
                StorageFaultMode::FlushBeforeDurable => h.store.set_fail_next_flush(true),
                StorageFaultMode::FlushAfterDurable => {
                    h.store.set_fail_next_flush_after_durable(true);
                }
            }

            let err = block_on(h.node.admit_record_with_fabric_ops(
                rec_fault.clone(),
                AdmissionOrigin::Local,
                Vec::new(),
            ))
            .expect_err("injected storage failure must fail commit");
            assert!(
                matches!(err, NodeError::IndeterminateCommit(_)),
                "fault {fault:?} must return IndeterminateCommit, got {err:?}"
            );
            assert!(
                h.node.is_commit_indeterminate(),
                "latch must be active after {fault:?}"
            );

            // 3. While latched, EVERY subsequent write, pin, GC mark, and GC sweep MUST be hard-blocked!
            let (rec_blocked, cid_blocked, bytes_blocked) =
                make_external_genesis_record(&h, seed + 3);
            block_on(h.store.put_blob_chunk(cid_blocked, bytes_blocked)).expect("put blocked");
            assert!(matches!(
                block_on(h.node.admit_record_with_fabric_ops(
                    rec_blocked.clone(),
                    AdmissionOrigin::Local,
                    Vec::new(),
                )),
                Err(NodeError::IndeterminateCommit(_))
            ));
            assert!(matches!(
                block_on(h.node.put_pinned_opaque_chunk(
                    Bytes::from_static(b"blocked-pin"),
                    rec_blocked.record_id(),
                    NonZeroU64::new(60_000).expect("ttl"),
                    Vec::new(),
                )),
                Err(NodeError::IndeterminateCommit(_))
            ));
            assert!(matches!(
                block_on(h.node.step_gc_mark_only(16)),
                Err(NodeError::IndeterminateCommit(_))
            ));
            assert!(matches!(
                block_on(h.node.finish_gc_sweep(&[cid_fault, cid_base])),
                Err(NodeError::IndeterminateCommit(_))
            ));
            // Disk-committed blob MUST STILL physically exist in store!
            assert!(
                block_on(h.store.get_blob_chunk(cid_fault))
                    .expect("get")
                    .is_some(),
                "GC sweep or failed commit must NEVER delete cid_fault while indeterminate"
            );

            // 4. Execute target recovery mode and verify exact WAL-to-memory consistency.
            let (active_node, active_store) = match recovery {
                RecoveryMode::InPlaceRecoverFromStore => {
                    block_on(h.node.recover_from_store()).expect("in-place recover");
                    assert!(!h.node.is_commit_indeterminate());
                    (Arc::clone(&h.node), h.store.clone())
                }
                RecoveryMode::PowerLossCrashReboot => {
                    let crashed_store = h.store.crash_and_recover();
                    let net2 = h.net_hub.register_endpoint(h.endpoint);
                    let rebooted = block_on(LocalNode::boot_from_store(
                        h.device.clone(),
                        net2 as Arc<dyn RawNetPort>,
                        Arc::new(crashed_store.clone()) as Arc<dyn RawStorePort>,
                        Arc::new(InMemoryKey::from_seed(h.key_seed)) as Arc<dyn KeyPort>,
                        Arc::clone(&h.env) as Arc<dyn EnvPort>,
                    ))
                    .expect("cold reboot after power loss");
                    assert!(!rebooted.is_commit_indeterminate());
                    (rebooted, crashed_store)
                }
            };

            // Determine whether `rec_fault` legally persisted in the surviving WAL:
            // - CommitBatch: commit_batch never applied -> absent in both recoveries.
            // - FlushBeforeDurable: applied to live store (survives in-place recover_from_store
            //   after flush_durable succeeds), discarded by power-loss crash_and_recover.
            // - FlushAfterDurable: already durable on disk -> MUST survive BOTH recoveries!
            let expect_fault_rec_present = match (fault, recovery) {
                (StorageFaultMode::CommitBatch, _) => false,
                (StorageFaultMode::FlushBeforeDurable, RecoveryMode::InPlaceRecoverFromStore) => {
                    true
                }
                (StorageFaultMode::FlushBeforeDurable, RecoveryMode::PowerLossCrashReboot) => false,
                (StorageFaultMode::FlushAfterDurable, _) => true,
            };

            let admitted_ids: BTreeSet<_> = block_on(active_node.domain_records_async(h.dom_id))
                .expect("records")
                .into_iter()
                .map(|r| r.record_id())
                .collect();
            assert!(
                admitted_ids.contains(&rec_base.record_id()),
                "baseline durable record must ALWAYS survive ({fault:?}, {recovery:?})"
            );
            assert_eq!(
                admitted_ids.contains(&rec_fault.record_id()),
                expect_fault_rec_present,
                "fault record presence mismatch for ({fault:?}, {recovery:?})"
            );

            // 5. Subsequent write + GC MUST succeed cleanly without commit_seq clobbering,
            //    and survive another cold reboot!
            let (rec_after, cid_after, bytes_after) = make_external_genesis_record(&h, seed + 4);
            block_on(active_store.put_blob_chunk(cid_after, bytes_after)).expect("put after");
            assert!(matches!(
                block_on(active_node.admit_record_with_fabric_ops(
                    rec_after.clone(),
                    AdmissionOrigin::Local,
                    Vec::new(),
                )),
                Ok(AcceptOutcome::Admitted { .. })
            ));

            // Run full GC sweep and verify all live chunks survive.
            assert!(matches!(
                block_on(active_node.step_conservative_gc(64)),
                Ok(GcStepOutcome::Complete { .. })
            ));
            assert!(
                block_on(active_store.get_blob_chunk(cid_base))
                    .expect("get base")
                    .is_some()
            );
            assert!(
                block_on(active_store.get_blob_chunk(cid_after))
                    .expect("get after")
                    .is_some()
            );
            if expect_fault_rec_present {
                assert!(
                    block_on(active_store.get_blob_chunk(cid_fault))
                        .expect("get fault")
                        .is_some(),
                    "reconciled durable fault blob must NEVER be GC'd ({fault:?}, {recovery:?})"
                );
            }

            // Final cold reboot confirms monotonic commit_seq replay preserved EVERY committed record.
            let final_store = active_store.crash_and_recover();
            let net3 = h.net_hub.register_endpoint(h.endpoint);
            let final_node = block_on(LocalNode::boot_from_store(
                h.device.clone(),
                net3 as Arc<dyn RawNetPort>,
                Arc::new(final_store) as Arc<dyn RawStorePort>,
                Arc::new(InMemoryKey::from_seed(h.key_seed)) as Arc<dyn KeyPort>,
                Arc::clone(&h.env) as Arc<dyn EnvPort>,
            ))
            .expect("final cold reboot");
            let final_ids: BTreeSet<_> = block_on(final_node.domain_records_async(h.dom_id))
                .expect("final records")
                .into_iter()
                .map(|r| r.record_id())
                .collect();
            assert!(final_ids.contains(&rec_base.record_id()));
            assert!(final_ids.contains(&rec_after.record_id()));
            assert_eq!(
                final_ids.contains(&rec_fault.record_id()),
                expect_fault_rec_present
            );
        }
    }
}

#[test]
fn concurrent_step_bounded_gc_mark_sweep_races_and_monotonic_pin_reboot_safety() {
    let h = setup_harness(0x90);

    // Seed a baseline rooted record, an explicit domain root (so unrooted objects can be leased
    // concurrently during Sweep), a pre-mark chunk lease (acquired before the GC write barrier
    // activates), an unrooted object whose chunks are protected solely by an object-only lease,
    // a garbage chunk, an uncommitted chunk for concurrent lease, an uncommitted chunk for
    // concurrent admission, and an opaque chunk for RetentionPin.
    let (rec_base, cid_base, bytes_base) = make_external_genesis_record(&h, 0xB1);
    block_on(h.store.put_blob_chunk(cid_base, bytes_base)).expect("base");
    assert!(matches!(
        block_on(h.node.admit_record_with_fabric_ops(
            rec_base.clone(),
            AdmissionOrigin::Local,
            Vec::new(),
        )),
        Ok(AcceptOutcome::Admitted { .. })
    ));
    let dc_root = DomainControlRecordV1::sign_with_seal(
        h.dom_id,
        BoundedCanonicalSet::singleton(h.phase0).expect("parent"),
        1,
        0,
        None,
        DomainControlOp::SetDomainRoot {
            root_object: rec_base.context.object,
        },
        None,
        &h.device,
    );
    block_on(h.node.apply_domain_control(dc_root)).expect("set domain root");

    let (rec_obj_lease, cid_obj_lease, bytes_obj_lease) = make_external_genesis_record(&h, 0xB5);
    block_on(h.store.put_blob_chunk(cid_obj_lease, bytes_obj_lease)).expect("obj lease chunk");
    assert!(matches!(
        block_on(h.node.admit_record_with_fabric_ops(
            rec_obj_lease.clone(),
            AdmissionOrigin::Local,
            Vec::new(),
        )),
        Ok(AcceptOutcome::Admitted { .. })
    ));

    let cid_pre_mark_lease = BlobChunkId::from_bytes([0xB4; 32]);
    block_on(h.store.put_blob_chunk(
        cid_pre_mark_lease,
        Bytes::from_static(b"leased-before-mark"),
    ))
    .expect("pre mark lease chunk");
    let _pre_mark_lease = h
        .node
        .acquire_object_lease(ObjectLease {
            objects: BTreeSet::new(),
            chunks: BTreeSet::from([cid_pre_mark_lease]),
        })
        .expect("pre mark lease");

    let cid_garbage = BlobChunkId::from_bytes([0xEE; 32]);
    block_on(
        h.store
            .put_blob_chunk(cid_garbage, Bytes::from_static(b"unreferenced-garbage")),
    )
    .expect("garbage");

    let (rec_race_admit, cid_race_admit, bytes_race_admit) = make_external_genesis_record(&h, 0xB2);
    block_on(h.store.put_blob_chunk(cid_race_admit, bytes_race_admit)).expect("race admit");

    let cid_race_lease = BlobChunkId::from_bytes([0xB3; 32]);
    block_on(
        h.store
            .put_blob_chunk(cid_race_lease, Bytes::from_static(b"leased-during-mark")),
    )
    .expect("race lease");

    // Step 1: Run resumable Mark to completion BEFORE concurrent writes/leases/pins arrive.
    // Because `cid_race_admit`, `cid_race_lease`, and unrooted `cid_obj_lease` are not yet
    // rooted/leased, Mark flags them as candidates while respecting `cid_base` and
    // `cid_pre_mark_lease` (acquired before write-barrier activation)!
    let mark_candidates = loop {
        match block_on(h.node.step_gc_mark_only(1)).expect("mark step") {
            GcStepOutcome::BudgetPaused { .. } => continue,
            GcStepOutcome::Complete { reclaimable, .. } => break reclaimable,
            GcStepOutcome::ConservativeAbortPendingDeps => panic!("unexpected pending deps"),
        }
    };
    assert!(mark_candidates.contains(&cid_garbage));
    assert!(mark_candidates.contains(&cid_race_admit));
    assert!(mark_candidates.contains(&cid_race_lease));
    assert!(mark_candidates.contains(&cid_obj_lease));
    assert!(!mark_candidates.contains(&cid_base));
    assert!(!mark_candidates.contains(&cid_pre_mark_lease));

    // Step 2: Concurrently admit `rec_race_admit`, acquire a chunk `ObjectLease` on
    // `cid_race_lease`, acquire an object-only `ObjectLease` on `rec_obj_lease` (whose chunk is
    // not listed in `lease.chunks` or `barrier_chunks`), and register a `RetentionPin` with 10s
    // monotonic TTL!
    assert!(matches!(
        block_on(h.node.admit_record_with_fabric_ops(
            rec_race_admit.clone(),
            AdmissionOrigin::Local,
            Vec::new(),
        )),
        Ok(AcceptOutcome::Admitted { .. })
    ));
    let _lease = h
        .node
        .acquire_object_lease(ObjectLease {
            objects: BTreeSet::new(),
            chunks: BTreeSet::from([cid_race_lease]),
        })
        .expect("lease");
    let _obj_lease = h
        .node
        .acquire_object_lease(ObjectLease {
            objects: BTreeSet::from([(h.dom_id, rec_obj_lease.context.object)]),
            chunks: BTreeSet::new(),
        })
        .expect("object-only lease");
    let (cid_pinned, _receipt) = block_on(h.node.put_pinned_opaque_chunk(
        Bytes::from_static(b"pinned-drop-envelope"),
        rec_race_admit.record_id(),
        NonZeroU64::new(10_000).expect("ttl"),
        Vec::new(),
    ))
    .expect("pin");

    // Jump untrusted wall clock wildly (+10 years, then back to 0): MUST NEVER expire monotonic pin!
    h.env.jump_wall_clock_ms(2_015_000_000_000);
    h.env.jump_wall_clock_ms(0);
    assert!(
        h.node
            .is_retention_pin_active(rec_race_admit.record_id())
            .expect("pin active")
    );

    // Step 3: Finish Sweep with the stale Mark candidates + pre-mark leased + pinned chunk:
    // `write_sweep_gate` re-verifies ALL retention roots -> MUST keep base, pre_mark_lease,
    // obj_lease, race_admit, race_lease, and pinned, while physically deleting ONLY `cid_garbage`!
    let mut sweep_input = mark_candidates;
    sweep_input.push(cid_pre_mark_lease);
    sweep_input.push(cid_pinned);
    let sweep_out = block_on(h.node.finish_gc_sweep(&sweep_input)).expect("sweep");
    let GcStepOutcome::Complete { reclaimable, .. } = sweep_out else {
        panic!("expected Complete");
    };
    assert_eq!(reclaimable, vec![cid_garbage]);
    assert!(
        block_on(h.store.get_blob_chunk(cid_garbage))
            .expect("get")
            .is_none()
    );
    for protected in [
        cid_base,
        cid_pre_mark_lease,
        cid_obj_lease,
        cid_race_admit,
        cid_race_lease,
        cid_pinned,
    ] {
        assert!(
            block_on(h.store.get_blob_chunk(protected))
                .expect("get protected")
                .is_some(),
            "concurrently rooted/leased/pinned chunk {protected:?} MUST survive GC sweep"
        );
    }

    // Step 4: Advance monotonic clock 6s (< 10s TTL), reboot (`boot_epoch` increments),
    // jump wall clock +50 years, and run GC -> fail-closed re-anchored pin MUST still survive!
    h.env.advance_ms(6_000);
    block_on(h.node.checkpoint_retention_pins()).expect("checkpoint pins");
    let reboot_store = h.store.crash_and_recover();
    h.env.jump_wall_clock_ms(3_500_000_000_000);
    let net2 = h.net_hub.register_endpoint(h.endpoint);
    let rebooted = block_on(LocalNode::boot_from_store(
        h.device.clone(),
        net2 as Arc<dyn RawNetPort>,
        Arc::new(reboot_store.clone()) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(h.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&h.env) as Arc<dyn EnvPort>,
    ))
    .expect("reboot");
    assert!(
        rebooted
            .is_retention_pin_active(rec_race_admit.record_id())
            .expect("pin active after reboot")
    );
    assert!(matches!(
        block_on(rebooted.step_conservative_gc(64)),
        Ok(GcStepOutcome::Complete { .. })
    ));
    assert!(
        block_on(reboot_store.get_blob_chunk(cid_pinned))
            .expect("get pinned after reboot gc")
            .is_some(),
        "fail-closed re-anchored RetentionPin MUST protect chunk across reboot & wall-clock jump"
    );

    // Step 5: Once real monotonic uptime exceeds remaining TTL (4s remaining -> advance 5s),
    // pin expires cleanly and GC reclaims `cid_pinned`.
    h.env.advance_ms(5_000);
    assert!(
        !rebooted
            .is_retention_pin_active(rec_race_admit.record_id())
            .expect("pin expired")
    );
    assert!(matches!(
        block_on(rebooted.step_conservative_gc(64)),
        Ok(GcStepOutcome::Complete { .. })
    ));
    assert!(
        block_on(reboot_store.get_blob_chunk(cid_pinned))
            .expect("get expired pin")
            .is_none(),
        "expired RetentionPin chunk must be reclaimed once real monotonic TTL elapses"
    );
}

#[test]
fn retention_pin_rejects_oversized_single_row_and_sharded_pins_survive_cold_reboot() {
    let h = setup_harness(0x70);
    let total_chunks = MAX_RETENTION_PIN_CHUNKS + 616;
    let mut all_cids = BTreeSet::new();
    let mut batch = Vec::with_capacity(total_chunks);
    for i in 0..total_chunks {
        let mut id_bytes = [0u8; 32];
        id_bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
        id_bytes[8] = 0xAA;
        let cid = BlobChunkId::from_bytes(id_bytes);
        all_cids.insert(cid);
        batch.push((cid, Bytes::from_static(b"x")));
    }
    block_on(h.store.put_blob_chunks(batch)).expect("put 17k chunks");

    // 1. Single RetentionPin exceeding MAX_RETENTION_PIN_CHUNKS MUST fail closed BEFORE writing
    //    to NS_RETENTION_PINS (preventing undecodable rows that would brick cold reboot).
    let oversized_err = block_on(h.node.pin_retention(
        RetentionPinRequest {
            pin_id: RecordId::from_bytes([0xE1; 32]),
            protected_chunks: all_cids.clone(),
            ttl_ms: NonZeroU64::new(60_000).expect("nz"),
        },
        Vec::new(),
    ))
    .expect_err("oversized single pin must be rejected");
    assert!(matches!(
        oversized_err,
        NodeError::Kernel(KernelError::QuotaExceeded)
    ));

    // 2. Sharded replacement splits across two bounded pins atomically, protects all 17,000 chunks
    //    from GC, and decodes cleanly across cold reboot.
    let ordered: Vec<BlobChunkId> = all_cids.iter().copied().collect();
    let shard0 = RecordId::from_bytes([0xE2; 32]);
    let shard1 = RecordId::from_bytes([0xE3; 32]);
    let new_pins = vec![
        RetentionPinRequest {
            pin_id: shard0,
            protected_chunks: ordered[..MAX_RETENTION_PIN_CHUNKS]
                .iter()
                .copied()
                .collect(),
            ttl_ms: NonZeroU64::new(60_000).expect("nz"),
        },
        RetentionPinRequest {
            pin_id: shard1,
            protected_chunks: ordered[MAX_RETENTION_PIN_CHUNKS..]
                .iter()
                .copied()
                .collect(),
            ttl_ms: NonZeroU64::new(60_000).expect("nz"),
        },
    ];
    let receipts = block_on(
        h.node
            .replace_retention_pin_shards(&[], new_pins, Vec::new()),
    )
    .expect("sharded");
    assert_eq!(receipts.len(), 2);

    // Cold reboot MUST decode both sharded pins without Corrupt/LimitExceeded and protect all chunks.
    let reboot_store = h.store.crash_and_recover();
    let rebooted = block_on(LocalNode::boot_from_store(
        h.device.clone(),
        h.net_hub.register_endpoint(h.endpoint) as Arc<dyn RawNetPort>,
        Arc::new(reboot_store.clone()) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(h.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&h.env) as Arc<dyn EnvPort>,
    ))
    .expect("cold reboot with sharded retention pins");
    assert!(rebooted.is_retention_pin_active(shard0).expect("s0"));
    assert!(rebooted.is_retention_pin_active(shard1).expect("s1"));
    let gc_out = block_on(rebooted.step_conservative_gc(64)).expect("gc");
    assert!(matches!(
        gc_out,
        GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable.is_empty()
    ));
}

#[test]
fn pending_deps_isolated_per_domain_and_cleared_on_register_phase_secret() {
    let h = setup_harness(0x80);
    let healthy_dom = h.dom_id;
    let stalled_dom = AccessDomainId::from_bytes([0x89; 32]);

    let stalled_secret = PhaseSecret::from_bytes([0x8A; 32]);
    let stalled_gen = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: stalled_dom,
            topology: DomainTopology::Root,
            founder: h.user.user_id(),
        },
        BTreeMap::new(),
        node_substrate::derive_phase_secret_commit(stalled_dom, &stalled_secret),
        None,
        &h.device,
    );
    let stalled_phase = block_on(h.node.apply_domain_control(stalled_gen)).expect("stalled dom");

    // Put one unreferenced valid CipherObjectV1 chunk in `healthy_dom` and one in `stalled_dom`.
    let make_framed_chunk = |dom: AccessDomainId, tag: u8| -> (BlobChunkId, Bytes) {
        let header = CipherHeaderV1::new(
            CipherKind::DataChunk,
            dom,
            8,
            ObjectNonce::from_bytes([tag; 24]),
        )
        .expect("hdr");
        let obj = CipherObjectV1::new(header, vec![tag; 24]).expect("cipher obj");
        (obj.id(), Bytes::from(obj.to_canonical_bytes()))
    };
    let (healthy_garbage_cid, healthy_garbage_bytes) = make_framed_chunk(healthy_dom, 0x11);
    let (stalled_chunk_cid, stalled_chunk_bytes) = make_framed_chunk(stalled_dom, 0x22);
    block_on(
        h.store
            .put_blob_chunk(healthy_garbage_cid, healthy_garbage_bytes),
    )
    .expect("put h");
    block_on(
        h.store
            .put_blob_chunk(stalled_chunk_cid, stalled_chunk_bytes),
    )
    .expect("put s");

    // Admit a remote record for `stalled_dom` BEFORE `stalled_secret` is registered -> records an
    // empty-parent PendingRecorded entry in `NS_PENDING_DEPS` for `stalled_dom` only!
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("chat.msg@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: h.user.user_id(),
        creation_nonce: [0x8B; 32],
        initial_content_root: None,
    };
    let oid = spec.derive_object_id(stalled_dom);
    let rec_waiting_secret = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: stalled_dom,
            object: oid,
            author: h.device.device_ref(),
            policy_phase: stalled_phase,
            parents: BoundedCanonicalSet::empty(),
        },
        &RecordPlaintextV1::genesis(spec, None, BoundedCanonicalSet::empty()).expect("pt"),
        &stalled_secret,
        ObjectNonce::from_bytes([0x8C; 24]),
        &h.device,
    )
    .expect("seal waiting");
    assert!(matches!(
        block_on(h.node.admit_record_with_fabric_ops(
            rec_waiting_secret,
            AdmissionOrigin::Remote,
            Vec::new()
        )),
        Ok(AcceptOutcome::PendingDependency { .. })
    ));

    // 1. GC MUST still reclaim `healthy_dom`'s dead chunk while protecting `stalled_dom`'s chunk!
    let gc1 = block_on(h.node.step_conservative_gc(64)).expect("gc1");
    assert!(matches!(
        gc1,
        GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable == &vec![healthy_garbage_cid]
    ));
    assert!(
        block_on(h.store.get_blob_chunk(healthy_garbage_cid))
            .expect("get h")
            .is_none(),
        "healthy domain dead chunk MUST be reclaimed despite unrelated domain pending dep"
    );
    assert!(
        block_on(h.store.get_blob_chunk(stalled_chunk_cid))
            .expect("get s")
            .is_some(),
        "stalled domain chunk MUST remain protected while stalled_dom has pending deps"
    );

    // 2. With only `stalled_dom`'s chunk remaining, GC aborts fail-closed for `stalled_dom`.
    assert_eq!(
        block_on(h.node.step_conservative_gc(64)).expect("gc2"),
        GcStepOutcome::ConservativeAbortPendingDeps
    );

    // 3. Registering `stalled_secret` MUST atomically clear empty-parent pending deps for
    //    `(stalled_dom, stalled_phase)`, unblocking GC cleanly (even without replaying the record)!
    block_on(
        h.node
            .register_phase_secret(stalled_dom, stalled_phase, stalled_secret),
    )
    .expect("reg secret");
    let gc3 = block_on(h.node.step_conservative_gc(64)).expect("gc3");
    assert!(matches!(
        gc3,
        GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable == &vec![stalled_chunk_cid]
    ));
    assert!(
        block_on(h.store.get_blob_chunk(stalled_chunk_cid))
            .expect("get s after")
            .is_none()
    );
}

#[test]
fn incremental_reconcile_index_matches_exact_set_and_abort_blob_write_preserves_quota_across_reboot()
 {
    let h = setup_harness(0xA7);
    let dom = h.dom_id;
    let phase = h.phase0;
    let secret = h.secret0.clone();

    // 1. Verify incremental persisted reconcile accumulators match `ReconcileIndex::from_ids`
    //    across multiple objects & records, and clear cleanly on `forget_domain`.
    let mut all_rids = Vec::new();
    let mut obj_ids = Vec::new();
    for obj_idx in 0u8..4 {
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.note@1").expect("t"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: h.user.user_id(),
            creation_nonce: [0xA0u8.wrapping_add(obj_idx); 32],
            initial_content_root: None,
        };
        let oid = spec.derive_object_id(dom);
        obj_ids.push(oid);
        let gen_rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom,
                object: oid,
                author: h.device.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::empty(),
            },
            &RecordPlaintextV1::genesis(spec, None, BoundedCanonicalSet::empty()).expect("gen"),
            &secret,
            ObjectNonce::from_bytes([0xB0u8.wrapping_add(obj_idx); 24]),
            &h.device,
        )
        .expect("seal gen");
        let gen_id = gen_rec.record_id();
        assert!(matches!(
            block_on(h.node.admit_record_with_fabric_ops(
                gen_rec,
                AdmissionOrigin::Local,
                Vec::new()
            )),
            Ok(AcceptOutcome::Admitted { .. })
        ));
        all_rids.push(gen_id);
    }

    let exact_index = node_substrate::ReconcileIndex::from_ids(all_rids.clone());
    let (exact_cnt, exact_fp) = node_substrate::ReconcileStore::range_summary(
        &exact_index,
        node_substrate::ReconcileBound::ZERO,
        node_substrate::ReconcileBound::Infinity,
    );
    let inc_acc = block_on(h.node.domain_scoped_reconcile_accumulator(dom, None)).expect("acc");
    assert_eq!(inc_acc.count(), exact_cnt);
    assert_eq!(inc_acc.finalize(), exact_fp);

    let mut store = block_on(h.node.load_domain_reconcile_store(dom, None)).expect("store");
    block_on(store.prepare_initial(&h.node)).expect("prep");
    let (store_cnt, store_fp) = node_substrate::ReconcileStore::range_summary(
        &store,
        node_substrate::ReconcileBound::ZERO,
        node_substrate::ReconcileBound::Infinity,
    );
    assert_eq!((store_cnt, store_fp), (exact_cnt, exact_fp));

    // 2. Verify `abort_blob_write` frees quota immediately, survives cold reboot without drifting
    //    `total_physical_blob_bytes`, and GC sweep does not double-subtract aborted staged chunks.
    let session = h
        .node
        .begin_blob_write(dom, node_substrate::BlobCompressionPolicy::Off)
        .expect("begin blob");
    // Stream > MAX_CHUNK_BYTES (4 MiB) of varying bytes so finalized FastCDC chunks flush to disk
    // before the session is aborted.
    let stream_len = usize::try_from(node_substrate::MAX_CHUNK_BYTES).expect("fits") + 64 * 1024;
    let mut staged_payload = vec![0u8; stream_len];
    let mut prng: u64 = 0x9E37_79B9_7F4A_7C15;
    for byte in &mut staged_payload {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        *byte = (prng >> 56) as u8;
    }
    block_on(h.node.write_blob_chunk(session, &staged_payload)).expect("write staged");
    let before_abort_stats = h.node.storage_stats().expect("stats before").physical_bytes;
    let before_abort_disk = block_on(h.node.inspect_storage_accounting(1024))
        .expect("acct before")
        .total_physical_blob_bytes;
    assert!(
        before_abort_stats > 0 && before_abort_disk == before_abort_stats,
        "staged blob must flush chunks and charge physical quota (stats={before_abort_stats}, disk={before_abort_disk})"
    );
    h.node.abort_blob_write(session).expect("abort");
    let after_abort_stats = h
        .node
        .storage_stats()
        .expect("stats after abort")
        .physical_bytes;
    assert_eq!(
        after_abort_stats, 0,
        "abort_blob_write must immediately release staged physical quota"
    );
    let after_abort_acct =
        block_on(h.node.inspect_storage_accounting(1024)).expect("acct after abort");
    assert_eq!(
        after_abort_acct.reclaimable_blob_bytes, before_abort_disk,
        "aborted staged chunks must become immediately reclaimable by GC"
    );

    // GC sweep reclaims the orphaned staged chunks without underflowing or double-subtracting.
    let gc_out = block_on(h.node.step_conservative_gc(128)).expect("gc after abort");
    assert!(matches!(gc_out, GcStepOutcome::Complete { .. }));
    assert_eq!(
        h.node
            .storage_stats()
            .expect("stats after gc")
            .physical_bytes,
        0
    );
    let after_gc = block_on(h.node.inspect_storage_accounting(1024))
        .expect("acct after gc")
        .total_physical_blob_bytes;
    assert_eq!(after_gc, 0);

    // Cold reboot recomputes exact physical quota = 0 (no persisted drift!).
    let reboot_store = h.store.crash_and_recover();
    let rebooted = block_on(LocalNode::boot_from_store(
        h.device.clone(),
        h.net_hub.register_endpoint(h.endpoint) as Arc<dyn RawNetPort>,
        Arc::new(reboot_store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(h.key_seed)) as Arc<dyn KeyPort>,
        Arc::clone(&h.env) as Arc<dyn EnvPort>,
    ))
    .expect("cold reboot after abort_blob_write");
    assert_eq!(
        rebooted
            .storage_stats()
            .expect("stats reboot")
            .physical_bytes,
        0
    );
    let after_reboot = block_on(rebooted.inspect_storage_accounting(1024))
        .expect("acct reboot")
        .total_physical_blob_bytes;
    assert_eq!(after_reboot, 0);

    // `forget_domain` wipes incremental reconcile index cleanly.
    block_on(rebooted.forget_domain(dom)).expect("forget");
    let after_forget = block_on(rebooted.domain_scoped_reconcile_accumulator(dom, None))
        .expect("acc after forget");
    assert_eq!(after_forget.count(), 0);
}
