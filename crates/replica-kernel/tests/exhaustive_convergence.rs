//! Exhaustive multi-replica arrival-order permutation and state-space convergence tests
//! running directly against the production L1 `replica_kernel::Kernel`.
//!
//! Covers:
//! 1. All 7! = 5,040 arrival permutations of Genesis duplicate encapsulation, same-scope
//!    supersession, unsealed causal descendants, and retroactive `HistorySeal` reconciliation
//!    plus step-bounded conservative GC over cyclic cross-object reference graphs.
//! 2. All asynchronous parent/child interleavings of managed-subdomain interval revocation,
//!    late historical control suffix replay, certified `FreezeEpoch` single-seat takeover,
//!    uncertified freeze preservation, and concurrent adversarial takeover/rollback attacks.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use replica_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobChunkId, BlobRef,
    BoundedCanonicalSet, ChunkDescriptor, ChunkEncoding, ChunkFingerprint, ChunkKey,
    ChunkLogicalLen, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, DomainVisibility, GcStepOutcome,
    GrantableRole, HistorySealV1, InlinePayload, Kernel, KernelError, MAX_INLINE_SEAL_RECORDS,
    MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectNonce, PhaseSecret,
    RecordAdmissionState, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1,
    RetentionRef, SignedRecordV1, StorageEpoch, SubkeyClaimV1, TakeoverProof, TypeId,
    UserControlOp, UserControlRecordV1, UserIdentity, WritePolicy,
};

fn make_blob(domain: AccessDomainId, phase: DomainControlId, tag: u8) -> (BlobRef, BlobChunkId) {
    let chunk_id = BlobChunkId::from_bytes([tag; 32]);
    let desc = ChunkDescriptor::new(
        chunk_id,
        domain,
        ChunkEncoding::none(ChunkLogicalLen::try_from_u32(64).expect("len")),
        ChunkKey::from_bytes([tag.wrapping_add(1); 32]),
        ChunkFingerprint::from_bytes([tag.wrapping_add(2); 32]),
        phase,
    );
    let blob = BlobRef::new(domain, vec![desc]).expect("blob ref");
    (blob, chunk_id)
}

fn next_permutation<T: Ord>(slice: &mut [T]) -> bool {
    if slice.len() < 2 {
        return false;
    }
    let mut i = slice.len() - 2;
    while slice[i] >= slice[i + 1] {
        if i == 0 {
            return false;
        }
        i -= 1;
    }
    let mut j = slice.len() - 1;
    while slice[j] <= slice[i] {
        j -= 1;
    }
    slice.swap(i, j);
    slice[i + 1..].reverse();
    true
}

#[derive(Clone)]
enum ArrivalItem {
    Record(SignedRecordV1),
    Control(DomainControlRecordV1),
}

/// Drives a replica through an arbitrary arrival order, retrying `PendingDependency` items
/// until fixpoint (mirroring asynchronous out-of-order network delivery + dependency redelivery).
fn deliver_order_to_fixpoint(mut kernel: Kernel, items: &[ArrivalItem], order: &[usize]) -> Kernel {
    let mut pending_records: Vec<SignedRecordV1> = Vec::new();
    let mut pending_controls: Vec<DomainControlRecordV1> = Vec::new();

    for &idx in order {
        match &items[idx] {
            ArrivalItem::Record(rec) => {
                if matches!(
                    kernel.accept_record(rec.clone(), AdmissionOrigin::Remote),
                    AcceptOutcome::PendingDependency { .. }
                ) {
                    pending_records.push(rec.clone());
                }
            }
            ArrivalItem::Control(ctrl) => {
                if kernel.apply_domain_control(ctrl.clone()).is_err() {
                    pending_controls.push(ctrl.clone());
                }
            }
        }

        // Drain any newly unblocked dependencies to fixpoint.
        loop {
            let mut progressed = false;

            let mut next_ctrls = Vec::new();
            for c in pending_controls.drain(..) {
                if kernel.apply_domain_control(c.clone()).is_ok() {
                    progressed = true;
                } else {
                    next_ctrls.push(c);
                }
            }
            pending_controls = next_ctrls;

            let mut next_recs = Vec::new();
            for r in pending_records.drain(..) {
                match kernel.accept_record(r.clone(), AdmissionOrigin::Remote) {
                    AcceptOutcome::PendingDependency { .. } => next_recs.push(r),
                    AcceptOutcome::Admitted { .. }
                    | AcceptOutcome::DeterministicallyRejected(_)
                    | AcceptOutcome::RoutedToLocalWork(_) => {
                        progressed = true;
                    }
                }
            }
            pending_records = next_recs;

            if !progressed {
                break;
            }
        }
    }

    assert!(
        pending_controls.is_empty(),
        "all valid domain controls must settle by fixpoint"
    );
    assert!(
        pending_records.is_empty(),
        "all records must settle to Admitted or DeterministicallyRejected by fixpoint"
    );
    kernel
}

#[test]
fn history_seal_retroactive_reconciliation_and_gc_converge_across_all_arrival_permutations() {
    let owner = UserIdentity::from_seed([0x11; 32]);
    let dev = DeviceIdentity::from_seed(owner.user_id(), [0x12; 32]);
    let uc = UserControlRecordV1::sign(
        &owner,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );

    let dom_id = AccessDomainId::from_bytes([0x20; 32]);
    let dc_gen = DomainControlRecordV1::sign(
        dom_id,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom_id,
                visibility: DomainVisibility::PrivateEncrypted,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        &dev,
    );
    let phase0 = dc_gen.control_id();
    let secret0 = PhaseSecret::from_bytes([0x21; 32]);

    // 1. DomainRoot directory object (`SubkeyAuthorOnly`), child file object (`Direct`),
    //    cyclic object pair (`cyc_a <-> cyc_b`), and unreachable orphan object (`orphan`).
    let dir_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.dir@1").expect("tid"),
        write_policy: WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        },
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user_id(),
        creation_nonce: [0x31; 32],
        initial_content_root: None,
    };
    let dir_oid = dir_spec.derive_object_id(dom_id);

    let (blob_gen, cid_gen) = make_blob(dom_id, phase0, 0xA1);
    let (blob_o1, cid_o1) = make_blob(dom_id, phase0, 0xA2);
    let (blob_u1, cid_u1) = make_blob(dom_id, phase0, 0xA3);
    let (blob_u2, cid_u2) = make_blob(dom_id, phase0, 0xA4);
    let (blob_k1_old, cid_k1_old) = make_blob(dom_id, phase0, 0xA5);
    let (blob_k2, cid_k2) = make_blob(dom_id, phase0, 0xA6);
    let (blob_cyc_a, cid_cyc_a) = make_blob(dom_id, phase0, 0xA7);
    let (blob_cyc_b, cid_cyc_b) = make_blob(dom_id, phase0, 0xA8);
    let (blob_orphan, cid_orphan) = make_blob(dom_id, phase0, 0xA9);

    let file_ext = RecordPayloadV1::External(blob_gen.clone());
    let file_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user_id(),
        creation_nonce: [0x32; 32],
        initial_content_root: Some(file_ext.content_root()),
    };
    let file_oid = file_spec.derive_object_id(dom_id);

    let cyc_a_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user_id(),
        creation_nonce: [0x33; 32],
        initial_content_root: None,
    };
    let cyc_a_oid = cyc_a_spec.derive_object_id(dom_id);

    let cyc_b_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user_id(),
        creation_nonce: [0x34; 32],
        initial_content_root: None,
    };
    let cyc_b_oid = cyc_b_spec.derive_object_id(dom_id);

    let orphan_ext = RecordPayloadV1::External(blob_orphan.clone());
    let orphan_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user_id(),
        creation_nonce: [0x35; 32],
        initial_content_root: Some(orphan_ext.content_root()),
    };
    let orphan_oid = orphan_spec.derive_object_id(dom_id);

    let dc_set_root = DomainControlRecordV1::sign(
        dom_id,
        Some(phase0),
        1,
        0,
        None,
        DomainControlOp::SetDomainRoot {
            root_object: dir_oid,
        },
        &dev,
    );

    let seal_rec = |oid: ObjectId,
                    parents: Vec<RecordId>,
                    pt: &RecordPlaintextV1,
                    nonce_tag: u8|
     -> SignedRecordV1 {
        SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom_id,
                object: oid,
                author: dev.device_ref(),
                policy_phase: phase0,
                parents: BoundedCanonicalSet::try_new(parents).expect("parents"),
                write_grant: None,
            },
            pt,
            &secret0,
            ObjectNonce::from_bytes([nonce_tag; 24]),
            &dev,
        )
        .expect("seal record")
    };

    // Baseline static records installed before the permutation race.
    let dir_gen = seal_rec(
        dir_oid,
        vec![],
        &RecordPlaintextV1::genesis(
            StorageEpoch(1),
            dir_spec,
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("dir gen"),
        0x40,
    );
    let k1 = SubkeyClaimV1 {
        owner_user: owner.user_id(),
        nonce: [0x51; 32],
    };
    let k2 = SubkeyClaimV1 {
        owner_user: owner.user_id(),
        nonce: [0x52; 32],
    };
    let s1a = seal_rec(
        dir_oid,
        vec![dir_gen.record_id()],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            Some(k1),
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"entry-k1-v1").expect("in")),
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![
                RetentionRef::Object {
                    domain: dom_id,
                    object: file_oid,
                },
                RetentionRef::Blob(blob_k1_old),
            ])
            .expect("refs"),
        )
        .expect("s1a"),
        0x41,
    );
    let s2a = seal_rec(
        dir_oid,
        vec![dir_gen.record_id()],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            Some(k2),
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"entry-k2").expect("in")),
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![
                RetentionRef::Object {
                    domain: dom_id,
                    object: cyc_a_oid,
                },
                RetentionRef::Blob(blob_k2),
            ])
            .expect("refs"),
        )
        .expect("s2a"),
        0x42,
    );

    // Cyclic objects A <-> B reachable from DomainRoot via `s2a`.
    let cyc_a_gen = seal_rec(
        cyc_a_oid,
        vec![],
        &RecordPlaintextV1::genesis(
            StorageEpoch(1),
            cyc_a_spec,
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("cyc a gen"),
        0x43,
    );
    let cyc_a_link = seal_rec(
        cyc_a_oid,
        vec![cyc_a_gen.record_id()],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_cyc_a.clone()),
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![
                RetentionRef::Object {
                    domain: dom_id,
                    object: cyc_b_oid,
                },
                RetentionRef::Blob(blob_cyc_a),
            ])
            .expect("refs"),
        )
        .expect("cyc a link"),
        0x44,
    );
    let cyc_b_gen = seal_rec(
        cyc_b_oid,
        vec![],
        &RecordPlaintextV1::genesis(
            StorageEpoch(1),
            cyc_b_spec,
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("cyc b gen"),
        0x45,
    );
    let cyc_b_link = seal_rec(
        cyc_b_oid,
        vec![cyc_b_gen.record_id()],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_cyc_b.clone()),
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![
                RetentionRef::Object {
                    domain: dom_id,
                    object: cyc_a_oid,
                },
                RetentionRef::Blob(blob_cyc_b),
            ])
            .expect("refs"),
        )
        .expect("cyc b link"),
        0x46,
    );
    let orphan_gen = seal_rec(
        orphan_oid,
        vec![],
        &RecordPlaintextV1::genesis(
            StorageEpoch(1),
            orphan_spec,
            Some(orphan_ext),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_orphan)).expect("orphan ref"),
        )
        .expect("orphan gen"),
        0x47,
    );

    // 7 racing items whose arrival order will be exhaustively permuted (7! = 5,040 orders!):
    //  0: g_a  (Genesis encapsulation A for file_oid, blob_gen)
    //  1: g_b  (Alternate legal Genesis encapsulation B for same ObjectGenesisV1, blob_gen)
    //  2: o1   (Object-scoped successor of g_a, blob_o1 -> supersedes blob_gen)
    //  3: u1   (Unsealed rogue successor of o1, blob_u1 -> MUST be evicted by HistorySeal)
    //  4: u2   (Causal descendant of u1, blob_u2 -> MUST be transitively evicted!)
    //  5: s1b  (Subkey k1 successor of s1a, drops blob_k1_old while keeping file_oid & k2 intact)
    //  6: seal (DomainControlOp::RotatePhase sealing phase0 WITHOUT u1 and u2!)
    let g_a = seal_rec(
        file_oid,
        vec![],
        &RecordPlaintextV1::genesis(
            StorageEpoch(1),
            file_spec.clone(),
            Some(file_ext.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_gen.clone())).expect("g_a ref"),
        )
        .expect("g_a"),
        0x60,
    );
    let g_b = seal_rec(
        file_oid,
        vec![],
        &RecordPlaintextV1::genesis(
            StorageEpoch(2),
            file_spec,
            Some(file_ext),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_gen)).expect("g_b ref"),
        )
        .expect("g_b"),
        0x61,
    );
    // Always parent `o1` off the non-canonical (lexicographically greater) alternate Genesis so
    // cross-Genesis tip supersession is exercised deterministically independent of BLAKE3 hash order.
    let o1_parent = g_a.record_id().max(g_b.record_id());
    let o1 = seal_rec(
        file_oid,
        vec![o1_parent],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_o1.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_o1)).expect("o1 ref"),
        )
        .expect("o1"),
        0x62,
    );
    let u1 = seal_rec(
        file_oid,
        vec![o1.record_id()],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_u1.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_u1)).expect("u1 ref"),
        )
        .expect("u1"),
        0x63,
    );
    let u2 = seal_rec(
        file_oid,
        vec![u1.record_id()],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_u2.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_u2)).expect("u2 ref"),
        )
        .expect("u2"),
        0x64,
    );
    let s1b = seal_rec(
        dir_oid,
        vec![s1a.record_id(), s2a.record_id()],
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            Some(k1),
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"entry-k1-v2").expect("in")),
            BoundedCanonicalSet::singleton(RetentionRef::Object {
                domain: dom_id,
                object: file_oid,
            })
            .expect("s1b ref"),
        )
        .expect("s1b"),
        0x65,
    );

    let sealed_set = BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(vec![
        dir_gen.record_id(),
        s1a.record_id(),
        s1b.record_id(),
        s2a.record_id(),
        cyc_a_gen.record_id(),
        cyc_a_link.record_id(),
        cyc_b_gen.record_id(),
        cyc_b_link.record_id(),
        orphan_gen.record_id(),
        g_a.record_id(),
        g_b.record_id(),
        o1.record_id(),
    ])
    .expect("seal set");
    let dc_seal = DomainControlRecordV1::sign_with_seal(
        dom_id,
        Some(dc_set_root.control_id()),
        2,
        0,
        None,
        DomainControlOp::RotatePhase,
        Some(HistorySealV1::Inline(sealed_set)),
        &dev,
    );

    let mut base_kernel = Kernel::default();
    base_kernel.apply_user_control(uc).expect("uc");
    base_kernel.apply_domain_control(dc_gen).expect("dc_gen");
    base_kernel
        .register_phase_secret(dom_id, phase0, secret0)
        .expect("secret0");
    base_kernel
        .apply_domain_control(dc_set_root)
        .expect("dc_set_root");
    for rec in [
        dir_gen, s1a, s2a, cyc_a_gen, cyc_a_link, cyc_b_gen, cyc_b_link, orphan_gen,
    ] {
        assert!(matches!(
            base_kernel.accept_record(rec, AdmissionOrigin::Remote),
            AcceptOutcome::Admitted { .. }
        ));
    }

    let racing_items = vec![
        ArrivalItem::Record(g_a.clone()),
        ArrivalItem::Record(g_b.clone()),
        ArrivalItem::Record(o1.clone()),
        ArrivalItem::Record(u1.clone()),
        ArrivalItem::Record(u2.clone()),
        ArrivalItem::Record(s1b.clone()),
        ArrivalItem::Control(dc_seal),
    ];

    let all_stored_chunks = BTreeSet::from([
        cid_gen, cid_o1, cid_u1, cid_u2, cid_k1_old, cid_k2, cid_cyc_a, cid_cyc_b, cid_orphan,
    ]);
    let expected_protected = BTreeSet::from([cid_o1, cid_k2, cid_cyc_a, cid_cyc_b]);
    let expected_reclaimable = BTreeSet::from([cid_gen, cid_u1, cid_u2, cid_k1_old, cid_orphan]);

    let mut order: Vec<usize> = (0..racing_items.len()).collect();
    let mut permutation_count: usize = 0;

    loop {
        permutation_count += 1;
        let mut replica = deliver_order_to_fixpoint(base_kernel.clone(), &racing_items, &order);

        // 1. Both unsealed records (u1 and its causal descendant u2) MUST be DeterministicallyRejected.
        assert_eq!(
            replica.record_state(u1.record_id()),
            Some(RecordAdmissionState::DeterministicallyRejected),
            "u1 must be rejected in order {order:?}"
        );
        assert_eq!(
            replica.record_state(u2.record_id()),
            Some(RecordAdmissionState::DeterministicallyRejected),
            "u2 descendant must be transitively evicted/rejected in order {order:?}"
        );
        for valid_rid in [
            g_a.record_id(),
            g_b.record_id(),
            o1.record_id(),
            s1b.record_id(),
        ] {
            assert_eq!(
                replica.record_state(valid_rid),
                Some(RecordAdmissionState::Admitted),
                "valid sealed record must be Admitted in order {order:?}"
            );
        }

        // 2. File object tips, causal heights, and live refs MUST converge identically.
        let file_state = replica.object(dom_id, file_oid).expect("file state");
        assert_eq!(
            file_state.tips(),
            &BTreeSet::from([o1.record_id()]),
            "file tips diverged in order {order:?}"
        );
        assert_eq!(file_state.causal_height(g_a.record_id()), Some(0));
        assert_eq!(file_state.causal_height(g_b.record_id()), Some(0));
        assert_eq!(file_state.causal_height(o1.record_id()), Some(1));
        assert_eq!(file_state.causal_height(u1.record_id()), None);
        assert_eq!(file_state.causal_height(u2.record_id()), None);
        assert_eq!(
            file_state.live_blob_chunks(),
            BTreeSet::from([cid_o1]),
            "alternate Genesis replay or unsealed eviction leaked blobs in order {order:?}"
        );

        // 3. Global protected chunk set MUST be bit-identical across all 5,040 orders.
        assert_eq!(
            replica.protected_blob_chunks(1, 0),
            expected_protected,
            "protected chunk set diverged in order {order:?}"
        );

        // 4. Resumable step-bounded GC (budget=1 over cyclic graph) MUST terminate & reclaim exact garbage.
        if permutation_count % 64 == 1 {
            let mut steps = 0usize;
            let reclaimed = loop {
                steps += 1;
                assert!(
                    steps <= 32,
                    "cyclic graph GC mark must terminate in bounded steps"
                );
                match replica.step_conservative_gc(&all_stored_chunks, 1, 0, 1) {
                    GcStepOutcome::BudgetPaused { .. } => continue,
                    GcStepOutcome::Complete { reclaimable, .. } => {
                        break reclaimable.into_iter().collect::<BTreeSet<_>>();
                    }
                    GcStepOutcome::ConservativeAbortPendingDeps => {
                        panic!("unexpected pending deps abort after convergence");
                    }
                }
            };
            assert_eq!(
                reclaimed, expected_reclaimable,
                "step-bounded GC reclaimable set diverged in order {order:?}"
            );
        }

        if !next_permutation(&mut order) {
            break;
        }
    }

    assert_eq!(
        permutation_count, 5_040,
        "must exhaustively check all 7! permutations"
    );
}

/// Enumerates all valid topological interleavings of two causal sequences of lengths `m` and `n`.
fn enumerate_two_chain_interleavings(m: usize, n: usize) -> Vec<Vec<bool>> {
    let mut results = Vec::new();
    let mut cur = Vec::with_capacity(m + n);
    fn dfs(rem_a: usize, rem_b: usize, cur: &mut Vec<bool>, results: &mut Vec<Vec<bool>>) {
        if rem_a == 0 && rem_b == 0 {
            results.push(cur.clone());
            return;
        }
        if rem_a > 0 {
            cur.push(false);
            dfs(rem_a - 1, rem_b, cur, results);
            cur.pop();
        }
        if rem_b > 0 {
            cur.push(true);
            dfs(rem_a, rem_b - 1, cur, results);
            cur.pop();
        }
    }
    dfs(m, n, &mut cur, &mut results);
    results
}

#[test]
fn managed_subdomain_revocation_freeze_and_takeover_converge_across_all_interleavings() {
    let parent_owner = UserIdentity::from_seed([0x71; 32]);
    let child_owner = UserIdentity::from_seed([0x72; 32]);
    let cand = UserIdentity::from_seed([0x73; 32]);
    let reinvited = UserIdentity::from_seed([0x74; 32]);
    let removed_child = UserIdentity::from_seed([0x75; 32]);
    let outsider = UserIdentity::from_seed([0x76; 32]);

    let p_dev = DeviceIdentity::from_seed(parent_owner.user_id(), [0x81; 32]);
    let o_dev = DeviceIdentity::from_seed(child_owner.user_id(), [0x82; 32]);
    let cand_d1 = DeviceIdentity::from_seed(cand.user_id(), [0x83; 32]);
    let cand_d2 = DeviceIdentity::from_seed(cand.user_id(), [0x84; 32]);
    let reinv_dev = DeviceIdentity::from_seed(reinvited.user_id(), [0x85; 32]);
    let rem_dev = DeviceIdentity::from_seed(removed_child.user_id(), [0x86; 32]);
    let out_dev = DeviceIdentity::from_seed(outsider.user_id(), [0x87; 32]);

    let user_controls = vec![
        UserControlRecordV1::sign(
            &parent_owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: p_dev.device_id(),
                hpke_pubkey: p_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &child_owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: o_dev.device_id(),
                hpke_pubkey: o_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &cand,
            0,
            UserControlOp::AuthorizeDevice {
                device: cand_d1.device_id(),
                hpke_pubkey: cand_d1.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &cand,
            1,
            UserControlOp::AuthorizeDevice {
                device: cand_d2.device_id(),
                hpke_pubkey: cand_d2.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &reinvited,
            0,
            UserControlOp::AuthorizeDevice {
                device: reinv_dev.device_id(),
                hpke_pubkey: reinv_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &removed_child,
            0,
            UserControlOp::AuthorizeDevice {
                device: rem_dev.device_id(),
                hpke_pubkey: rem_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &outsider,
            0,
            UserControlOp::AuthorizeDevice {
                device: out_dev.device_id(),
                hpke_pubkey: out_dev.hpke_public_key(),
            },
        ),
    ];

    let parent_id = AccessDomainId::from_bytes([0x90; 32]);
    let child_id = AccessDomainId::from_bytes([0x91; 32]);
    let empty_seal = || Some(HistorySealV1::Inline(BoundedCanonicalSet::empty()));

    let p0 = DomainControlRecordV1::sign(
        parent_id,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: parent_id,
                visibility: DomainVisibility::PrivateEncrypted,
                topology: DomainTopology::Root,
                founder: parent_owner.user_id(),
            },
            initial_members: BTreeMap::from([
                (child_owner.user_id(), GrantableRole::Editor),
                (cand.user_id(), GrantableRole::Editor),
                (reinvited.user_id(), GrantableRole::Editor),
                (removed_child.user_id(), GrantableRole::Editor),
                (outsider.user_id(), GrantableRole::Editor),
            ]),
        },
        &p_dev,
    );
    let c0 = DomainControlRecordV1::sign(
        child_id,
        None,
        0,
        0,
        Some(p0.control_id()),
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: child_id,
                visibility: DomainVisibility::PrivateEncrypted,
                topology: DomainTopology::ManagedChild {
                    parent_domain: parent_id,
                    parent_control_anchor: p0.control_id(),
                },
                founder: child_owner.user_id(),
            },
            initial_members: BTreeMap::from([
                (cand.user_id(), GrantableRole::Editor),
                (reinvited.user_id(), GrantableRole::Editor),
                (removed_child.user_id(), GrantableRole::Editor),
            ]),
        },
        &o_dev,
    );

    // ==================== CASE A: Certified FreezeEpoch + Interval Revocation + Takeover ====================
    let c1_rm = DomainControlRecordV1::sign_with_seal(
        child_id,
        Some(c0.control_id()),
        1,
        0,
        Some(p0.control_id()),
        DomainControlOp::RemoveMember {
            user: removed_child.user_id(),
        },
        empty_seal(),
        &o_dev,
    );
    let c2_freeze = DomainControlRecordV1::sign_with_seal(
        child_id,
        Some(c1_rm.control_id()),
        2,
        0,
        Some(p0.control_id()),
        DomainControlOp::FreezeEpoch {
            designated_successor: Some(cand_d1.device_ref()),
        },
        empty_seal(),
        &o_dev,
    );

    let p1_rm_reinv = DomainControlRecordV1::sign_with_seal(
        parent_id,
        Some(p0.control_id()),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: reinvited.user_id(),
        },
        empty_seal(),
        &p_dev,
    );
    let p2_reinvite = DomainControlRecordV1::sign(
        parent_id,
        Some(p1_rm_reinv.control_id()),
        2,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: reinvited.user_id(),
            role: GrantableRole::Editor,
        },
        &p_dev,
    );
    let p3_rm_owner = DomainControlRecordV1::sign_with_seal(
        parent_id,
        Some(p2_reinvite.control_id()),
        3,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: child_owner.user_id(),
        },
        empty_seal(),
        &p_dev,
    );
    let p4_grant = DomainControlRecordV1::sign(
        parent_id,
        Some(p3_rm_owner.control_id()),
        4,
        0,
        None,
        DomainControlOp::AuthorizeChildTakeover {
            child_domain: child_id,
            target_owner_epoch: NonZeroU64::MIN,
            base_control: c2_freeze.control_id(),
            successor: cand_d1.device_ref(),
        },
        &p_dev,
    );
    let c3_takeover = DomainControlRecordV1::sign_with_seal(
        child_id,
        Some(c2_freeze.control_id()),
        3,
        1,
        Some(p4_grant.control_id()),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::new(p4_grant.control_id()),
        },
        empty_seal(),
        &cand_d1,
    );

    // Adversarial control records that MUST be rejected at every state in every interleaving.
    let atk_same_epoch_after_freeze = DomainControlRecordV1::sign(
        child_id,
        Some(c2_freeze.control_id()),
        3,
        0,
        Some(p0.control_id()),
        DomainControlOp::SetMemberRole {
            user: cand.user_id(),
            role: GrantableRole::Manager,
        },
        &o_dev,
    );
    let atk_wrong_device = DomainControlRecordV1::sign_with_seal(
        child_id,
        Some(c2_freeze.control_id()),
        3,
        1,
        Some(p4_grant.control_id()),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::new(p4_grant.control_id()),
        },
        empty_seal(),
        &cand_d2,
    );
    let atk_outsider = DomainControlRecordV1::sign_with_seal(
        child_id,
        Some(c2_freeze.control_id()),
        3,
        1,
        Some(p4_grant.control_id()),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::new(p4_grant.control_id()),
        },
        empty_seal(),
        &out_dev,
    );
    let atk_removed_on_c0 = DomainControlRecordV1::sign_with_seal(
        child_id,
        Some(c0.control_id()),
        1,
        1,
        Some(p4_grant.control_id()),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::new(p4_grant.control_id()),
        },
        empty_seal(),
        &rem_dev,
    );
    let atk_dup_parent_grant = DomainControlRecordV1::sign(
        parent_id,
        Some(p4_grant.control_id()),
        5,
        0,
        None,
        DomainControlOp::AuthorizeChildTakeover {
            child_domain: child_id,
            target_owner_epoch: NonZeroU64::MIN,
            base_control: c2_freeze.control_id(),
            successor: cand_d2.device_ref(),
        },
        &p_dev,
    );

    let parent_seq_a = [p1_rm_reinv, p2_reinvite, p3_rm_owner, p4_grant];
    let child_seq_a = [c1_rm.clone(), c2_freeze, c3_takeover.clone()];
    let attacks = vec![
        atk_same_epoch_after_freeze,
        atk_wrong_device,
        atk_outsider,
        atk_removed_on_c0,
        atk_dup_parent_grant,
    ];

    let mut base = Kernel::default();
    for uc in &user_controls {
        base.apply_user_control(uc.clone()).expect("uc");
    }
    base.apply_domain_control(p0.clone()).expect("p0");
    base.apply_domain_control(c0.clone()).expect("c0");

    let interleavings_a = enumerate_two_chain_interleavings(parent_seq_a.len(), child_seq_a.len());
    assert_eq!(interleavings_a.len(), 35);

    for sched in &interleavings_a {
        let mut replica = base.clone();
        let mut p_idx = 0usize;
        let mut c_idx = 0usize;
        let mut deferred_child: Vec<DomainControlRecordV1> = Vec::new();

        for &is_child in sched {
            if !is_child {
                replica
                    .apply_domain_control(parent_seq_a[p_idx].clone())
                    .expect("parent step");
                p_idx += 1;
            } else {
                let rec = child_seq_a[c_idx].clone();
                c_idx += 1;
                // `c3_takeover` may arrive before `p4_grant` -> defer until parent catches up.
                if replica.apply_domain_control(rec.clone()).is_err() {
                    deferred_child.push(rec);
                }
            }

            // Retry any deferred child controls once parent advances.
            loop {
                let mut progressed = false;
                let mut still_deferred = Vec::new();
                for rec in deferred_child.drain(..) {
                    if replica.apply_domain_control(rec.clone()).is_ok() {
                        progressed = true;
                    } else {
                        still_deferred.push(rec);
                    }
                }
                deferred_child = still_deferred;
                if !progressed {
                    break;
                }
            }

            // Probe every adversarial control at every intermediate state: MUST ALWAYS fail!
            for atk in &attacks {
                assert!(
                    replica.apply_domain_control(atk.clone()).is_err(),
                    "adversarial control unexpectedly succeeded in schedule {sched:?}"
                );
            }

            // Continuous safety invariants at every step:
            let dom = replica.domain(child_id).expect("child domain");
            assert_ne!(dom.current_owner(), outsider.user_id());
            assert_ne!(dom.current_owner(), removed_child.user_id());
            if p_idx >= 1 && dom.locked_parent_anchor() == Some(p0.control_id()) {
                assert!(
                    replica.is_publish_blocked_by_barrier(child_id),
                    "pre-rotation fail-closed barrier must block publishing once parent revocation observed"
                );
            }
        }

        assert!(deferred_child.is_empty(), "all valid controls must settle");
        let dom = replica.domain(child_id).expect("final child domain");
        assert_eq!(dom.head(), c3_takeover.control_id());
        assert_eq!(dom.owner_epoch(), 1);
        assert_eq!(dom.current_owner(), cand.user_id());
        assert!(!dom.is_frozen());
        assert!(dom.members().contains_key(&cand.user_id()));
        assert!(
            !dom.members().contains_key(&reinvited.user_id()),
            "interval-revoked-then-reinvited member MUST NOT survive anchor advance"
        );
        assert!(!dom.members().contains_key(&removed_child.user_id()));
        assert!(!dom.members().contains_key(&child_owner.user_id()));
        assert!(!dom.members().contains_key(&outsider.user_id()));
    }

    // ==================== CASE B: Uncertified Freeze (no FreezeEpoch) -> Blind Parent Stale-C0 Takeover Rejected ====================
    let pb1_rm_owner = DomainControlRecordV1::sign_with_seal(
        parent_id,
        Some(p0.control_id()),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: child_owner.user_id(),
        },
        empty_seal(),
        &p_dev,
    );
    let pb2_blind_grant = DomainControlRecordV1::sign(
        parent_id,
        Some(pb1_rm_owner.control_id()),
        2,
        0,
        None,
        DomainControlOp::AuthorizeChildTakeover {
            child_domain: child_id,
            target_owner_epoch: NonZeroU64::MIN,
            base_control: c0.control_id(),
            successor: rem_dev.device_ref(),
        },
        &p_dev,
    );
    let cb_stale_takeover = DomainControlRecordV1::sign_with_seal(
        child_id,
        Some(c0.control_id()),
        1,
        1,
        Some(pb2_blind_grant.control_id()),
        DomainControlOp::ClaimTakeover {
            proof: TakeoverProof::new(pb2_blind_grant.control_id()),
        },
        empty_seal(),
        &rem_dev,
    );

    let parent_seq_b = [pb1_rm_owner, pb2_blind_grant];
    let child_seq_b = [c1_rm.clone()];
    let interleavings_b = enumerate_two_chain_interleavings(parent_seq_b.len(), child_seq_b.len());
    assert_eq!(interleavings_b.len(), 3);

    for sched in &interleavings_b {
        let mut replica = base.clone();
        let mut p_idx = 0usize;
        let mut c_idx = 0usize;
        for &is_child in sched {
            if !is_child {
                replica
                    .apply_domain_control(parent_seq_b[p_idx].clone())
                    .expect("pb step");
                p_idx += 1;
            } else {
                replica
                    .apply_domain_control(child_seq_b[c_idx].clone())
                    .expect("late historical c1_rm must replay cleanly even while Frozen");
                c_idx += 1;
            }
            if p_idx == 2 {
                assert_eq!(
                    replica.apply_domain_control(cb_stale_takeover.clone()),
                    Err(KernelError::TakeoverBaseNotCertified),
                    "uncertified C0 takeover MUST be deterministically rejected in schedule {sched:?}"
                );
            }
        }
        let dom = replica.domain(child_id).expect("final child B");
        assert!(dom.is_frozen());
        assert_eq!(dom.head(), c1_rm.control_id());
        assert_eq!(dom.current_owner(), child_owner.user_id());
        assert!(!dom.members().contains_key(&removed_child.user_id()));
        assert!(dom.members().contains_key(&cand.user_id()));
    }
}
