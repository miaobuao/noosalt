//! Exhaustive multi-replica arrival-order permutation and state-space convergence tests
//! running directly against the pure single-step `replica_kernel` primitives via `MemoryReplica`.
//!
//! Covers:
//! 1. All 7! = 5,040 arrival permutations of Genesis duplicate encapsulation, same-scope
//!    supersession, unsealed causal descendants, and retroactive `HistorySeal` reconciliation.
//! 2. All 7! = 5,040 arrival permutations of two-tier strict-hierarchy authority DAG concurrency:
//!    multi-Manager concurrent conflicts, Owner preemption of a revoked Manager's branch, and
//!    retroactive eviction of data records referencing preempted phases.
//! 3. All asynchronous parent/child interleavings of `ManagedChild` private-channel creation,
//!    parent revocation (including revoke-then-reinvite), parent `TransferOwnership` sovereignty
//!    propagation, and `AdvanceParentAnchor` cascade stripping.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicUsize, Ordering};

use replica_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobChunkId, BlobRef,
    BoundedCanonicalSet, ChunkDescriptor, ChunkEncoding, ChunkFingerprint, ChunkKey,
    ChunkLogicalLen, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, GrantableRole, GroupId, HistorySealV1,
    InlinePayload, MAX_INLINE_SEAL_RECORDS, MAX_RETAINED_REFS_PER_RECORD, MemoryReplica,
    ObjectFlags, ObjectGenesisV1, ObjectId, ObjectNonce, PhaseSecret, RecordAdmissionState,
    RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, RetentionRef, Role,
    SignedRecordV1, StorageEpoch, SubkeyClaimV1, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WritePolicy, derive_parents_digest, derive_phase_secret_commit,
    seal_sharded_key_distribution,
};

#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors DomainControlRecordV1::sign_with_seal_commit_and_key_dist"
)]
fn sign_rotating_control(
    domain: AccessDomainId,
    parents: BoundedCanonicalSet<DomainControlId, { replica_kernel::MAX_DOMAIN_CONTROL_PARENTS }>,
    depth: u64,
    owner_epoch: u64,
    parent_control_anchor: Option<DomainControlId>,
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
    let sealed = seal_sharded_key_distribution(
        domain,
        derive_parents_digest(parents.as_slice()),
        owner_epoch,
        secret,
        commit,
        &recip_pairs,
        || [eph_tag; 32],
    )
    .expect("seal test key dist");
    DomainControlRecordV1::sign_with_seal_commit_and_key_dist(
        domain,
        parents,
        depth,
        owner_epoch,
        parent_control_anchor,
        op,
        history_seal,
        Some(commit),
        Some(sealed.payload),
        signer,
    )
}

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

/// Visits every permutation of `0..n` exactly once and returns the total count.
/// Shards by leading element across OS threads on native targets so all `7! = 5,040`
/// permutations run in parallel without omitting any ordering.
fn for_each_permutation_parallel<F>(n: usize, check: F) -> usize
where
    F: Fn(&[usize]) + Sync,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        if n <= 1 {
            let order: Vec<usize> = (0..n).collect();
            check(&order);
            return 1;
        }
        let total = AtomicUsize::new(0);
        let check_ref = &check;
        let total_ref = &total;
        std::thread::scope(|scope| {
            for first in 0..n {
                scope.spawn(move || {
                    let mut rest: Vec<usize> = (0..n).filter(|&x| x != first).collect();
                    let mut order = Vec::with_capacity(n);
                    let mut local_count = 0usize;
                    loop {
                        order.clear();
                        order.push(first);
                        order.extend_from_slice(&rest);
                        check_ref(&order);
                        local_count += 1;
                        if !next_permutation(&mut rest) {
                            break;
                        }
                    }
                    total_ref.fetch_add(local_count, Ordering::Relaxed);
                });
            }
        });
        total.load(Ordering::Relaxed)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let mut order: Vec<usize> = (0..n).collect();
        let mut count = 0usize;
        loop {
            check(&order);
            count += 1;
            if !next_permutation(&mut order) {
                break;
            }
        }
        count
    }
}

#[derive(Clone)]
enum ArrivalItem {
    Record(Box<SignedRecordV1>),
    Control(Box<DomainControlRecordV1>, Option<PhaseSecret>),
}

/// Drives a replica through an arbitrary arrival order, retrying `PendingDependency` items
/// until fixpoint (mirroring asynchronous out-of-order network delivery + dependency redelivery).
fn deliver_order_to_fixpoint(
    mut replica: MemoryReplica,
    items: &[ArrivalItem],
    order: &[usize],
) -> MemoryReplica {
    let mut pending_records: Vec<SignedRecordV1> = Vec::new();
    let mut pending_controls: Vec<(DomainControlRecordV1, Option<PhaseSecret>)> = Vec::new();

    for &idx in order {
        match &items[idx] {
            ArrivalItem::Record(rec) => {
                if matches!(
                    replica.accept_record((**rec).clone(), AdmissionOrigin::Remote),
                    AcceptOutcome::PendingDependency { .. }
                ) {
                    pending_records.push((**rec).clone());
                }
            }
            ArrivalItem::Control(ctrl, sec) => {
                if let Ok(delta) = replica.apply_domain_control((**ctrl).clone()) {
                    if let Some(secret) = sec {
                        let _ = replica.register_phase_secret(
                            ctrl.domain,
                            delta.control_id,
                            secret.clone(),
                        );
                    }
                } else {
                    pending_controls.push(((**ctrl).clone(), sec.clone()));
                }
            }
        }

        loop {
            let mut progressed = false;

            let mut next_ctrls = Vec::new();
            for (c, sec) in pending_controls.drain(..) {
                if let Ok(delta) = replica.apply_domain_control(c.clone()) {
                    if let Some(secret) = sec {
                        let _ = replica.register_phase_secret(c.domain, delta.control_id, secret);
                    }
                    progressed = true;
                } else {
                    next_ctrls.push((c, sec));
                }
            }
            pending_controls = next_ctrls;

            let mut next_recs = Vec::new();
            for r in pending_records.drain(..) {
                match replica.accept_record(r.clone(), AdmissionOrigin::Remote) {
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
    replica
}

#[test]
fn history_seal_retroactive_reconciliation_converges_across_all_5040_permutations() {
    let owner = UserIdentity::from_seed([0x11; 32]);
    let dev = DeviceIdentity::from_seed(owner.user_id(), [0x12; 32]);
    let uc = UserControlRecordV1::sign_genesis(
        &owner,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );

    let dom_id = AccessDomainId::from_bytes([0x20; 32]);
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
                founder: owner.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        &dev,
    );
    let phase0 = dc_gen.control_id();
    let secret0 = PhaseSecret::from_bytes([0x21; 32]);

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

    let (blob_gen, _cid_gen) = make_blob(dom_id, phase0, 0xA1);
    let (blob_o1, cid_o1) = make_blob(dom_id, phase0, 0xA2);
    let (blob_u1, _cid_u1) = make_blob(dom_id, phase0, 0xA3);
    let (blob_u2, _cid_u2) = make_blob(dom_id, phase0, 0xA4);
    let (blob_k1_old, _cid_k1_old) = make_blob(dom_id, phase0, 0xA5);
    let (blob_k2, cid_k2) = make_blob(dom_id, phase0, 0xA6);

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

    let dc_set_root = DomainControlRecordV1::sign(
        dom_id,
        BoundedCanonicalSet::singleton(phase0).expect("p"),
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
            },
            pt,
            &secret0,
            ObjectNonce::from_bytes([nonce_tag; 24]),
            &dev,
        )
        .expect("seal record")
    };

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
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::singleton(
                RetentionRef::Blob(blob_k2),
            )
            .expect("refs"),
        )
        .expect("s2a"),
        0x42,
    );

    // 7 racing items permuted through all 7! = 5,040 orders:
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
        g_a.record_id(),
        g_b.record_id(),
        o1.record_id(),
    ])
    .expect("seal set");
    let dc_seal = sign_rotating_control(
        dom_id,
        BoundedCanonicalSet::singleton(dc_set_root.control_id()).expect("p"),
        2,
        0,
        None,
        DomainControlOp::RotatePhase,
        Some(HistorySealV1::Inline(sealed_set)),
        &PhaseSecret::from_bytes([0x91; 32]),
        &[&dev],
        &dev,
        0x91,
    );

    let mut base_replica = MemoryReplica::default();
    base_replica.apply_user_control(uc).expect("uc");
    base_replica.apply_domain_control(dc_gen).expect("dc_gen");
    base_replica
        .register_phase_secret(dom_id, phase0, secret0)
        .expect("secret0");
    base_replica
        .apply_domain_control(dc_set_root)
        .expect("dc_set_root");
    for rec in [dir_gen, s1a, s2a] {
        assert!(matches!(
            base_replica.accept_record(rec, AdmissionOrigin::Remote),
            AcceptOutcome::Admitted { .. }
        ));
    }

    let racing_items = vec![
        ArrivalItem::Record(Box::new(g_a.clone())),
        ArrivalItem::Record(Box::new(g_b.clone())),
        ArrivalItem::Record(Box::new(o1.clone())),
        ArrivalItem::Record(Box::new(u1.clone())),
        ArrivalItem::Record(Box::new(u2.clone())),
        ArrivalItem::Record(Box::new(s1b.clone())),
        ArrivalItem::Control(Box::new(dc_seal), None),
    ];

    let expected_live_blobs = BTreeSet::from([cid_o1, cid_k2]);
    let permutation_count = for_each_permutation_parallel(racing_items.len(), |order| {
        let replica = deliver_order_to_fixpoint(base_replica.clone(), &racing_items, order);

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

        let file_head = replica.object_head(dom_id, file_oid).expect("file head");
        assert_eq!(
            file_head.tips(),
            &BTreeSet::from([o1.record_id()]),
            "file tips diverged in order {order:?}"
        );
        assert_eq!(
            replica
                .record_meta(dom_id, file_oid, g_a.record_id())
                .map(|m| m.causal_height),
            Some(0)
        );
        assert_eq!(
            replica
                .record_meta(dom_id, file_oid, g_b.record_id())
                .map(|m| m.causal_height),
            Some(0)
        );
        assert_eq!(
            replica
                .record_meta(dom_id, file_oid, o1.record_id())
                .map(|m| m.causal_height),
            Some(1)
        );
        assert_eq!(
            file_head.live_blob_chunks(),
            BTreeSet::from([cid_o1]),
            "file live blobs diverged in order {order:?}"
        );
        assert_eq!(
            replica.domain_live_blob_chunks(dom_id),
            expected_live_blobs,
            "domain live blob refcounts diverged in order {order:?}"
        );
    });

    assert_eq!(
        permutation_count, 5_040,
        "must exhaustively verify all 7! permutations"
    );
}

#[test]
fn two_tier_authority_dag_concurrency_and_preemption_converge_across_all_5040_permutations() {
    let owner = UserIdentity::from_seed([0x01; 32]);
    let mgr1 = UserIdentity::from_seed([0x02; 32]);
    let mgr2 = UserIdentity::from_seed([0x03; 32]);
    let bob = UserIdentity::from_seed([0x04; 32]);
    let charlie = UserIdentity::from_seed([0x05; 32]);

    let o_dev = DeviceIdentity::from_seed(owner.user_id(), [0x11; 32]);
    let m1_dev = DeviceIdentity::from_seed(mgr1.user_id(), [0x12; 32]);
    let m2_dev = DeviceIdentity::from_seed(mgr2.user_id(), [0x13; 32]);
    let b_dev = DeviceIdentity::from_seed(bob.user_id(), [0x14; 32]);
    let c_dev = DeviceIdentity::from_seed(charlie.user_id(), [0x15; 32]);

    let dom = AccessDomainId::from_bytes([0xD1; 32]);
    let grp = GroupId::from_bytes([0xE1; 32]);

    let dc_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::empty(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            initial_members: BTreeMap::from([
                (mgr1.user_id(), GrantableRole::Manager),
                (mgr2.user_id(), GrantableRole::Manager),
                (bob.user_id(), GrantableRole::Editor),
            ]),
        },
        &o_dev,
    );
    let phase0 = dc_gen.control_id();
    let secret0 = PhaseSecret::from_bytes([0x50; 32]);

    // Base object created at phase0.
    let obj_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user_id(),
        creation_nonce: [0x99; 32],
        initial_content_root: None,
    };
    let oid = obj_spec.derive_object_id(dom);
    let obj_gen = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: oid,
            author: o_dev.device_ref(),
            policy_phase: phase0,
            parents: BoundedCanonicalSet::empty(),
        },
        &RecordPlaintextV1::genesis(
            StorageEpoch(1),
            obj_spec,
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("gen pt"),
        &secret0,
        ObjectNonce::from_bytes([0x10; 24]),
        &o_dev,
    )
    .expect("seal gen");

    let keep_gen_seal = Some(HistorySealV1::Inline(
        BoundedCanonicalSet::singleton(obj_gen.record_id()).expect("seal"),
    ));

    // 7 racing items across Owner + Manager 1 + Manager 2 + data records:
    //  0: m1_kick_bob  (M1 kicks Bob offline -> creates phase m1_p1)
    //  1: m1_add_c     (M1 adds Charlie on top of m1_p1)
    //  2: m2_demote_b  (M2 demotes Bob to Viewer -> creates phase m2_p1)
    //  3: m2_group_b   (M2 adds Bob to custom group on top of m2_p1)
    //  4: owner_fire_1 (Owner fires M1 concurrently with M1's branch -> preempts M1!)
    //  5: r_preempted  (Data record authored by M1 under preempted phase m1_p1 -> MUST be evicted!)
    //  6: r_valid      (Data record authored by M2 under valid phase m2_p1 -> MUST survive!)
    let m1_sec = PhaseSecret::from_bytes([0x51; 32]);
    let m1_kick_bob = sign_rotating_control(
        dom,
        BoundedCanonicalSet::singleton(phase0).expect("p"),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: bob.user_id(),
        },
        keep_gen_seal.clone(),
        &m1_sec,
        &[&o_dev, &m1_dev, &m2_dev],
        &m1_dev,
        0x51,
    );
    let m1_p1 = m1_kick_bob.control_id();

    let m1_add_c = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(m1_p1).expect("p"),
        2,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: charlie.user_id(),
            role: GrantableRole::Editor,
        },
        &m1_dev,
    );

    let m2_demote_b = DomainControlRecordV1::sign_with_seal(
        dom,
        BoundedCanonicalSet::singleton(phase0).expect("p"),
        1,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: bob.user_id(),
            role: GrantableRole::Viewer,
        },
        keep_gen_seal.clone(),
        &m2_dev,
    );
    let m2_p1 = m2_demote_b.control_id();
    let m2_sec = PhaseSecret::from_bytes([0x52; 32]);

    let m2_group_b = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(m2_p1).expect("p"),
        2,
        0,
        None,
        DomainControlOp::SetGroupMember {
            group: grp,
            user: bob.user_id(),
            present: true,
        },
        &m2_dev,
    );

    let owner_fire_1 = sign_rotating_control(
        dom,
        BoundedCanonicalSet::singleton(phase0).expect("p"),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: mgr1.user_id(),
        },
        keep_gen_seal,
        &PhaseSecret::from_bytes([0x53; 32]),
        &[&o_dev, &m2_dev, &b_dev],
        &o_dev,
        0x53,
    );

    let r_preempted = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: oid,
            author: m1_dev.device_ref(),
            policy_phase: m1_p1,
            parents: BoundedCanonicalSet::singleton(obj_gen.record_id()).expect("p"),
        },
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"rogue-mgr-write").expect("in")),
            BoundedCanonicalSet::empty(),
        )
        .expect("pt"),
        &m1_sec,
        ObjectNonce::from_bytes([0x21; 24]),
        &m1_dev,
    )
    .expect("r_preempted");

    let r_valid = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: oid,
            author: m2_dev.device_ref(),
            policy_phase: m2_p1,
            parents: BoundedCanonicalSet::singleton(obj_gen.record_id()).expect("p"),
        },
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::Inline(InlinePayload::from_slice(b"valid-mgr-write").expect("in")),
            BoundedCanonicalSet::empty(),
        )
        .expect("pt"),
        &m2_sec,
        ObjectNonce::from_bytes([0x22; 24]),
        &m2_dev,
    )
    .expect("r_valid");

    let mut base = MemoryReplica::default();
    for (u, d) in [
        (&owner, &o_dev),
        (&mgr1, &m1_dev),
        (&mgr2, &m2_dev),
        (&bob, &b_dev),
        (&charlie, &c_dev),
    ] {
        base.apply_user_control(UserControlRecordV1::sign_genesis(
            u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        ))
        .expect("uc");
    }
    base.apply_domain_control(dc_gen).expect("dc_gen");
    base.register_phase_secret(dom, phase0, secret0)
        .expect("sec0");
    assert!(matches!(
        base.accept_record(obj_gen, AdmissionOrigin::Remote),
        AcceptOutcome::Admitted { .. }
    ));

    let items = vec![
        ArrivalItem::Control(Box::new(m1_kick_bob), Some(m1_sec)),
        ArrivalItem::Control(Box::new(m1_add_c), None),
        ArrivalItem::Control(Box::new(m2_demote_b), Some(m2_sec)),
        ArrivalItem::Control(Box::new(m2_group_b), None),
        ArrivalItem::Control(Box::new(owner_fire_1), None),
        ArrivalItem::Record(Box::new(r_preempted.clone())),
        ArrivalItem::Record(Box::new(r_valid.clone())),
    ];

    let count = for_each_permutation_parallel(items.len(), |order| {
        let rep = deliver_order_to_fixpoint(base.clone(), &items, order);
        let dom_state = rep.domain(dom).expect("dom");

        assert_eq!(dom_state.current_owner(), owner.user_id());
        assert_eq!(dom_state.members().get(&mgr1.user_id()), None);
        assert_eq!(
            dom_state.members().get(&mgr2.user_id()),
            Some(&Role::Manager)
        );
        assert_eq!(dom_state.members().get(&bob.user_id()), Some(&Role::Viewer));
        assert_eq!(dom_state.members().get(&charlie.user_id()), None);
        assert!(
            dom_state
                .groups()
                .get(&grp)
                .is_some_and(|m| m.contains(&bob.user_id()))
        );
        assert!(dom_state.is_phase_preempted(m1_p1));
        assert!(!dom_state.is_phase_preempted(m2_p1));

        assert_eq!(
            rep.record_state(r_preempted.record_id()),
            Some(RecordAdmissionState::DeterministicallyRejected),
            "preempted Manager record must be evicted/rejected in order {order:?}"
        );
        assert_eq!(
            rep.record_state(r_valid.record_id()),
            Some(RecordAdmissionState::Admitted),
            "valid Manager record must survive in order {order:?}"
        );
        let head = rep.object_head(dom, oid).expect("head");
        assert_eq!(head.tips(), &BTreeSet::from([r_valid.record_id()]));
    });
    assert_eq!(count, 5_040);
}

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
fn managed_child_private_channel_cascade_and_parent_transfer_converge_across_all_interleavings() {
    let owner1 = UserIdentity::from_seed([0x71; 32]);
    let owner2 = UserIdentity::from_seed([0x72; 32]);
    let mgr = UserIdentity::from_seed([0x73; 32]);
    let bob = UserIdentity::from_seed([0x74; 32]);

    let o1_dev = DeviceIdentity::from_seed(owner1.user_id(), [0x81; 32]);
    let o2_dev = DeviceIdentity::from_seed(owner2.user_id(), [0x82; 32]);
    let m_dev = DeviceIdentity::from_seed(mgr.user_id(), [0x83; 32]);
    let b_dev = DeviceIdentity::from_seed(bob.user_id(), [0x84; 32]);

    let user_controls = vec![
        UserControlRecordV1::sign_genesis(
            &owner1,
            UserControlOp::AuthorizeDevice {
                device: o1_dev.device_id(),
                hpke_pubkey: o1_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign_genesis(
            &owner2,
            UserControlOp::AuthorizeDevice {
                device: o2_dev.device_id(),
                hpke_pubkey: o2_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign_genesis(
            &mgr,
            UserControlOp::AuthorizeDevice {
                device: m_dev.device_id(),
                hpke_pubkey: m_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign_genesis(
            &bob,
            UserControlOp::AuthorizeDevice {
                device: b_dev.device_id(),
                hpke_pubkey: b_dev.hpke_public_key(),
            },
        ),
    ];

    let parent_id = AccessDomainId::from_bytes([0x90; 32]);
    let child_id = AccessDomainId::from_bytes([0x91; 32]);
    let empty_seal = || Some(HistorySealV1::Inline(BoundedCanonicalSet::empty()));

    // Parent chain: p0 (gen) -> p1 (revoke bob) -> p2 (reinvite bob) -> p3 (transfer owner1 -> owner2)
    let p0 = DomainControlRecordV1::sign(
        parent_id,
        BoundedCanonicalSet::empty(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: parent_id,
                topology: DomainTopology::Root,
                founder: owner1.user_id(),
            },
            initial_members: BTreeMap::from([
                (owner2.user_id(), GrantableRole::Manager),
                (mgr.user_id(), GrantableRole::Manager),
                (bob.user_id(), GrantableRole::Editor),
            ]),
        },
        &o1_dev,
    );
    let p1 = sign_rotating_control(
        parent_id,
        BoundedCanonicalSet::singleton(p0.control_id()).expect("p"),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: bob.user_id(),
        },
        empty_seal(),
        &PhaseSecret::from_bytes([0x71; 32]),
        &[&o1_dev, &o2_dev, &m_dev],
        &o1_dev,
        0x71,
    );
    let p2 = DomainControlRecordV1::sign(
        parent_id,
        BoundedCanonicalSet::singleton(p1.control_id()).expect("p"),
        2,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: bob.user_id(),
            role: GrantableRole::Editor,
        },
        &o1_dev,
    );
    let p3 = sign_rotating_control(
        parent_id,
        BoundedCanonicalSet::singleton(p2.control_id()).expect("p"),
        3,
        1,
        None,
        DomainControlOp::TransferOwnership {
            new_owner: owner2.user_id(),
        },
        empty_seal(),
        &PhaseSecret::from_bytes([0x73; 32]),
        &[&o1_dev, &o2_dev, &m_dev, &b_dev],
        &o1_dev,
        0x73,
    );

    // Child private channel created by Manager `mgr`: owner1 is automatically Owner;
    // then `owner2` (new parent sovereign Owner at p3!) advances anchor to p3 (epoch 1),
    // stripping `bob` (because bob was revoked in `(p0, p3]` despite reinvite!) and becoming child Owner.
    let c0 = DomainControlRecordV1::sign(
        child_id,
        BoundedCanonicalSet::empty(),
        0,
        0,
        Some(p0.control_id()),
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: child_id,
                topology: DomainTopology::ManagedChild {
                    parent_domain: parent_id,
                    parent_control_anchor: p0.control_id(),
                },
                founder: mgr.user_id(),
            },
            initial_members: BTreeMap::from([(bob.user_id(), GrantableRole::Editor)]),
        },
        &m_dev,
    );
    let c1 = sign_rotating_control(
        child_id,
        BoundedCanonicalSet::singleton(c0.control_id()).expect("p"),
        1,
        1,
        Some(p3.control_id()),
        DomainControlOp::AdvanceParentAnchor,
        empty_seal(),
        &PhaseSecret::from_bytes([0x74; 32]),
        &[&o1_dev, &o2_dev, &m_dev],
        &o2_dev,
        0x74,
    );

    let parent_seq = [p0, p1, p2, p3];
    let child_seq = [c0, c1];
    let interleavings = enumerate_two_chain_interleavings(parent_seq.len(), child_seq.len());
    assert_eq!(interleavings.len(), 15);

    for schedule in interleavings {
        let mut rep = MemoryReplica::default();
        for uc in &user_controls {
            rep.apply_user_control(uc.clone()).expect("uc");
        }
        let mut pi = 0usize;
        let mut ci = 0usize;
        let mut deferred_child = Vec::new();
        for is_child in schedule {
            if !is_child {
                rep.apply_domain_control(parent_seq[pi].clone())
                    .expect("parent step");
                pi += 1;
            } else {
                let rec = child_seq[ci].clone();
                ci += 1;
                if rep.apply_domain_control(rec.clone()).is_err() {
                    deferred_child.push(rec);
                }
            }
            loop {
                let mut progressed = false;
                let mut next = Vec::new();
                for rec in deferred_child.drain(..) {
                    if rep.apply_domain_control(rec.clone()).is_ok() {
                        progressed = true;
                    } else {
                        next.push(rec);
                    }
                }
                deferred_child = next;
                if !progressed {
                    break;
                }
            }
        }
        assert!(deferred_child.is_empty());
        let child = rep.domain(child_id).expect("child");
        let parent = rep.domain(parent_id).expect("parent");
        assert_eq!(child.current_owner(), owner2.user_id());
        assert_eq!(child.owner_epoch(), 1);
        assert!(!child.members().contains_key(&bob.user_id()));
        assert!(!child.has_unrotated_parent_revocation(Some(parent)));
        assert_eq!(
            child.effective_role(owner2.user_id(), Some(parent)),
            Some(Role::Owner)
        );
        assert_eq!(
            child.effective_role(mgr.user_id(), Some(parent)),
            Some(Role::Manager)
        );
    }
}
