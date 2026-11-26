//! Full-feature `replica-kernel` + `node-substrate` stateful differential fuzzer.
//!
//! Exercises complex control/data interleavings that hand-written unit tests miss:
//! - Multi-user & multi-device `UserControlOp::RetireDevice` interleaved with in-flight records;
//! - `DomainControlOp::SetMemberRole`, `RemoveMember`, `SetGroupMember`, `IssueWriteGrant`,
//!   `RevokeWriteGrant`, `SetDomainRoot`, `RotatePhase` (`Inline` AND `Chunked` `SealHistoryChunk`);
//! - Out-of-order parent-child records (`PendingDependency`) racing with `HistorySeal` evictions;
//! - Managed-child `FreezeEpoch` -> parent `AuthorizeChildTakeover` -> child `ClaimTakeover` +
//!   `AdvanceParentAnchor` + unauthorized takeover forgery attempts;
//! - 4-Replica Differential Convergence Oracle:
//!   1. Replica A: live incremental in-memory `Kernel`
//!   2. Replica B: controls-first, reverse-order record replay to fixpoint
//!   3. Replica C: records-before-controls shuffled replay (gossip race simulation) to fixpoint
//!   4. Replica D: `LocalNode` with WAL persistence, periodic power-loss `crash_and_recover()`
//!      cold reboots, and conservative GC — asserting bit-identical `DomainState`, admitted record
//!      sets, per-object `tips()`, `live_blob_chunks()`, and zero GC loss of live chunks!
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
    BoundedCanonicalSet, ChunkDescriptor, ChunkEncoding, ChunkFingerprint, ChunkKey,
    ChunkLogicalLen, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, DomainVisibility, EndpointId,
    GcStepOutcome, GrantableRole, GroupId, HistorySealV1, LocalNode, MAX_INLINE_SEAL_RECORDS,
    MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectNonce, PhaseSecret,
    RecordAdmissionState, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1,
    RetentionRef, SealChunkCoord, SealChunkCount, SignedRecordV1, StorageEpoch, SubkeyClaimV1,
    TakeoverProof, TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WriteGrantId,
    WriteGrantSpec, WritePolicy, derive_history_seal_root,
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
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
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

    fn shuffle<T>(&mut self, items: &mut [T]) {
        let n = items.len();
        for i in (1..n).rev() {
            let j = self.next_usize(i + 1);
            items.swap(i, j);
        }
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = pin!(fut);
    for _ in 0..50_000 {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("deterministic LocalNode future did not resolve within step bound");
}

fn make_chunk_blob(
    dom: AccessDomainId,
    phase: DomainControlId,
    tag: u64,
    zstd: bool,
) -> (BlobRef, BlobChunkId, Bytes) {
    let mut cid_bytes = [0u8; 32];
    cid_bytes[..8].copy_from_slice(&tag.to_le_bytes());
    cid_bytes[8] = u8::from(zstd);
    let cid = BlobChunkId::from_bytes(cid_bytes);
    let len = ChunkLogicalLen::try_from_u32(64).expect("len");
    let enc = if zstd {
        ChunkEncoding::compressed(len, 32).expect("zstd")
    } else {
        ChunkEncoding::none(len)
    };
    let desc = ChunkDescriptor::new(
        cid,
        dom,
        enc,
        ChunkKey::from_bytes([0x22; 32]),
        ChunkFingerprint::from_bytes([0x33; 32]),
        phase,
    );
    let payload = Bytes::from(vec![u8::try_from(tag % 251).expect("b"); 64]);
    (BlobRef::new(dom, vec![desc]).expect("blob"), cid, payload)
}

fn replay_kernel_to_fixpoint(
    user_controls: &[UserControlRecordV1],
    domain_controls: &[DomainControlRecordV1],
    phase_secrets: &[(AccessDomainId, DomainControlId, PhaseSecret)],
    records: &[SignedRecordV1],
    records_before_controls: bool,
) -> Kernel {
    let mut k = Kernel::default();

    let mut pending_records: Vec<SignedRecordV1> = records.to_vec();
    if records_before_controls {
        // Simulate hostile gossip race: deliver ALL data records BEFORE any control records!
        let mut remaining = Vec::new();
        for rec in pending_records.drain(..) {
            if matches!(
                k.accept_record(rec.clone(), AdmissionOrigin::Remote),
                AcceptOutcome::PendingDependency { .. }
            ) {
                remaining.push(rec);
            }
        }
        pending_records = remaining;
    }

    // Replay UserControl + DomainControl to fixpoint (handles arbitrary arrival order).
    let mut pending_uc: Vec<UserControlRecordV1> = user_controls.to_vec();
    let mut pending_dc: Vec<DomainControlRecordV1> = domain_controls.to_vec();
    let mut pending_sec: Vec<(AccessDomainId, DomainControlId, PhaseSecret)> =
        phase_secrets.to_vec();

    loop {
        let mut progressed = false;

        let mut next_uc = Vec::new();
        for uc in pending_uc.drain(..) {
            if k.apply_user_control(uc.clone()).is_ok() {
                progressed = true;
            } else {
                next_uc.push(uc);
            }
        }
        pending_uc = next_uc;

        let mut next_dc = Vec::new();
        for dc in pending_dc.drain(..) {
            if k.apply_domain_control(dc.clone()).is_ok() {
                progressed = true;
            } else {
                next_dc.push(dc);
            }
        }
        pending_dc = next_dc;

        let mut next_sec = Vec::new();
        for (dom, phase, sec) in pending_sec.drain(..) {
            if k.register_phase_secret(dom, phase, sec.clone()).is_ok() {
                progressed = true;
            } else {
                next_sec.push((dom, phase, sec));
            }
        }
        pending_sec = next_sec;

        if !progressed {
            break;
        }
    }

    // Drain data records (including re-submitting records that were rejected before controls arrived).
    if records_before_controls {
        pending_records = records.to_vec();
    }
    loop {
        let mut progressed = false;
        let mut next_pending = Vec::new();
        for rec in pending_records.drain(..) {
            match k.accept_record(rec.clone(), AdmissionOrigin::Remote) {
                AcceptOutcome::PendingDependency { .. } => next_pending.push(rec),
                AcceptOutcome::Admitted { .. }
                | AcceptOutcome::DeterministicallyRejected(_)
                | AcceptOutcome::RoutedToLocalWork(_) => progressed = true,
            }
        }
        pending_records = next_pending;
        if !progressed {
            break;
        }
    }

    k
}

fn assert_kernels_converged(
    label: &str,
    seed: u64,
    dom_id: AccessDomainId,
    object_ids: &[ObjectId],
    a: &Kernel,
    b: &Kernel,
) {
    assert_eq!(
        a.domains().get(&dom_id),
        b.domains().get(&dom_id),
        "{label}: DomainState diverged (seed={seed})"
    );
    for &oid in object_ids {
        match (a.object(dom_id, oid), b.object(dom_id, oid)) {
            (Some(oa), Some(ob)) => {
                if oa.tips() != ob.tips() {
                    let dom_st = a.domains().get(&dom_id).expect("dom");
                    panic!(
                        "{label}: object tips diverged for {oid:?} (seed={seed})\n  a.tips={:?}\n  b.tips={:?}\n  sealed_phases={:?}\n  a.tips_details={:?}\n  b.tips_details={:?}",
                        oa.tips(),
                        ob.tips(),
                        dom_st.sealed_phases().keys().collect::<Vec<_>>(),
                        oa.tips()
                            .iter()
                            .map(|rid| (
                                rid,
                                oa.admitted_record(*rid).map(|(r, _, _)| (
                                    r.context.author,
                                    r.context.policy_phase,
                                    r.context.write_grant,
                                    r.context.parents.as_slice().to_vec(),
                                ))
                            ))
                            .collect::<Vec<_>>(),
                        ob.tips()
                            .iter()
                            .map(|rid| (
                                rid,
                                ob.admitted_record(*rid).map(|(r, _, _)| (
                                    r.context.author,
                                    r.context.policy_phase,
                                    r.context.write_grant,
                                    r.context.parents.as_slice().to_vec(),
                                ))
                            ))
                            .collect::<Vec<_>>(),
                    );
                }
                assert_eq!(
                    oa.live_blob_chunks(),
                    ob.live_blob_chunks(),
                    "{label}: live_blob_chunks diverged for {oid:?} (seed={seed})"
                );
            }
            (None, None) => {}
            (oa, ob) => panic!(
                "{label}: object existence diverged for {oid:?} (seed={seed}): a={}, b={}",
                oa.is_some(),
                ob.is_some()
            ),
        }
    }
}

#[test]
fn full_rbac_grants_revocation_chunked_seal_and_wal_reboot_differential_fuzz() {
    let owner = UserIdentity::from_seed([0x01; 32]);
    let alice = UserIdentity::from_seed([0x02; 32]);
    let bob = UserIdentity::from_seed([0x03; 32]);

    let owner_d1 = DeviceIdentity::from_seed(owner.user_id(), [0x11; 32]);
    let owner_d2 = DeviceIdentity::from_seed(owner.user_id(), [0x12; 32]);
    let alice_d1 = DeviceIdentity::from_seed(alice.user_id(), [0x21; 32]);
    let alice_d2 = DeviceIdentity::from_seed(alice.user_id(), [0x22; 32]);
    let bob_d1 = DeviceIdentity::from_seed(bob.user_id(), [0x31; 32]);

    let uc_init = vec![
        UserControlRecordV1::sign(
            &owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: owner_d1.device_id(),
                hpke_pubkey: owner_d1.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &owner,
            1,
            UserControlOp::AuthorizeDevice {
                device: owner_d2.device_id(),
                hpke_pubkey: owner_d2.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &alice,
            0,
            UserControlOp::AuthorizeDevice {
                device: alice_d1.device_id(),
                hpke_pubkey: alice_d1.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &alice,
            1,
            UserControlOp::AuthorizeDevice {
                device: alice_d2.device_id(),
                hpke_pubkey: alice_d2.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &bob,
            0,
            UserControlOp::AuthorizeDevice {
                device: bob_d1.device_id(),
                hpke_pubkey: bob_d1.hpke_public_key(),
            },
        ),
    ];

    for seed in 0u64..30 {
        let mut rng = SplitMix64(0xD1FF_F022_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9));
        let seed_u8 = u8::try_from(seed).expect("seed fits u8");
        let dom_id = AccessDomainId::from_bytes([seed_u8.wrapping_add(0x40); 32]);
        let group_id = GroupId::from_bytes([seed_u8.wrapping_add(0x80); 32]);

        // Boot Replica A (in-memory L1 Kernel) and Replica D (L2 LocalNode with WAL store).
        let mut kernel_a = Kernel::default();
        let net_hub = Arc::new(InMemoryNetHub::default());
        let ep = EndpointId::from_bytes([seed_u8.wrapping_add(0xA0); 32]);
        let key_seed = [seed_u8.wrapping_add(0xB0); 32];
        let env = Arc::new(DeterministicEnv::new(seed + 1, 1_700_000_000_000));
        let mut store = InMemoryRawStore::default();
        let mut local_d = block_on(LocalNode::boot_from_store(
            owner_d1.clone(),
            net_hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::new(store.clone()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        ))
        .expect("boot local_d");

        let mut all_uc = uc_init.clone();
        for uc in &uc_init {
            kernel_a.apply_user_control(uc.clone()).expect("uc a");
            block_on(local_d.apply_user_control(uc.clone())).expect("uc d");
        }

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
                initial_members: BTreeMap::from([
                    (alice.user_id(), GrantableRole::Editor),
                    (bob.user_id(), GrantableRole::Viewer),
                ]),
            },
            &owner_d1,
        );
        let phase0 = dc_gen.control_id();
        let secret0 = PhaseSecret::from_bytes([seed_u8.wrapping_add(0x10); 32]);
        kernel_a.apply_domain_control(dc_gen.clone()).expect("dc a");
        kernel_a
            .register_phase_secret(dom_id, phase0, secret0.clone())
            .expect("sec a");
        block_on(local_d.apply_domain_control(dc_gen.clone())).expect("dc d");
        block_on(local_d.register_phase_secret(dom_id, phase0, secret0.clone())).expect("sec d");

        let mut all_dc = vec![dc_gen];
        let mut all_phase_secrets = vec![(dom_id, phase0, secret0.clone())];
        let mut all_records: Vec<SignedRecordV1> = Vec::new();
        let mut head_ctrl = phase0;
        let mut current_phase = phase0;
        let mut current_secret = secret0;
        let mut ctrl_seq = 1u64;
        let mut alice_d2_retired = false;
        let mut bob_present = true;
        let mut bob_in_group = false;
        let mut active_grants: Vec<(WriteGrantId, ObjectId)> = Vec::new();
        let mut next_tag = 1u64;

        struct ObjTrack {
            oid: ObjectId,
            is_subkey: bool,
            no_comp: bool,
            spec: ObjectGenesisV1,
            init_payload: Option<RecordPayloadV1>,
            admitted_rids: Vec<RecordId>,
            subkeys: Vec<SubkeyClaimV1>,
        }
        let mut objs: Vec<ObjTrack> = Vec::new();
        let mut delayed_parents: Vec<SignedRecordV1> = Vec::new();
        let mut chunk_catalog: BTreeMap<BlobChunkId, Bytes> = BTreeMap::new();

        for step in 0u64..70 {
            next_tag += 1;
            let mut nonce_bytes = [0u8; 24];
            nonce_bytes[..8].copy_from_slice(&next_tag.to_le_bytes());
            nonce_bytes[8..16].copy_from_slice(&seed.to_le_bytes());
            let nonce = ObjectNonce::from_bytes(nonce_bytes);

            // If a prior control op (e.g., downgrade/revoke) auto-sealed `current_phase`, advance
            // active writer phase to `head_ctrl` and register its PhaseSecret (simulating L3 rotation).
            if kernel_a
                .domains()
                .get(&dom_id)
                .is_some_and(|d| d.sealed_phases().contains_key(&current_phase))
            {
                current_phase = head_ctrl;
                let seq_b = u8::try_from(ctrl_seq % 256).expect("sb");
                let new_sec =
                    PhaseSecret::from_bytes([seq_b.wrapping_add(seed_u8).wrapping_add(0x70); 32]);
                kernel_a
                    .register_phase_secret(dom_id, current_phase, new_sec.clone())
                    .expect("reg auto-sealed sec a");
                block_on(local_d.register_phase_secret(dom_id, current_phase, new_sec.clone()))
                    .expect("reg auto-sealed sec d");
                current_secret = new_sec.clone();
                all_phase_secrets.push((dom_id, current_phase, new_sec));
            }

            let op = rng.next_usize(12);
            match op {
                // 0: Create a new object (DomainEditors / Group / SubkeyAuthorOnly)
                0 if objs.len() < 4 => {
                    let policy_kind = rng.next_usize(3);
                    let is_subkey = policy_kind == 2;
                    let no_comp = rng.next_usize(2) == 1;
                    let flags = if no_comp {
                        ObjectFlags::NO_COMPRESSION
                    } else {
                        ObjectFlags::NONE
                    };
                    let mut cnonce = [0u8; 32];
                    rng.fill_bytes(&mut cnonce);

                    let (init_payload, refs) = if !is_subkey && rng.next_usize(2) == 1 {
                        let zstd = !no_comp && rng.next_usize(2) == 1;
                        let (blob, cid, bytes) =
                            make_chunk_blob(dom_id, current_phase, next_tag, zstd);
                        chunk_catalog.insert(cid, bytes.clone());
                        block_on(store.put_blob_chunk(cid, bytes)).expect("put chunk");
                        (
                            Some(RecordPayloadV1::External(blob.clone())),
                            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("ref"),
                        )
                    } else {
                        (None, BoundedCanonicalSet::empty())
                    };
                    let write_policy = match policy_kind {
                        0 => WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                        1 => WritePolicy::Direct(BaseWritePolicy::Group(group_id)),
                        _ => WritePolicy::SubkeyAuthorOnly {
                            base: BaseWritePolicy::DomainEditors,
                        },
                    };
                    let spec = ObjectGenesisV1 {
                        type_id: TypeId::new(if is_subkey {
                            "core.dir@1"
                        } else {
                            "core.file@1"
                        })
                        .expect("tid"),
                        write_policy,
                        dag_policy: DagPolicy::mergeable(8).expect("dag"),
                        flags,
                        creator_user: owner.user_id(),
                        creation_nonce: cnonce,
                        initial_content_root: init_payload
                            .as_ref()
                            .map(RecordPayloadV1::content_root),
                    };
                    let oid = spec.derive_object_id(dom_id);
                    let pt = RecordPlaintextV1::genesis(
                        StorageEpoch(1),
                        spec.clone(),
                        init_payload.clone(),
                        refs,
                    )
                    .expect("pt");
                    let rec = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: oid,
                            author: owner_d1.device_ref(),
                            policy_phase: current_phase,
                            parents: BoundedCanonicalSet::empty(),
                            write_grant: None,
                        },
                        &pt,
                        &current_secret,
                        nonce,
                        &owner_d1,
                    )
                    .expect("seal gen");
                    let rid = rec.record_id();
                    let out_a = kernel_a.accept_record(rec.clone(), AdmissionOrigin::Local);
                    let out_d = block_on(local_d.admit_record_with_fabric_ops(
                        rec.clone(),
                        AdmissionOrigin::Local,
                        Vec::new(),
                    ))
                    .expect("admit d");
                    assert!(
                        matches!(out_a, AcceptOutcome::Admitted { .. }),
                        "create object failed on A at seed={seed}, step={step}: {out_a:?}"
                    );
                    assert!(
                        matches!(out_d, AcceptOutcome::Admitted { .. }),
                        "create object failed on D at seed={seed}, step={step}: {out_d:?}"
                    );
                    all_records.push(rec);
                    objs.push(ObjTrack {
                        oid,
                        is_subkey,
                        no_comp,
                        spec,
                        init_payload,
                        admitted_rids: vec![rid],
                        subkeys: Vec::new(),
                    });
                }

                // 1..=2: Append by random actor/device (incl. retired alice_d2, bob w/ or w/o WriteGrant)
                1 | 2 if !objs.is_empty() => {
                    let oi = rng.next_usize(objs.len());
                    if objs[oi].admitted_rids.is_empty() {
                        continue;
                    }
                    let oid = objs[oi].oid;
                    let is_subkey = objs[oi].is_subkey;
                    let parent_rid =
                        objs[oi].admitted_rids[rng.next_usize(objs[oi].admitted_rids.len())];
                    let signer = match rng.next_usize(5) {
                        0 => &owner_d1,
                        1 => &owner_d2,
                        2 => &alice_d1,
                        3 => &alice_d2,
                        _ => &bob_d1,
                    };
                    let write_grant = if !active_grants.is_empty() && rng.next_usize(2) == 0 {
                        Some(active_grants[rng.next_usize(active_grants.len())].0)
                    } else {
                        None
                    };
                    let subkey = if is_subkey {
                        if !objs[oi].subkeys.is_empty() && rng.next_usize(2) == 0 {
                            Some(objs[oi].subkeys[rng.next_usize(objs[oi].subkeys.len())])
                        } else {
                            let mut skn = [0u8; 32];
                            rng.fill_bytes(&mut skn);
                            let sk = SubkeyClaimV1 {
                                owner_user: signer.user_id(),
                                nonce: skn,
                            };
                            objs[oi].subkeys.push(sk);
                            Some(sk)
                        }
                    } else {
                        None
                    };
                    let zstd = rng.next_usize(2) == 1;
                    let (blob, cid, bytes) = make_chunk_blob(dom_id, current_phase, next_tag, zstd);
                    chunk_catalog.insert(cid, bytes.clone());
                    block_on(store.put_blob_chunk(cid, bytes)).expect("put chunk");
                    let pt = RecordPlaintextV1::append(
                        StorageEpoch(1),
                        subkey,
                        RecordPayloadV1::External(blob.clone()),
                        BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::singleton(
                            RetentionRef::Blob(blob),
                        )
                        .expect("ref"),
                    )
                    .expect("pt");
                    let rec = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: oid,
                            author: signer.device_ref(),
                            policy_phase: current_phase,
                            parents: BoundedCanonicalSet::singleton(parent_rid).expect("p"),
                            write_grant,
                        },
                        &pt,
                        &current_secret,
                        nonce,
                        signer,
                    )
                    .expect("seal app");
                    let rid = rec.record_id();
                    let out_a = kernel_a.accept_record(rec.clone(), AdmissionOrigin::Remote);
                    let out_d = block_on(local_d.admit_record_with_fabric_ops(
                        rec.clone(),
                        AdmissionOrigin::Remote,
                        Vec::new(),
                    ))
                    .expect("admit d");
                    // Retired device or NO_COMPRESSION + Zstd MUST ALWAYS fail closed!
                    if (signer.device_id() == alice_d2.device_id() && alice_d2_retired)
                        || (objs[oi].no_comp && zstd)
                    {
                        assert!(
                            matches!(out_a, AcceptOutcome::DeterministicallyRejected(_)),
                            "retired device or NO_COMPRESSION violation must reject on A (seed={seed}, step={step})"
                        );
                        assert!(
                            matches!(out_d, AcceptOutcome::DeterministicallyRejected(_)),
                            "retired device or NO_COMPRESSION violation must reject on D (seed={seed}, step={step})"
                        );
                    }
                    assert_eq!(
                        matches!(out_a, AcceptOutcome::Admitted { .. }),
                        matches!(out_d, AcceptOutcome::Admitted { .. }),
                        "L1 Kernel and L2 LocalNode admission decision diverged (seed={seed}, step={step})"
                    );
                    if matches!(out_a, AcceptOutcome::Admitted { .. }) {
                        objs[oi].admitted_rids.push(rid);
                    }
                    all_records.push(rec);
                }

                // 3: Out-of-order parent/child burst: deliver CHILD first (PendingDependency!), queue PARENT for later
                3 if !objs.is_empty() => {
                    let oi = rng.next_usize(objs.len());
                    if objs[oi].admitted_rids.is_empty() || objs[oi].is_subkey {
                        continue;
                    }
                    let oid = objs[oi].oid;
                    let base_rid =
                        objs[oi].admitted_rids[rng.next_usize(objs[oi].admitted_rids.len())];
                    let (blob_p, cid_p, bytes_p) =
                        make_chunk_blob(dom_id, current_phase, next_tag, false);
                    chunk_catalog.insert(cid_p, bytes_p.clone());
                    block_on(store.put_blob_chunk(cid_p, bytes_p)).expect("put p");
                    let pt_p = RecordPlaintextV1::append(
                        StorageEpoch(1),
                        None,
                        RecordPayloadV1::External(blob_p.clone()),
                        BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_p)).expect("rp"),
                    )
                    .expect("ptp");
                    let rec_p = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: oid,
                            author: owner_d1.device_ref(),
                            policy_phase: current_phase,
                            parents: BoundedCanonicalSet::singleton(base_rid).expect("bp"),
                            write_grant: None,
                        },
                        &pt_p,
                        &current_secret,
                        nonce,
                        &owner_d1,
                    )
                    .expect("seal p");
                    let p_rid = rec_p.record_id();

                    next_tag += 1;
                    let mut nonce_c = [0u8; 24];
                    nonce_c[..8].copy_from_slice(&next_tag.to_le_bytes());
                    nonce_c[8..16].copy_from_slice(&seed.to_le_bytes());
                    let (blob_c, cid_c, bytes_c) =
                        make_chunk_blob(dom_id, current_phase, next_tag, false);
                    chunk_catalog.insert(cid_c, bytes_c.clone());
                    block_on(store.put_blob_chunk(cid_c, bytes_c)).expect("put c");
                    let pt_c = RecordPlaintextV1::append(
                        StorageEpoch(1),
                        None,
                        RecordPayloadV1::External(blob_c.clone()),
                        BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_c)).expect("rc"),
                    )
                    .expect("ptc");
                    let rec_c = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: oid,
                            author: owner_d1.device_ref(),
                            policy_phase: current_phase,
                            parents: BoundedCanonicalSet::singleton(p_rid).expect("pr"),
                            write_grant: None,
                        },
                        &pt_c,
                        &current_secret,
                        ObjectNonce::from_bytes(nonce_c),
                        &owner_d1,
                    )
                    .expect("seal c");

                    // Deliver child FIRST so it lands in PendingDependency!
                    block_on(store.flush_durable()).expect("flush staged chunks");
                    let out_ca = kernel_a.accept_record(rec_c.clone(), AdmissionOrigin::Remote);
                    let out_cd = block_on(local_d.admit_record_with_fabric_ops(
                        rec_c.clone(),
                        AdmissionOrigin::Remote,
                        Vec::new(),
                    ))
                    .expect("admit child d");
                    assert!(matches!(out_ca, AcceptOutcome::PendingDependency { .. }));
                    assert!(matches!(out_cd, AcceptOutcome::PendingDependency { .. }));
                    all_records.push(rec_c);
                    delayed_parents.push(rec_p);
                }

                // 4: Deliver one previously delayed parent (triggers cascade admission!)
                4 if !delayed_parents.is_empty() => {
                    let rec_p = delayed_parents.remove(0);
                    let out_a = kernel_a.accept_record(rec_p.clone(), AdmissionOrigin::Remote);
                    let out_d = block_on(local_d.admit_record_with_fabric_ops(
                        rec_p.clone(),
                        AdmissionOrigin::Remote,
                        Vec::new(),
                    ))
                    .expect("admit delayed p");
                    assert_eq!(
                        matches!(out_a, AcceptOutcome::Admitted { .. }),
                        matches!(out_d, AcceptOutcome::Admitted { .. })
                    );
                    all_records.push(rec_p);
                    for obj in &mut objs {
                        if let Some(st) = kernel_a.object(dom_id, obj.oid) {
                            for tip in st.tips() {
                                if !obj.admitted_rids.contains(tip) {
                                    obj.admitted_rids.push(*tip);
                                }
                            }
                        }
                    }
                }

                // 5: SetMemberRole (toggle bob Viewer<->Editor or re-add removed bob)
                5 => {
                    let role = if rng.next_usize(2) == 0 {
                        GrantableRole::Editor
                    } else {
                        GrantableRole::Viewer
                    };
                    let dc = DomainControlRecordV1::sign(
                        dom_id,
                        Some(head_ctrl),
                        ctrl_seq,
                        0,
                        None,
                        DomainControlOp::SetMemberRole {
                            user: bob.user_id(),
                            role,
                        },
                        &owner_d1,
                    );
                    if kernel_a.apply_domain_control(dc.clone()).is_ok() {
                        block_on(local_d.apply_domain_control(dc.clone())).expect("dc d");
                        head_ctrl = dc.control_id();
                        ctrl_seq += 1;
                        bob_present = true;
                        all_dc.push(dc);
                    }
                }

                // 6: SetGroupMember (toggle bob in/out of group_id)
                6 if bob_present => {
                    let present = !bob_in_group;
                    let dc = DomainControlRecordV1::sign(
                        dom_id,
                        Some(head_ctrl),
                        ctrl_seq,
                        0,
                        None,
                        DomainControlOp::SetGroupMember {
                            group: group_id,
                            user: bob.user_id(),
                            present,
                        },
                        &owner_d1,
                    );
                    if kernel_a.apply_domain_control(dc.clone()).is_ok() {
                        block_on(local_d.apply_domain_control(dc.clone())).expect("dc d");
                        head_ctrl = dc.control_id();
                        ctrl_seq += 1;
                        bob_in_group = present;
                        all_dc.push(dc);
                    }
                }

                // 7: IssueWriteGrant or RevokeWriteGrant for bob
                7 if !objs.is_empty() && bob_present => {
                    if !active_grants.is_empty() && rng.next_usize(2) == 0 {
                        let gi = rng.next_usize(active_grants.len());
                        let (gid, _) = active_grants.swap_remove(gi);
                        let dc = DomainControlRecordV1::sign(
                            dom_id,
                            Some(head_ctrl),
                            ctrl_seq,
                            0,
                            None,
                            DomainControlOp::RevokeWriteGrant { grant_id: gid },
                            &owner_d1,
                        );
                        if kernel_a.apply_domain_control(dc.clone()).is_ok() {
                            block_on(local_d.apply_domain_control(dc.clone())).expect("dc d");
                            head_ctrl = dc.control_id();
                            ctrl_seq += 1;
                            all_dc.push(dc);
                        }
                    } else {
                        let oi = rng.next_usize(objs.len());
                        let mut gbytes = [0u8; 32];
                        rng.fill_bytes(&mut gbytes);
                        let gid = WriteGrantId::from_bytes(gbytes);
                        let dc = DomainControlRecordV1::sign(
                            dom_id,
                            Some(head_ctrl),
                            ctrl_seq,
                            0,
                            None,
                            DomainControlOp::IssueWriteGrant {
                                grant: WriteGrantSpec {
                                    grant_id: gid,
                                    object: objs[oi].oid,
                                    grantee: bob.user_id(),
                                },
                            },
                            &owner_d1,
                        );
                        if kernel_a.apply_domain_control(dc.clone()).is_ok() {
                            block_on(local_d.apply_domain_control(dc.clone())).expect("dc d");
                            head_ctrl = dc.control_id();
                            ctrl_seq += 1;
                            active_grants.push((gid, objs[oi].oid));
                            all_dc.push(dc);
                        }
                    }
                }

                // 8: Retire alice_d2 via UserControlOp::RetireDevice (once per seed)
                8 if !alice_d2_retired && step > 10 => {
                    let uc_ret = UserControlRecordV1::sign(
                        &alice,
                        2,
                        UserControlOp::RetireDevice {
                            device: alice_d2.device_id(),
                        },
                    );
                    kernel_a.apply_user_control(uc_ret.clone()).expect("ret a");
                    block_on(local_d.apply_user_control(uc_ret.clone())).expect("ret d");
                    all_uc.push(uc_ret);
                    alice_d2_retired = true;
                }

                // 9: RotatePhase (with Inline OR Chunked SealHistoryChunk!) or RemoveMember(bob)
                9 if step > 6 => {
                    let unsealed = kernel_a.admitted_records_in_unsealed_phases(dom_id, None);
                    let mut kept: Vec<RecordId> = Vec::new();
                    for &rid in &unsealed {
                        if rng.next_usize(4) != 0 {
                            kept.push(rid);
                        }
                    }
                    kept.sort();
                    kept.dedup();

                    let use_chunked = kept.len() >= 2 && rng.next_usize(2) == 0;
                    let seal = if use_chunked {
                        let mid = kept.len() / 2;
                        let c0 = kept[..mid].to_vec();
                        let c1 = kept[mid..].to_vec();
                        let root = derive_history_seal_root(&[c0.clone(), c1.clone()]);
                        let total = SealChunkCount::new(2).expect("2");
                        for (idx, chunk) in [c0, c1].into_iter().enumerate() {
                            let idx_u32 = u32::try_from(idx).expect("idx");
                            let coord = SealChunkCoord::new(idx_u32, total).expect("coord");
                            let set =
                                BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(
                                    chunk,
                                )
                                .expect("chunk set");
                            let dc_chunk = DomainControlRecordV1::sign(
                                dom_id,
                                Some(head_ctrl),
                                ctrl_seq,
                                0,
                                None,
                                DomainControlOp::SealHistoryChunk {
                                    seal_root: root,
                                    coord,
                                    records: set,
                                },
                                &owner_d1,
                            );
                            kernel_a
                                .apply_domain_control(dc_chunk.clone())
                                .expect("chunk a");
                            block_on(local_d.apply_domain_control(dc_chunk.clone()))
                                .expect("chunk d");
                            head_ctrl = dc_chunk.control_id();
                            ctrl_seq += 1;
                            all_dc.push(dc_chunk);
                        }
                        HistorySealV1::Chunked {
                            seal_root: root,
                            total_chunks: total,
                        }
                    } else {
                        let set =
                            BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(kept)
                                .expect("inline set");
                        HistorySealV1::Inline(set)
                    };

                    let do_remove_bob = bob_present && rng.next_usize(3) == 0;
                    let op_ctrl = if do_remove_bob {
                        DomainControlOp::RemoveMember {
                            user: bob.user_id(),
                        }
                    } else {
                        DomainControlOp::RotatePhase
                    };
                    let dc = DomainControlRecordV1::sign_with_seal(
                        dom_id,
                        Some(head_ctrl),
                        ctrl_seq,
                        0,
                        None,
                        op_ctrl,
                        Some(seal),
                        &owner_d1,
                    );
                    kernel_a.apply_domain_control(dc.clone()).expect("seal a");
                    block_on(local_d.apply_domain_control(dc.clone())).expect("seal d");
                    head_ctrl = dc.control_id();
                    current_phase = head_ctrl;
                    ctrl_seq += 1;
                    let seq_b = u8::try_from(ctrl_seq % 256).expect("sb");
                    let new_sec =
                        PhaseSecret::from_bytes([seq_b.wrapping_add(seed_u8).wrapping_add(1); 32]);
                    kernel_a
                        .register_phase_secret(dom_id, current_phase, new_sec.clone())
                        .expect("reg sec a");
                    block_on(local_d.register_phase_secret(dom_id, current_phase, new_sec.clone()))
                        .expect("reg sec d");
                    current_secret = new_sec.clone();
                    all_dc.push(dc);
                    all_phase_secrets.push((dom_id, current_phase, new_sec));
                    if do_remove_bob {
                        bob_present = false;
                        bob_in_group = false;
                    }
                    for obj in &mut objs {
                        obj.admitted_rids.retain(|rid| {
                            kernel_a.record_state(*rid) == Some(RecordAdmissionState::Admitted)
                        });
                    }
                }

                // 10: SetDomainRoot on an existing object OR equivalent Genesis replay
                10 if !objs.is_empty() => {
                    let oi = rng.next_usize(objs.len());
                    if rng.next_usize(2) == 0 {
                        let dc = DomainControlRecordV1::sign(
                            dom_id,
                            Some(head_ctrl),
                            ctrl_seq,
                            0,
                            None,
                            DomainControlOp::SetDomainRoot {
                                root_object: objs[oi].oid,
                            },
                            &owner_d1,
                        );
                        if kernel_a.apply_domain_control(dc.clone()).is_ok() {
                            block_on(local_d.apply_domain_control(dc.clone())).expect("root d");
                            head_ctrl = dc.control_id();
                            ctrl_seq += 1;
                            all_dc.push(dc);
                        }
                    } else {
                        let refs = match &objs[oi].init_payload {
                            Some(RecordPayloadV1::External(b)) => {
                                BoundedCanonicalSet::singleton(RetentionRef::Blob(b.clone()))
                                    .expect("r")
                            }
                            _ => BoundedCanonicalSet::empty(),
                        };
                        let pt = RecordPlaintextV1::genesis(
                            StorageEpoch(2),
                            objs[oi].spec.clone(),
                            objs[oi].init_payload.clone(),
                            refs,
                        )
                        .expect("dup gen");
                        let rec = SignedRecordV1::seal_and_sign(
                            RecordContextV1 {
                                domain: dom_id,
                                object: objs[oi].oid,
                                author: owner_d1.device_ref(),
                                policy_phase: current_phase,
                                parents: BoundedCanonicalSet::empty(),
                                write_grant: None,
                            },
                            &pt,
                            &current_secret,
                            nonce,
                            &owner_d1,
                        )
                        .expect("seal dup gen");
                        let _ = kernel_a.accept_record(rec.clone(), AdmissionOrigin::Remote);
                        let _ = block_on(local_d.admit_record_with_fabric_ops(
                            rec.clone(),
                            AdmissionOrigin::Remote,
                            Vec::new(),
                        ))
                        .expect("dup gen d");
                        all_records.push(rec);
                    }
                }

                // 11: L2 LocalNode power-loss crash_and_recover cold reboot + conservative GC!
                _ => {
                    let prot_before = kernel_a.protected_blob_chunks(0, 0);
                    let present_before: BTreeSet<BlobChunkId> = prot_before
                        .iter()
                        .copied()
                        .filter(|cid| {
                            block_on(store.get_blob_chunk(*cid))
                                .expect("get before gc")
                                .is_some()
                        })
                        .collect();
                    let _ = block_on(local_d.step_conservative_gc(64)).expect("gc before reboot");
                    for cid in &present_before {
                        assert!(
                            block_on(store.get_blob_chunk(*cid))
                                .expect("get after gc")
                                .is_some(),
                            "REAL BUG: step_conservative_gc deleted ALREADY-ADMITTED protected chunk {cid:?} at seed={seed}, step={step}"
                        );
                    }
                    store = store.crash_and_recover();
                    local_d = block_on(LocalNode::boot_from_store(
                        owner_d1.clone(),
                        net_hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
                        Arc::new(store.clone()) as Arc<dyn RawStorePort>,
                        Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
                        Arc::clone(&env) as Arc<dyn EnvPort>,
                    ))
                    .expect("cold reboot local_d");
                }
            }
        }

        // Flush any remaining delayed parents (and re-offer records to Replica D in case a
        // mid-run cold reboot cleared in-memory PendingDependency, simulating L3 Sync).
        for rec_p in delayed_parents.drain(..) {
            let _ = kernel_a.accept_record(rec_p.clone(), AdmissionOrigin::Remote);
            let _ = block_on(local_d.admit_record_with_fabric_ops(
                rec_p.clone(),
                AdmissionOrigin::Remote,
                Vec::new(),
            ))
            .expect("flush delayed p");
            all_records.push(rec_p);
        }
        for rec in &all_records {
            let _ = kernel_a.accept_record(rec.clone(), AdmissionOrigin::Remote);
            let _ = block_on(local_d.admit_record_with_fabric_ops(
                rec.clone(),
                AdmissionOrigin::Remote,
                Vec::new(),
            ))
            .expect("sync replay d");
        }
        // Simulate L3 FetchChunks restoring chunks for records newly admitted after reboot, then
        // flush durable so final GC + cold reboot must preserve EVERY protected chunk!
        for cid in kernel_a.protected_blob_chunks(0, 0) {
            if block_on(store.get_blob_chunk(cid)).expect("g").is_none()
                && let Some(bytes) = chunk_catalog.get(&cid)
            {
                block_on(store.put_blob_chunk(cid, bytes.clone())).expect("fetch chunk");
            }
        }
        block_on(store.flush_durable()).expect("flush fetched chunks");

        // Final GC + final cold reboot on Replica D (L2 WAL).
        assert!(matches!(
            block_on(local_d.step_conservative_gc(256)),
            Ok(GcStepOutcome::Complete { .. })
        ));
        store = store.crash_and_recover();
        local_d = block_on(LocalNode::boot_from_store(
            owner_d1.clone(),
            net_hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::new(store.clone()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        ))
        .expect("final cold reboot local_d");

        // Build Replica B (controls-first, reversed records).
        let rev_records: Vec<SignedRecordV1> = all_records.iter().rev().cloned().collect();
        let kernel_b =
            replay_kernel_to_fixpoint(&all_uc, &all_dc, &all_phase_secrets, &rev_records, false);

        // Build Replica C (records-before-controls, shuffled UC/DC/records!).
        let mut shuf_uc = all_uc.clone();
        let mut shuf_dc = all_dc.clone();
        let mut shuf_rec = all_records.clone();
        rng.shuffle(&mut shuf_uc);
        rng.shuffle(&mut shuf_dc);
        rng.shuffle(&mut shuf_rec);
        let kernel_c =
            replay_kernel_to_fixpoint(&shuf_uc, &shuf_dc, &all_phase_secrets, &shuf_rec, true);

        let oids: Vec<ObjectId> = objs.iter().map(|o| o.oid).collect();
        assert_kernels_converged(
            "A vs B (reverse)",
            seed,
            dom_id,
            &oids,
            &kernel_a,
            &kernel_b,
        );
        assert_kernels_converged(
            "A vs C (records-before-controls shuffled)",
            seed,
            dom_id,
            &oids,
            &kernel_a,
            &kernel_c,
        );

        // Compare Replica D (L2 LocalNode after WAL crash/reboots + GC) against Replica A!
        assert_eq!(
            local_d.domain_state(dom_id).expect("dom d"),
            kernel_a.domains().get(&dom_id).cloned(),
            "A vs D (WAL reboot): DomainState diverged (seed={seed})"
        );
        let live_chunks_d = local_d
            .domain_live_blob_chunks(dom_id, None)
            .expect("live chunks d");
        let mut live_chunks_a = BTreeSet::new();
        for &oid in &oids {
            if let Some(oa) = kernel_a.object(dom_id, oid) {
                live_chunks_a.extend(oa.live_blob_chunks());
            }
            let recs_d = local_d.object_records(dom_id, oid).expect("obj recs d");
            let rids_d: BTreeSet<RecordId> = recs_d.iter().map(|r| r.record_id).collect();
            match kernel_a.object(dom_id, oid) {
                Some(oa) => {
                    for tip in oa.tips() {
                        assert!(
                            rids_d.contains(tip),
                            "L2 WAL lost tip {tip:?} for {oid:?} (seed={seed})"
                        );
                    }
                }
                None => {
                    assert!(
                        rids_d.is_empty(),
                        "L2 WAL retained evicted object {oid:?} (seed={seed})"
                    );
                }
            }
        }
        assert_eq!(
            live_chunks_a, live_chunks_d,
            "A vs D (WAL reboot): domain_live_blob_chunks diverged (seed={seed})"
        );
        // Every single GC-protected chunk (reachable from DomainRoot / unrooted fallback)
        // MUST physically survive in `store` after conservative GC + reboot!
        let protected_a = kernel_a.protected_blob_chunks(0, 0);
        for cid in &protected_a {
            assert!(
                block_on(store.get_blob_chunk(*cid))
                    .expect("get protected chunk")
                    .is_some(),
                "GC deleted protected chunk {cid:?} on Replica D (seed={seed})"
            );
        }
    }
}

#[test]
fn managed_child_freeze_takeover_and_control_fork_differential_fuzz() {
    let root_owner = UserIdentity::from_seed([0x51; 32]);
    let child_owner = UserIdentity::from_seed([0x52; 32]);
    let successor = UserIdentity::from_seed([0x53; 32]);
    let intruder = UserIdentity::from_seed([0x54; 32]);

    let root_dev = DeviceIdentity::from_seed(root_owner.user_id(), [0x61; 32]);
    let child_dev = DeviceIdentity::from_seed(child_owner.user_id(), [0x62; 32]);
    let succ_dev = DeviceIdentity::from_seed(successor.user_id(), [0x63; 32]);
    let intr_dev = DeviceIdentity::from_seed(intruder.user_id(), [0x64; 32]);

    let ucs = vec![
        UserControlRecordV1::sign(
            &root_owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: root_dev.device_id(),
                hpke_pubkey: root_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &child_owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: child_dev.device_id(),
                hpke_pubkey: child_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &successor,
            0,
            UserControlOp::AuthorizeDevice {
                device: succ_dev.device_id(),
                hpke_pubkey: succ_dev.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign(
            &intruder,
            0,
            UserControlOp::AuthorizeDevice {
                device: intr_dev.device_id(),
                hpke_pubkey: intr_dev.hpke_public_key(),
            },
        ),
    ];

    for seed in 0u64..20 {
        let mut rng = SplitMix64(0x7A4E_0AE2_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9));
        let s = u8::try_from(seed).expect("s");
        let root_dom = AccessDomainId::from_bytes([s.wrapping_add(1); 32]);
        let child_dom = AccessDomainId::from_bytes([s.wrapping_add(0x81); 32]);

        let mut k_a = Kernel::default();
        let net_hub = Arc::new(InMemoryNetHub::default());
        let ep = EndpointId::from_bytes([s.wrapping_add(0xC0); 32]);
        let key_seed = [s.wrapping_add(0xD0); 32];
        let env = Arc::new(DeterministicEnv::new(seed + 100, 1_700_000_000_000));
        let mut store = InMemoryRawStore::default();
        let mut local_d = block_on(LocalNode::boot_from_store(
            root_dev.clone(),
            net_hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::new(store.clone()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        ))
        .expect("boot local_d");

        for uc in &ucs {
            k_a.apply_user_control(uc.clone()).expect("uc a");
            block_on(local_d.apply_user_control(uc.clone())).expect("uc d");
        }

        // 1. Create Root domain with child_owner + successor + intruder as Editors.
        let root_gen = DomainControlRecordV1::sign(
            root_dom,
            None,
            0,
            0,
            None,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: root_dom,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::Root,
                    founder: root_owner.user_id(),
                },
                initial_members: BTreeMap::from([
                    (child_owner.user_id(), GrantableRole::Editor),
                    (successor.user_id(), GrantableRole::Editor),
                    (intruder.user_id(), GrantableRole::Editor),
                ]),
            },
            &root_dev,
        );
        let root_head0 = root_gen.control_id();
        k_a.apply_domain_control(root_gen.clone()).expect("rg a");
        block_on(local_d.apply_domain_control(root_gen.clone())).expect("rg d");

        // 2. Create ManagedChild owned by child_owner anchored to root_head0.
        let child_gen = DomainControlRecordV1::sign(
            child_dom,
            None,
            0,
            0,
            Some(root_head0),
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: child_dom,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::ManagedChild {
                        parent_domain: root_dom,
                        parent_control_anchor: root_head0,
                    },
                    founder: child_owner.user_id(),
                },
                initial_members: BTreeMap::from([
                    (successor.user_id(), GrantableRole::Editor),
                    (intruder.user_id(), GrantableRole::Editor),
                ]),
            },
            &child_dev,
        );
        let child_head0 = child_gen.control_id();
        let child_sec0 = PhaseSecret::from_bytes([s.wrapping_add(0x20); 32]);
        k_a.apply_domain_control(child_gen.clone()).expect("cg a");
        k_a.register_phase_secret(child_dom, child_head0, child_sec0.clone())
            .expect("cs a");
        block_on(local_d.apply_domain_control(child_gen.clone())).expect("cg d");
        block_on(local_d.register_phase_secret(child_dom, child_head0, child_sec0.clone()))
            .expect("cs d");

        let mut all_dc = vec![root_gen, child_gen];
        let mut all_sec = vec![(child_dom, child_head0, child_sec0.clone())];
        let mut all_recs = Vec::new();

        // 3. Admit an object in child_dom before FreezeEpoch.
        let mut cnonce = [0u8; 32];
        rng.fill_bytes(&mut cnonce);
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("tid"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: child_owner.user_id(),
            creation_nonce: cnonce,
            initial_content_root: None,
        };
        let oid = spec.derive_object_id(child_dom);
        let pt =
            RecordPlaintextV1::genesis(StorageEpoch(1), spec, None, BoundedCanonicalSet::empty())
                .expect("pt");
        let rec0 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: child_dom,
                object: oid,
                author: child_dev.device_ref(),
                policy_phase: child_head0,
                parents: BoundedCanonicalSet::empty(),
                write_grant: None,
            },
            &pt,
            &child_sec0,
            ObjectNonce::from_bytes([s.wrapping_add(1); 24]),
            &child_dev,
        )
        .expect("seal rec0");
        assert!(matches!(
            k_a.accept_record(rec0.clone(), AdmissionOrigin::Local),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            block_on(local_d.admit_record_with_fabric_ops(
                rec0.clone(),
                AdmissionOrigin::Local,
                Vec::new()
            ))
            .expect("d rec0"),
            AcceptOutcome::Admitted { .. }
        ));
        all_recs.push(rec0.clone());

        // 4. Adversarial: Attempt ClaimTakeover BEFORE FreezeEpoch or without parent grant -> MUST FAIL!
        let bogus_grant_id = DomainControlId::from_bytes([0xFE; 32]);
        let forged_claim = DomainControlRecordV1::sign_with_seal(
            child_dom,
            Some(child_head0),
            1,
            1,
            Some(root_head0),
            DomainControlOp::ClaimTakeover {
                proof: TakeoverProof::new(bogus_grant_id),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
            &succ_dev,
        );
        assert!(k_a.apply_domain_control(forged_claim.clone()).is_err());
        assert!(block_on(local_d.apply_domain_control(forged_claim)).is_err());

        // 5. Remove intruder from root_dom -> AdvanceParentAnchor on child_dom (auto-strips intruder!)
        let root_rm = DomainControlRecordV1::sign_with_seal(
            root_dom,
            Some(root_head0),
            1,
            0,
            None,
            DomainControlOp::RemoveMember {
                user: intruder.user_id(),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
            &root_dev,
        );
        let root_head1 = root_rm.control_id();
        k_a.apply_domain_control(root_rm.clone()).expect("r rm a");
        block_on(local_d.apply_domain_control(root_rm.clone())).expect("r rm d");
        all_dc.push(root_rm);

        let seal_keep =
            BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::singleton(rec0.record_id())
                .expect("sk");
        let child_adv = DomainControlRecordV1::sign_with_seal(
            child_dom,
            Some(child_head0),
            1,
            0,
            Some(root_head1),
            DomainControlOp::AdvanceParentAnchor,
            Some(HistorySealV1::Inline(seal_keep.clone())),
            &child_dev,
        );
        let child_head1 = child_adv.control_id();
        let child_sec1 = PhaseSecret::from_bytes([s.wrapping_add(0x21); 32]);
        k_a.apply_domain_control(child_adv.clone()).expect("adv a");
        k_a.register_phase_secret(child_dom, child_head1, child_sec1.clone())
            .expect("cs1 a");
        block_on(local_d.apply_domain_control(child_adv.clone())).expect("adv d");
        block_on(local_d.register_phase_secret(child_dom, child_head1, child_sec1.clone()))
            .expect("cs1 d");
        all_dc.push(child_adv);
        all_sec.push((child_dom, child_head1, child_sec1));

        // 6. FreezeEpoch on child_dom -> any post-freeze op in epoch 0 MUST fail closed!
        let freeze_dc = DomainControlRecordV1::sign_with_seal(
            child_dom,
            Some(child_head1),
            2,
            0,
            Some(root_head1),
            DomainControlOp::FreezeEpoch {
                designated_successor: Some(succ_dev.device_ref()),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
            &child_dev,
        );
        let freeze_id = freeze_dc.control_id();
        k_a.apply_domain_control(freeze_dc.clone()).expect("frz a");
        block_on(local_d.apply_domain_control(freeze_dc.clone())).expect("frz d");
        all_dc.push(freeze_dc);

        let illegal_post_freeze = DomainControlRecordV1::sign(
            child_dom,
            Some(freeze_id),
            3,
            0,
            Some(root_head1),
            DomainControlOp::SetDomainMeta {
                label: Some("illegal".into()),
                app_tag: None,
            },
            &child_dev,
        );
        assert!(
            k_a.apply_domain_control(illegal_post_freeze.clone())
                .is_err()
        );
        assert!(block_on(local_d.apply_domain_control(illegal_post_freeze)).is_err());

        // 7a. Anti-hijack check: while `child_owner` is STILL an active member of `root_dom`,
        //     even a real parent-authorized `AuthorizeChildTakeover` MUST fail with
        //     `TakeoverOwnerStillActive`!
        let auth_takeover = DomainControlRecordV1::sign(
            root_dom,
            Some(root_head1),
            2,
            0,
            None,
            DomainControlOp::AuthorizeChildTakeover {
                child_domain: child_dom,
                target_owner_epoch: NonZeroU64::new(1).expect("nz"),
                base_control: freeze_id,
                successor: succ_dev.device_ref(),
            },
            &root_dev,
        );
        let grant_id = auth_takeover.control_id();
        k_a.apply_domain_control(auth_takeover.clone())
            .expect("auth a");
        block_on(local_d.apply_domain_control(auth_takeover.clone())).expect("auth d");
        all_dc.push(auth_takeover);

        let hijack_claim = DomainControlRecordV1::sign_with_seal(
            child_dom,
            Some(freeze_id),
            3,
            1,
            Some(grant_id),
            DomainControlOp::ClaimTakeover {
                proof: TakeoverProof::new(grant_id),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
            &succ_dev,
        );
        assert!(k_a.apply_domain_control(hijack_claim.clone()).is_err());
        assert!(block_on(local_d.apply_domain_control(hijack_claim)).is_err());

        // 7b. Remove `child_owner` from `root_dom` (breaking continuous parent membership).
        let root_rm_owner = DomainControlRecordV1::sign_with_seal(
            root_dom,
            Some(grant_id),
            3,
            0,
            None,
            DomainControlOp::RemoveMember {
                user: child_owner.user_id(),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
            &root_dev,
        );
        let root_head3 = root_rm_owner.control_id();
        k_a.apply_domain_control(root_rm_owner.clone())
            .expect("rm owner a");
        block_on(local_d.apply_domain_control(root_rm_owner.clone())).expect("rm owner d");
        all_dc.push(root_rm_owner);

        // Wrong signer (old owner) attempting ClaimTakeover with real grant MUST STILL FAIL!
        let wrong_claim = DomainControlRecordV1::sign_with_seal(
            child_dom,
            Some(freeze_id),
            3,
            1,
            Some(root_head3),
            DomainControlOp::ClaimTakeover {
                proof: TakeoverProof::new(grant_id),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
            &child_dev,
        );
        assert!(k_a.apply_domain_control(wrong_claim.clone()).is_err());
        assert!(block_on(local_d.apply_domain_control(wrong_claim)).is_err());

        // 8. Legitimate successor claims takeover anchored at `root_head3` -> owner transfers to `successor`!
        let claim_dc = DomainControlRecordV1::sign_with_seal(
            child_dom,
            Some(freeze_id),
            3,
            1,
            Some(root_head3),
            DomainControlOp::ClaimTakeover {
                proof: TakeoverProof::new(grant_id),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
            &succ_dev,
        );
        let claim_id = claim_dc.control_id();
        let child_sec2 = PhaseSecret::from_bytes([s.wrapping_add(0x22); 32]);
        k_a.apply_domain_control(claim_dc.clone()).expect("claim a");
        k_a.register_phase_secret(child_dom, claim_id, child_sec2.clone())
            .expect("cs2 a");
        block_on(local_d.apply_domain_control(claim_dc.clone())).expect("claim d");
        block_on(local_d.register_phase_secret(child_dom, claim_id, child_sec2.clone()))
            .expect("cs2 d");
        all_dc.push(claim_dc);
        all_sec.push((child_dom, claim_id, child_sec2));

        assert_eq!(
            k_a.domains().get(&child_dom).expect("st").current_owner(),
            successor.user_id()
        );
        assert_eq!(k_a.domains().get(&child_dom).expect("st").owner_epoch(), 1);

        // Cold reboot Replica D and compare against shuffled Replica C!
        store = store.crash_and_recover();
        local_d = block_on(LocalNode::boot_from_store(
            root_dev.clone(),
            net_hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::new(store) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        ))
        .expect("reboot d");

        let mut shuf_uc = ucs.clone();
        let mut shuf_dc = all_dc.clone();
        rng.shuffle(&mut shuf_uc);
        rng.shuffle(&mut shuf_dc);
        let k_c = replay_kernel_to_fixpoint(&shuf_uc, &shuf_dc, &all_sec, &all_recs, true);

        assert_kernels_converged(
            "Child A vs C (shuffled)",
            seed,
            child_dom,
            &[oid],
            &k_a,
            &k_c,
        );
        assert_eq!(
            k_a.domains().get(&root_dom),
            k_c.domains().get(&root_dom),
            "Root DomainState diverged (seed={seed})"
        );
        assert_eq!(
            local_d.domain_state(root_dom).expect("rd"),
            k_a.domains().get(&root_dom).cloned(),
            "Root WAL reboot diverged (seed={seed})"
        );
        assert_eq!(
            local_d.domain_state(child_dom).expect("cd"),
            k_a.domains().get(&child_dom).cloned(),
            "Child WAL reboot diverged (seed={seed})"
        );
    }
}

#[test]
fn rejected_parent_and_retired_device_history_seal_never_paralyze_gc_or_diverge() {
    let owner = UserIdentity::from_seed([0xA1; 32]);
    let alice = UserIdentity::from_seed([0xA2; 32]);
    let outsider = UserIdentity::from_seed([0xA3; 32]);
    let owner_d = DeviceIdentity::from_seed(owner.user_id(), [0xB1; 32]);
    let alice_d = DeviceIdentity::from_seed(alice.user_id(), [0xB2; 32]);
    let outsider_d = DeviceIdentity::from_seed(outsider.user_id(), [0xB3; 32]);

    let uc_o = UserControlRecordV1::sign(
        &owner,
        0,
        UserControlOp::AuthorizeDevice {
            device: owner_d.device_id(),
            hpke_pubkey: owner_d.hpke_public_key(),
        },
    );
    let uc_a = UserControlRecordV1::sign(
        &alice,
        0,
        UserControlOp::AuthorizeDevice {
            device: alice_d.device_id(),
            hpke_pubkey: alice_d.hpke_public_key(),
        },
    );
    let uc_x = UserControlRecordV1::sign(
        &outsider,
        0,
        UserControlOp::AuthorizeDevice {
            device: outsider_d.device_id(),
            hpke_pubkey: outsider_d.hpke_public_key(),
        },
    );
    let uc_ret_a = UserControlRecordV1::sign(
        &alice,
        1,
        UserControlOp::RetireDevice {
            device: alice_d.device_id(),
        },
    );

    let dom_id = AccessDomainId::from_bytes([0xC1; 32]);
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
            initial_members: BTreeMap::from([(alice.user_id(), GrantableRole::Editor)]),
        },
        &owner_d,
    );
    let phase0 = dc_gen.control_id();
    let sec0 = PhaseSecret::from_bytes([0xD0; 32]);

    let mut k_a = Kernel::default();
    for uc in [&uc_o, &uc_a, &uc_x] {
        k_a.apply_user_control(uc.clone()).expect("uc");
    }
    k_a.apply_domain_control(dc_gen.clone()).expect("dc0");
    k_a.register_phase_secret(dom_id, phase0, sec0.clone())
        .expect("sec0");

    // 1. Outsider sending an Append targeting a nonexistent object MUST be rejected immediately
    //    and MUST NOT leave `has_pending_dependencies() == true` (GC paralysis DoS check).
    let fake_oid = ObjectId::from_bytes([0xEE; 32]);
    let (blob_x, _, _) = make_chunk_blob(dom_id, phase0, 1, false);
    let pt_x = RecordPlaintextV1::append(
        StorageEpoch(1),
        None,
        RecordPayloadV1::External(blob_x.clone()),
        BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_x)).expect("rx"),
    )
    .expect("ptx");
    let rec_x = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom_id,
            object: fake_oid,
            author: outsider_d.device_ref(),
            policy_phase: phase0,
            parents: BoundedCanonicalSet::singleton(RecordId::from_bytes([0xEF; 32])).expect("px"),
            write_grant: None,
        },
        &pt_x,
        &sec0,
        ObjectNonce::from_bytes([1; 24]),
        &outsider_d,
    )
    .expect("seal x");
    assert!(matches!(
        k_a.accept_record(rec_x, AdmissionOrigin::Remote),
        AcceptOutcome::DeterministicallyRejected(_)
    ));
    assert!(
        !k_a.has_pending_dependencies(),
        "outsider Append to nonexistent object must NEVER poison pending dependencies / paralyze GC"
    );

    // 2. Owner creates object -> Alice appends `rec_a` -> Owner appends child `rec_c(parent=rec_a)`.
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user_id(),
        creation_nonce: [0x55; 32],
        initial_content_root: None,
    };
    let oid = spec.derive_object_id(dom_id);
    let rec_g = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom_id,
            object: oid,
            author: owner_d.device_ref(),
            policy_phase: phase0,
            parents: BoundedCanonicalSet::empty(),
            write_grant: None,
        },
        &RecordPlaintextV1::genesis(StorageEpoch(1), spec, None, BoundedCanonicalSet::empty())
            .expect("ptg"),
        &sec0,
        ObjectNonce::from_bytes([2; 24]),
        &owner_d,
    )
    .expect("seal g");
    let (blob_a, _, _) = make_chunk_blob(dom_id, phase0, 2, false);
    let rec_a = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom_id,
            object: oid,
            author: alice_d.device_ref(),
            policy_phase: phase0,
            parents: BoundedCanonicalSet::singleton(rec_g.record_id()).expect("pg"),
            write_grant: None,
        },
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_a.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_a)).expect("ra"),
        )
        .expect("pta"),
        &sec0,
        ObjectNonce::from_bytes([3; 24]),
        &alice_d,
    )
    .expect("seal a");
    let (blob_c, _, _) = make_chunk_blob(dom_id, phase0, 3, false);
    let rec_c = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom_id,
            object: oid,
            author: owner_d.device_ref(),
            policy_phase: phase0,
            parents: BoundedCanonicalSet::singleton(rec_a.record_id()).expect("pa"),
            write_grant: None,
        },
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_c.clone()),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_c)).expect("rc"),
        )
        .expect("ptc"),
        &sec0,
        ObjectNonce::from_bytes([4; 24]),
        &owner_d,
    )
    .expect("seal c");

    // Replica A admits g, a, c BEFORE RetireDevice(alice_d), then seals all 3 in HistorySeal!
    assert!(matches!(
        k_a.accept_record(rec_g.clone(), AdmissionOrigin::Local),
        AcceptOutcome::Admitted { .. }
    ));
    assert!(matches!(
        k_a.accept_record(rec_a.clone(), AdmissionOrigin::Remote),
        AcceptOutcome::Admitted { .. }
    ));
    assert!(matches!(
        k_a.accept_record(rec_c.clone(), AdmissionOrigin::Local),
        AcceptOutcome::Admitted { .. }
    ));
    k_a.apply_user_control(uc_ret_a.clone()).expect("ret a");
    let seal = BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(vec![
        rec_g.record_id(),
        rec_a.record_id(),
        rec_c.record_id(),
    ])
    .expect("seal");
    let dc_rot = DomainControlRecordV1::sign_with_seal(
        dom_id,
        Some(phase0),
        1,
        0,
        None,
        DomainControlOp::RotatePhase,
        Some(HistorySealV1::Inline(seal)),
        &owner_d,
    );
    k_a.apply_domain_control(dc_rot.clone()).expect("rot a");

    // Replica B receives RetireDevice(alice_d) FIRST -> rejects rec_a & rec_c pre-seal ->
    // THEN receives dc_rot (HistorySeal) -> THEN receives rec_c BEFORE rec_a (reverse catchup)!
    let mut k_b = Kernel::default();
    for uc in [&uc_o, &uc_a, &uc_ret_a] {
        k_b.apply_user_control(uc.clone()).expect("uc b");
    }
    k_b.apply_domain_control(dc_gen).expect("dc0 b");
    k_b.register_phase_secret(dom_id, phase0, sec0)
        .expect("s0 b");
    assert!(matches!(
        k_b.accept_record(rec_g, AdmissionOrigin::Remote),
        AcceptOutcome::Admitted { .. }
    ));
    assert!(matches!(
        k_b.accept_record(rec_a.clone(), AdmissionOrigin::Remote),
        AcceptOutcome::DeterministicallyRejected(_)
    ));
    assert!(matches!(
        k_b.accept_record(rec_c.clone(), AdmissionOrigin::Remote),
        AcceptOutcome::DeterministicallyRejected(_)
    ));
    assert!(!k_b.has_pending_dependencies());

    // Now authoritative HistorySeal arrives on Replica B!
    k_b.apply_domain_control(dc_rot).expect("rot b");
    // Reverse order: rec_c arrives BEFORE rec_a -> MUST return PendingDependency (NOT ClosedPhase!),
    // then rec_a arrives -> rec_c re-offered -> BOTH admit and match Replica A!
    assert!(matches!(
        k_b.accept_record(rec_c.clone(), AdmissionOrigin::Remote),
        AcceptOutcome::PendingDependency { .. }
    ));
    assert!(matches!(
        k_b.accept_record(rec_a, AdmissionOrigin::Remote),
        AcceptOutcome::Admitted { .. }
    ));
    assert!(matches!(
        k_b.accept_record(rec_c, AdmissionOrigin::Remote),
        AcceptOutcome::Admitted { .. }
    ));
    assert!(!k_b.has_pending_dependencies());
    assert_eq!(
        k_a.object(dom_id, oid).expect("oa").tips(),
        k_b.object(dom_id, oid).expect("ob").tips()
    );
}
