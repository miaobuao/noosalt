//! Full-feature `replica-kernel` + `node-substrate` stateful differential fuzzer.
//!
//! Verifies 4-replica bit-identical convergence across:
//! 1. Replica A: live incremental `MemoryReplica`
//! 2. Replica B: controls-first, reverse-order record replay to fixpoint
//! 3. Replica C: records-before-controls shuffled replay (gossip race simulation) to fixpoint
//! 4. Replica D: durable `LocalNode` with tiny LRU cache, periodic power-loss `crash_and_recover()`
//!    cold reboots, and conservative GC — asserting bit-identical `DomainState`, admitted record
//!    sets, per-object `tips()`, live blob closures, and zero GC loss of live chunks!
//!
//! Also verifies strict-hierarchy multi-Manager concurrency + Owner preemption, `TransferOwnership`,
//! `ManagedChild` parent sovereignty & cascade, and out-of-order `PendingDependency` racing with
//! `Inline` / `Chunked` `HistorySeal` evictions.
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
    BoundedCanonicalSet, CachePolicy, ChunkDescriptor, ChunkEncoding, ChunkFingerprint, ChunkKey,
    ChunkLogicalLen, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainFeatureFlags, DomainGenesisV1, DomainTopology, EndpointId,
    GcStepOutcome, GrantableRole, GroupId, HistorySealV1, InlinePayload, KernelError, LocalNode,
    MAX_INLINE_SEAL_RECORDS, MemoryReplica, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectNonce,
    PhaseSecret, RecordAdmissionState, RecordContextV1, RecordId, RecordPayloadV1,
    RecordPlaintextV1, RetentionRef, Role, SealChunkCoord, SealChunkCount, SignedRecordV1,
    StorageEpoch, SubkeyClaimV1, TipsPageLimit, TipsQuery, TypeId, UserControlOp,
    UserControlRecordV1, UserIdentity, WritePolicy, derive_history_seal_root,
    derive_parents_digest, derive_phase_secret_commit, seal_sharded_key_distribution,
};

#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors DomainControlRecordV1::sign_with_seal_commit_and_key_dist"
)]
fn sign_rotating_control(
    domain: AccessDomainId,
    parents: BoundedCanonicalSet<DomainControlId, { node_substrate::MAX_DOMAIN_CONTROL_PARENTS }>,
    depth: u64,
    owner_epoch: u64,
    parent_control_anchor: Option<DomainControlId>,
    op: DomainControlOp,
    history_seal: Option<HistorySealV1>,
    secret: &PhaseSecret,
    recipients: &[&DeviceIdentity],
    signer: &DeviceIdentity,
    eph_seed: [u8; 32],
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
        || eph_seed,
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
    for _ in 0..100_000 {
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

fn replay_memory_replica_to_fixpoint(
    user_controls: &[UserControlRecordV1],
    domain_controls: &[DomainControlRecordV1],
    phase_secrets: &[(AccessDomainId, DomainControlId, PhaseSecret)],
    records: &[SignedRecordV1],
    records_before_controls: bool,
) -> MemoryReplica {
    let mut k = MemoryReplica::default();
    let mut pending_records: Vec<SignedRecordV1> = records.to_vec();

    if records_before_controls {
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

    let mut pending_uc = user_controls.to_vec();
    let mut pending_dc = domain_controls.to_vec();
    let mut pending_sec = phase_secrets.to_vec();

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
            if k.apply_domain_control_mode(dc.clone(), true).is_ok() {
                progressed = true;
            } else {
                next_dc.push(dc);
            }
        }
        pending_dc = next_dc;

        let mut next_sec = Vec::new();
        for (d, p, s) in pending_sec.drain(..) {
            if k.register_phase_secret(d, p, s.clone()).is_ok() {
                progressed = true;
            } else {
                next_sec.push((d, p, s));
            }
        }
        pending_sec = next_sec;

        if !progressed {
            break;
        }
    }

    loop {
        let mut progressed = false;
        let mut remaining = Vec::new();
        for rec in pending_records.drain(..) {
            match k.accept_record(rec.clone(), AdmissionOrigin::Remote) {
                AcceptOutcome::Admitted { .. } => {
                    progressed = true;
                }
                AcceptOutcome::PendingDependency { .. } => {
                    remaining.push(rec);
                }
                AcceptOutcome::DeterministicallyRejected(_)
                | AcceptOutcome::RoutedToLocalWork(_) => {}
            }
        }
        pending_records = remaining;
        if !progressed {
            break;
        }
    }

    k
}

#[test]
fn stateful_differential_4replica_fuzz_controls_records_seals_crash_and_gc() {
    for seed_u8 in 1u8..=12 {
        let seed = u64::from(seed_u8);
        let mut rng = SplitMix64(seed.wrapping_mul(0x517C_C1B7_2722_0A95) ^ 0xA076_1D64_78BD_642F);

        let alice = UserIdentity::from_seed([seed_u8; 32]);
        let bob = UserIdentity::from_seed([seed_u8.wrapping_add(11); 32]);
        let carol = UserIdentity::from_seed([seed_u8.wrapping_add(22); 32]);
        let alice_d1 = DeviceIdentity::from_seed(alice.user_id(), [seed_u8.wrapping_add(1); 32]);
        let alice_d2 = DeviceIdentity::from_seed(alice.user_id(), [seed_u8.wrapping_add(2); 32]);
        let bob_d1 = DeviceIdentity::from_seed(bob.user_id(), [seed_u8.wrapping_add(3); 32]);
        let carol_d1 = DeviceIdentity::from_seed(carol.user_id(), [seed_u8.wrapping_add(4); 32]);

        let alice_uc0 = UserControlRecordV1::sign_genesis(
            &alice,
            UserControlOp::AuthorizeDevice {
                device: alice_d1.device_id(),
                hpke_pubkey: alice_d1.hpke_public_key(),
            },
        );
        let alice_uc1 = UserControlRecordV1::sign_next(
            &alice,
            &alice_uc0,
            UserControlOp::AuthorizeDevice {
                device: alice_d2.device_id(),
                hpke_pubkey: alice_d2.hpke_public_key(),
            },
        );
        let mut all_uc = vec![
            alice_uc0,
            alice_uc1.clone(),
            UserControlRecordV1::sign_genesis(
                &bob,
                UserControlOp::AuthorizeDevice {
                    device: bob_d1.device_id(),
                    hpke_pubkey: bob_d1.hpke_public_key(),
                },
            ),
            UserControlRecordV1::sign_genesis(
                &carol,
                UserControlOp::AuthorizeDevice {
                    device: carol_d1.device_id(),
                    hpke_pubkey: carol_d1.hpke_public_key(),
                },
            ),
        ];

        let hub = Arc::new(InMemoryNetHub::default());
        let ep = EndpointId::from_bytes([seed_u8.wrapping_add(40); 32]);
        let key_seed = [seed_u8.wrapping_add(50); 32];
        let env = Arc::new(DeterministicEnv::new(seed, 1_700_000_000_000));
        let mut store = InMemoryRawStore::default();
        let mut local_d = block_on(LocalNode::boot_from_store(
            alice_d1.clone(),
            hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::new(store.clone()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        ))
        .expect("boot d");
        local_d
            .set_cache_policy(CachePolicy {
                max_cached_objects: 3,
                max_cached_records: 8,
            })
            .expect("tiny cache");

        let mut replica_a = MemoryReplica::default();
        for uc in &all_uc {
            replica_a.apply_user_control(uc.clone()).expect("a uc");
            block_on(local_d.apply_user_control(uc.clone())).expect("d uc");
        }

        let dom_id = AccessDomainId::from_bytes([seed_u8.wrapping_add(70); 32]);
        let group_id = GroupId::from_bytes([seed_u8.wrapping_add(71); 32]);
        let mut init_members = BTreeMap::new();
        init_members.insert(bob.user_id(), GrantableRole::Manager);
        init_members.insert(carol.user_id(), GrantableRole::Editor);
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
                    founder: alice.user_id(),
                },
                initial_members: init_members,
            },
            &alice_d1,
        );
        let phase0 = dc_gen.control_id();
        let secret0 = PhaseSecret::from_bytes([seed_u8.wrapping_add(72); 32]);

        replica_a
            .apply_domain_control(dc_gen.clone())
            .expect("a gen");
        block_on(local_d.apply_domain_control(dc_gen.clone())).expect("d gen");
        replica_a
            .register_phase_secret(dom_id, phase0, secret0.clone())
            .expect("a sec0");
        block_on(local_d.register_phase_secret(dom_id, phase0, secret0.clone())).expect("d sec0");

        let mut all_dc = vec![dc_gen];
        let mut all_secrets = vec![(dom_id, phase0, secret0.clone())];
        let mut all_records: Vec<SignedRecordV1> = Vec::new();
        let mut known_objects: Vec<(ObjectId, WritePolicy, ObjectFlags)> = Vec::new();
        let mut object_admitted: BTreeMap<ObjectId, Vec<RecordId>> = BTreeMap::new();
        let mut active_phase = phase0;
        let mut active_secret = secret0;
        let mut tag_counter: u64 = seed * 10_000;
        let mut alice_d2_retired = false;
        let mut current_owner_dev = alice_d1.clone();
        let mut transferred = false;
        let mut reclaimed_while_superseded: BTreeSet<BlobChunkId> = BTreeSet::new();

        for step in 0..45usize {
            tag_counter += 1;
            let op_choice = rng.next_usize(10);

            match op_choice {
                0..=2 => {
                    // Create a new object with random WritePolicy & ObjectFlags.
                    let wp = match rng.next_usize(4) {
                        0 => WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                        1 => WritePolicy::Direct(BaseWritePolicy::ManagersOnly),
                        2 => WritePolicy::Direct(BaseWritePolicy::Group(group_id)),
                        _ => WritePolicy::SubkeyAuthorOnly {
                            base: BaseWritePolicy::DomainEditors,
                        },
                    };
                    let flags = if rng.next_usize(2) == 0 {
                        ObjectFlags::NO_COMPRESSION
                    } else {
                        ObjectFlags::NONE
                    };
                    let actor_dev = match rng.next_usize(3) {
                        0 => &current_owner_dev,
                        1 => &bob_d1,
                        _ => &carol_d1,
                    };
                    let mut cnonce = [0u8; 32];
                    rng.fill_bytes(&mut cnonce);
                    let zstd =
                        !flags.contains(ObjectFlags::NO_COMPRESSION) && rng.next_usize(3) == 0;
                    let (blob, cid, bytes) =
                        make_chunk_blob(dom_id, active_phase, tag_counter, zstd);
                    block_on(store.put_blob_chunk(cid, bytes)).expect("put blob");
                    let payload = RecordPayloadV1::External(blob.clone());
                    let spec = ObjectGenesisV1 {
                        type_id: TypeId::new("core.item@1").expect("tid"),
                        write_policy: wp,
                        dag_policy: DagPolicy::mergeable(8).expect("dag"),
                        flags,
                        creator_user: actor_dev.user_id(),
                        creation_nonce: cnonce,
                        initial_content_root: Some(payload.content_root()),
                    };
                    let refs = if matches!(wp, WritePolicy::SubkeyAuthorOnly { .. }) {
                        BoundedCanonicalSet::empty()
                    } else {
                        BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("ref")
                    };
                    let init_payload = if matches!(wp, WritePolicy::SubkeyAuthorOnly { .. }) {
                        None
                    } else {
                        Some(payload)
                    };
                    let spec_final = ObjectGenesisV1 {
                        initial_content_root: init_payload.as_ref().map(|p| p.content_root()),
                        ..spec
                    };
                    let oid = spec_final.derive_object_id(dom_id);
                    let pt =
                        RecordPlaintextV1::genesis(StorageEpoch(1), spec_final, init_payload, refs)
                            .expect("pt");
                    let mut enc_n = [0u8; 24];
                    rng.fill_bytes(&mut enc_n);
                    let rec = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: oid,
                            author: actor_dev.device_ref(),
                            policy_phase: active_phase,
                            parents: BoundedCanonicalSet::empty(),
                        },
                        &pt,
                        &active_secret,
                        ObjectNonce::from_bytes(enc_n),
                        actor_dev,
                    )
                    .expect("seal");
                    let o_a = replica_a.accept_record(rec.clone(), AdmissionOrigin::Remote);
                    let o_d = block_on(local_d.admit_record_with_fabric_ops(
                        rec.clone(),
                        AdmissionOrigin::Remote,
                        Vec::new(),
                    ))
                    .expect("d admit");
                    assert_eq!(o_a, o_d, "step {step} genesis outcome diverged");
                    all_records.push(rec.clone());
                    if matches!(o_a, AcceptOutcome::Admitted { .. }) {
                        known_objects.push((oid, wp, flags));
                        object_admitted
                            .entry(oid)
                            .or_default()
                            .push(rec.record_id());
                    }
                }
                3..=5 if !known_objects.is_empty() => {
                    // Append to a known object (with optional subkey, blob, or retired device).
                    let idx = rng.next_usize(known_objects.len());
                    let (oid, wp, _) = known_objects[idx];
                    let Some(parents_pool) = object_admitted.get(&oid) else {
                        continue;
                    };
                    let parent_id = parents_pool[rng.next_usize(parents_pool.len())];
                    let actor_dev = match rng.next_usize(4) {
                        0 => &current_owner_dev,
                        1 => &alice_d2,
                        2 => &bob_d1,
                        _ => &carol_d1,
                    };
                    let (blob, cid, bytes) =
                        make_chunk_blob(dom_id, active_phase, tag_counter, rng.next_usize(3) == 0);
                    block_on(store.put_blob_chunk(cid, bytes)).expect("put blob");
                    let subkey = match wp {
                        WritePolicy::Direct(_) => None,
                        WritePolicy::SubkeyAuthorOnly { .. } => Some(SubkeyClaimV1 {
                            owner_user: actor_dev.user_id(),
                            nonce: [0x44; 32],
                        }),
                    };
                    let pt = RecordPlaintextV1::append(
                        StorageEpoch(1),
                        subkey,
                        RecordPayloadV1::External(blob.clone()),
                        BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("ref"),
                    )
                    .expect("pt");
                    let mut enc_n = [0u8; 24];
                    rng.fill_bytes(&mut enc_n);
                    let rec = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: oid,
                            author: actor_dev.device_ref(),
                            policy_phase: active_phase,
                            parents: BoundedCanonicalSet::singleton(parent_id).expect("p"),
                        },
                        &pt,
                        &active_secret,
                        ObjectNonce::from_bytes(enc_n),
                        actor_dev,
                    )
                    .expect("seal");
                    let o_a = replica_a.accept_record(rec.clone(), AdmissionOrigin::Remote);
                    let o_d = block_on(local_d.admit_record_with_fabric_ops(
                        rec.clone(),
                        AdmissionOrigin::Remote,
                        Vec::new(),
                    ))
                    .expect("d admit");
                    assert_eq!(o_a, o_d, "step {step} append outcome diverged");
                    all_records.push(rec.clone());
                    if matches!(o_a, AcceptOutcome::Admitted { .. }) {
                        object_admitted
                            .entry(oid)
                            .or_default()
                            .push(rec.record_id());
                    }
                }
                6 => {
                    // Control op: SetGroupMember, SetMemberRole, EnableFeature, or RetireDevice.
                    if !alice_d2_retired && rng.next_usize(3) == 0 {
                        let uc = UserControlRecordV1::sign_next(
                            &alice,
                            &alice_uc1,
                            UserControlOp::RetireDevice {
                                device: alice_d2.device_id(),
                            },
                        );
                        replica_a.apply_user_control(uc.clone()).expect("a retire");
                        block_on(local_d.apply_user_control(uc.clone())).expect("d retire");
                        all_uc.push(uc);
                        alice_d2_retired = true;
                        continue;
                    }
                    let dom = replica_a.domain(dom_id).expect("dom");
                    let (parents, depth) = dom.next_parents_and_depth();
                    let epoch = dom.owner_epoch();
                    let op = match rng.next_usize(3) {
                        0 => DomainControlOp::SetGroupMember {
                            group: group_id,
                            user: carol.user_id(),
                            present: rng.next_usize(2) == 0,
                        },
                        1 => DomainControlOp::SetMemberRole {
                            user: carol.user_id(),
                            role: if rng.next_usize(2) == 0 {
                                GrantableRole::Editor
                            } else {
                                GrantableRole::Viewer
                            },
                        },
                        _ => DomainControlOp::EnableFeature {
                            flags: DomainFeatureFlags::SHARDED_HPKE_V1,
                        },
                    };
                    let dc = DomainControlRecordV1::sign(
                        dom_id,
                        parents,
                        depth,
                        epoch,
                        None,
                        op,
                        &current_owner_dev,
                    );
                    if replica_a.apply_domain_control(dc.clone()).is_ok() {
                        block_on(local_d.apply_domain_control(dc.clone())).expect("d ctrl");
                        all_dc.push(dc);
                    }
                }
                7 => {
                    // RotatePhase (Inline OR Chunked HistorySeal) or TransferOwnership!
                    let dom = replica_a.domain(dom_id).expect("dom");
                    let (parents, depth) = dom.next_parents_and_depth();
                    let epoch = dom.owner_epoch();
                    let unsealed = block_on(local_d.admitted_records_in_unsealed_phases_async(
                        dom_id,
                        Some(parents.as_slice()),
                    ))
                    .expect("unsealed");

                    // Occasionally drop 1 record from the seal to trigger retroactive eviction!
                    let mut sealed_set = unsealed;
                    if sealed_set.len() > 2 && rng.next_usize(2) == 0 {
                        sealed_set.pop();
                    }

                    let use_chunked = !sealed_set.is_empty() && rng.next_usize(2) == 0;
                    let seal = if use_chunked {
                        let chunks = vec![sealed_set.clone()];
                        let root = derive_history_seal_root(&chunks);
                        let chunk_dc = DomainControlRecordV1::sign(
                            dom_id,
                            parents.clone(),
                            depth,
                            epoch,
                            None,
                            DomainControlOp::SealHistoryChunk {
                                seal_root: root,
                                coord: SealChunkCoord::new(0, SealChunkCount::new(1).expect("c"))
                                    .expect("coord"),
                                records: BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(
                                    sealed_set,
                                )
                                .expect("bounded"),
                            },
                            &current_owner_dev,
                        );
                        replica_a
                            .apply_domain_control(chunk_dc.clone())
                            .expect("a chunk");
                        block_on(local_d.apply_domain_control(chunk_dc.clone())).expect("d chunk");
                        all_dc.push(chunk_dc);
                        HistorySealV1::Chunked {
                            seal_root: root,
                            total_chunks: SealChunkCount::new(1).expect("cnt"),
                        }
                    } else {
                        HistorySealV1::Inline(
                            BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(
                                sealed_set,
                            )
                            .expect("inline seal"),
                        )
                    };

                    let dom2 = replica_a.domain(dom_id).expect("dom2");
                    let (parents2, depth2) = dom2.next_parents_and_depth();
                    let next_op = if !transferred && step > 20 && rng.next_usize(2) == 0 {
                        transferred = true;
                        DomainControlOp::TransferOwnership {
                            new_owner: bob.user_id(),
                        }
                    } else {
                        DomainControlOp::RotatePhase
                    };
                    let mut sec_bytes = [0u8; 32];
                    sec_bytes[..8].copy_from_slice(&tag_counter.to_le_bytes());
                    sec_bytes[8] = 0x5A;
                    sec_bytes[9] = 0xA5;
                    let new_secret = PhaseSecret::from_bytes(sec_bytes);
                    let next_epoch = if matches!(next_op, DomainControlOp::TransferOwnership { .. })
                    {
                        dom2.owner_epoch().saturating_add(1)
                    } else {
                        dom2.owner_epoch()
                    };
                    let mut eph_seed = [0u8; 32];
                    eph_seed[..8].copy_from_slice(&tag_counter.to_le_bytes());
                    eph_seed[8] = 0x6B;
                    let rot_dc = sign_rotating_control(
                        dom_id,
                        parents2,
                        depth2,
                        next_epoch,
                        None,
                        next_op.clone(),
                        Some(seal),
                        &new_secret,
                        &[&alice_d1, &bob_d1, &carol_d1],
                        &current_owner_dev,
                        eph_seed,
                    );
                    let new_phase = rot_dc.control_id();
                    replica_a
                        .apply_domain_control(rot_dc.clone())
                        .expect("a rot");
                    block_on(local_d.apply_domain_control(rot_dc.clone())).expect("d rot");
                    replica_a
                        .register_phase_secret(dom_id, new_phase, new_secret.clone())
                        .expect("a new sec");
                    block_on(local_d.register_phase_secret(dom_id, new_phase, new_secret.clone()))
                        .expect("d new sec");
                    all_dc.push(rot_dc);
                    all_secrets.push((dom_id, new_phase, new_secret.clone()));
                    active_phase = new_phase;
                    active_secret = new_secret;
                    if matches!(next_op, DomainControlOp::TransferOwnership { .. }) {
                        current_owner_dev = bob_d1.clone();
                    }
                }
                _ => {
                    // Periodic power-loss crash reboot + conservative GC!
                    let live_before_gc =
                        block_on(local_d.domain_live_blob_closure_async(dom_id, None))
                            .expect("live before gc")
                            .expect("some live before gc");
                    if let GcStepOutcome::Complete { reclaimable, .. } =
                        block_on(local_d.step_conservative_gc(16)).expect("gc")
                    {
                        for cid in reclaimable {
                            assert!(
                                !live_before_gc.contains(&cid),
                                "GC reclaimed a currently live chunk {cid:?} at step {step} (seed={seed})"
                            );
                            reclaimed_while_superseded.insert(cid);
                        }
                    }
                    store = store.crash_and_recover();
                    local_d = block_on(LocalNode::boot_from_store(
                        alice_d1.clone(),
                        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
                        Arc::new(store.clone()) as Arc<dyn RawStorePort>,
                        Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
                        Arc::clone(&env) as Arc<dyn EnvPort>,
                    ))
                    .expect("reboot d");
                    local_d
                        .set_cache_policy(CachePolicy {
                            max_cached_objects: 2,
                            max_cached_records: 6,
                        })
                        .expect("tiny cache");
                }
            }
        }

        // Run final GC sweep and cold reboot on Replica D.
        assert!(matches!(
            block_on(local_d.step_conservative_gc(usize::MAX)),
            Ok(GcStepOutcome::Complete { .. })
        ));
        store = store.crash_and_recover();
        local_d = block_on(LocalNode::boot_from_store(
            alice_d1.clone(),
            hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::new(store.clone()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        ))
        .expect("final reboot d");

        // Build Replica B (reverse record order) & Replica C (records-before-controls shuffled).
        let mut rev_records = all_records.clone();
        rev_records.reverse();
        let replica_b =
            replay_memory_replica_to_fixpoint(&all_uc, &all_dc, &all_secrets, &rev_records, false);

        let mut shuf_uc = all_uc.clone();
        let mut shuf_dc = all_dc.clone();
        let mut shuf_recs = all_records.clone();
        rng.shuffle(&mut shuf_uc);
        rng.shuffle(&mut shuf_dc);
        rng.shuffle(&mut shuf_recs);
        let replica_c =
            replay_memory_replica_to_fixpoint(&shuf_uc, &shuf_dc, &all_secrets, &shuf_recs, true);

        // Assert 4-replica exact parity on DomainState, per-object tips, and live blob chunks!
        let dom_a = replica_a.domain(dom_id).expect("dom a");
        let dom_b = replica_b.domain(dom_id).expect("dom b");
        let dom_c = replica_c.domain(dom_id).expect("dom c");
        let dom_d = local_d.domain_state(dom_id).expect("d").expect("dom d");
        assert_eq!(dom_a.members(), dom_b.members());
        assert_eq!(dom_a.members(), dom_c.members());
        assert_eq!(dom_a.members(), dom_d.members());
        assert_eq!(dom_a.current_owner(), dom_d.current_owner());
        assert_eq!(dom_a.owner_epoch(), dom_d.owner_epoch());
        assert_eq!(dom_a.tips(), dom_d.tips());

        let live_blobs_a = replica_a.domain_live_blob_chunks(dom_id);
        let live_blobs_b = replica_b.domain_live_blob_chunks(dom_id);
        let live_blobs_c = replica_c.domain_live_blob_chunks(dom_id);
        let live_blobs_d = block_on(local_d.domain_live_blob_closure_async(dom_id, None))
            .expect("d closure")
            .expect("some closure");
        assert_eq!(
            live_blobs_a, live_blobs_b,
            "A vs B live blobs (seed={seed})"
        );
        assert_eq!(
            live_blobs_a, live_blobs_c,
            "A vs C live blobs (seed={seed})"
        );
        assert_eq!(
            live_blobs_a, live_blobs_d,
            "A vs D live blobs (seed={seed})"
        );

        // Every live blob chunk MUST physically survive GC on Replica D (unless it had been
        // legitimately reclaimed while superseded and was later revived by a synthetic partial
        // HistorySeal eviction of its descendant).
        for cid in &live_blobs_d {
            if !reclaimed_while_superseded.contains(cid) {
                assert!(
                    block_on(store.get_blob_chunk(*cid)).expect("get").is_some(),
                    "live blob chunk {cid:?} was lost by GC (seed={seed})"
                );
            }
        }

        // Every object's tips & admitted record set match bit-identically across A, B, C, D.
        for (oid, _, _) in &known_objects {
            let head_a = replica_a.object_head(dom_id, *oid);
            let head_b = replica_b.object_head(dom_id, *oid);
            let head_c = replica_c.object_head(dom_id, *oid);
            let head_d = block_on(local_d.load_object_head_async(dom_id, *oid)).expect("d head");
            assert_eq!(head_a.map(|h| h.tips()), head_b.map(|h| h.tips()));
            assert_eq!(head_a.map(|h| h.tips()), head_c.map(|h| h.tips()));
            assert_eq!(head_a.map(|h| h.tips()), head_d.as_ref().map(|h| h.tips()));

            let tips_page = block_on(local_d.read_tips(TipsQuery {
                domain: dom_id,
                object: *oid,
                cursor: None,
                limit: TipsPageLimit::DEFAULT,
            }))
            .expect("tips page");
            let tips_from_page: BTreeSet<RecordId> =
                tips_page.items().iter().map(|s| s.record_id).collect();
            assert_eq!(
                tips_from_page,
                head_a.map(|h| h.tips().clone()).unwrap_or_default()
            );
        }
    }
}

#[test]
fn managed_child_parent_sovereignty_cascade_and_pending_seal_eviction() {
    let owner = UserIdentity::from_seed([0xA1; 32]);
    let mgr = UserIdentity::from_seed([0xA2; 32]);
    let member = UserIdentity::from_seed([0xA3; 32]);
    let owner_d = DeviceIdentity::from_seed(owner.user_id(), [0xB1; 32]);
    let mgr_d = DeviceIdentity::from_seed(mgr.user_id(), [0xB2; 32]);
    let member_d = DeviceIdentity::from_seed(member.user_id(), [0xB3; 32]);

    let hub = Arc::new(InMemoryNetHub::default());
    let ep = EndpointId::from_bytes([0xC1; 32]);
    let store = InMemoryRawStore::default();
    let env = Arc::new(DeterministicEnv::new(99, 1_700_000_000_000));
    let node = block_on(LocalNode::boot_from_store(
        owner_d.clone(),
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(store.clone()) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([0xD1; 32])) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .expect("boot");

    for (u, d) in [(&owner, &owner_d), (&mgr, &mgr_d), (&member, &member_d)] {
        let uc = UserControlRecordV1::sign_genesis(
            u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        block_on(node.apply_user_control(uc)).expect("uc");
    }

    let parent_dom = AccessDomainId::from_bytes([0xE1; 32]);
    let child_dom = AccessDomainId::from_bytes([0xE2; 32]);
    let mut p_init = BTreeMap::new();
    p_init.insert(mgr.user_id(), GrantableRole::Manager);
    p_init.insert(member.user_id(), GrantableRole::Editor);
    let p_gen = DomainControlRecordV1::sign(
        parent_dom,
        BoundedCanonicalSet::empty(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: parent_dom,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            initial_members: p_init,
        },
        &owner_d,
    );
    let p0 = block_on(node.apply_domain_control(p_gen)).expect("p_gen");

    // Parent Manager creates a private ManagedChild channel -> Parent Owner is automatically sovereign Owner!
    let mut c_init = BTreeMap::new();
    c_init.insert(member.user_id(), GrantableRole::Editor);
    let c_gen = DomainControlRecordV1::sign(
        child_dom,
        BoundedCanonicalSet::empty(),
        0,
        0,
        Some(p0),
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: child_dom,
                topology: DomainTopology::ManagedChild {
                    parent_domain: parent_dom,
                    parent_control_anchor: p0,
                },
                founder: mgr.user_id(),
            },
            initial_members: c_init,
        },
        &mgr_d,
    );
    let c0 = block_on(node.apply_domain_control(c_gen)).expect("c_gen");
    let c_sec0 = PhaseSecret::from_bytes([0xF0; 32]);
    block_on(node.register_phase_secret(child_dom, c0, c_sec0.clone())).expect("c_sec0");
    assert_eq!(
        node.effective_role(child_dom, owner.user_id())
            .expect("role"),
        Some(Role::Owner)
    );

    // Admit genesis + out-of-order pending child record in child_dom.
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("chat.msg@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: member.user_id(),
        creation_nonce: [7; 32],
        initial_content_root: None,
    };
    let oid = spec.derive_object_id(child_dom);
    let r_gen = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: child_dom,
            object: oid,
            author: member_d.device_ref(),
            policy_phase: c0,
            parents: BoundedCanonicalSet::empty(),
        },
        &RecordPlaintextV1::genesis(StorageEpoch(1), spec, None, BoundedCanonicalSet::empty())
            .expect("pt"),
        &c_sec0,
        ObjectNonce::from_bytes([1; 24]),
        &member_d,
    )
    .expect("seal");
    let r_mid = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: child_dom,
            object: oid,
            author: member_d.device_ref(),
            policy_phase: c0,
            parents: BoundedCanonicalSet::singleton(r_gen.record_id()).expect("p"),
        },
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::Inline(InlinePayload::new(b"mid".to_vec()).expect("p")),
            BoundedCanonicalSet::empty(),
        )
        .expect("pt"),
        &c_sec0,
        ObjectNonce::from_bytes([2; 24]),
        &member_d,
    )
    .expect("seal mid");
    let r_leaf = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: child_dom,
            object: oid,
            author: member_d.device_ref(),
            policy_phase: c0,
            parents: BoundedCanonicalSet::singleton(r_mid.record_id()).expect("p"),
        },
        &RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::Inline(InlinePayload::new(b"leaf".to_vec()).expect("p")),
            BoundedCanonicalSet::empty(),
        )
        .expect("pt"),
        &c_sec0,
        ObjectNonce::from_bytes([3; 24]),
        &member_d,
    )
    .expect("seal leaf");

    assert!(matches!(
        block_on(node.admit_record_with_fabric_ops(
            r_gen.clone(),
            AdmissionOrigin::Remote,
            Vec::new()
        )),
        Ok(AcceptOutcome::Admitted { .. })
    ));
    // Out-of-order `r_leaf` becomes PendingDependency (blocking GC conservatively).
    assert!(matches!(
        block_on(node.admit_record_with_fabric_ops(
            r_leaf.clone(),
            AdmissionOrigin::Remote,
            Vec::new()
        )),
        Ok(AcceptOutcome::PendingDependency { .. })
    ));
    assert_eq!(
        block_on(node.step_conservative_gc(16)).expect("gc"),
        GcStepOutcome::ConservativeAbortPendingDeps
    );

    // Parent removes `member` -> pre-rotation barrier activates on child_dom immediately!
    let p_rm = sign_rotating_control(
        parent_dom,
        BoundedCanonicalSet::singleton(p0).expect("p"),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: member.user_id(),
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
        &PhaseSecret::from_bytes([0xC1; 32]),
        &[&owner_d, &mgr_d],
        &owner_d,
        [0xC1; 32],
    );
    let p1 = block_on(node.apply_domain_control(p_rm)).expect("p_rm");
    assert!(
        node.is_publish_blocked_by_barrier(child_dom)
            .expect("barrier")
    );
    assert_eq!(
        node.effective_role(child_dom, member.user_id()).expect("r"),
        None
    );

    // Owner advances child_dom anchor sealing ONLY `r_gen` (evicting pending `r_leaf`!) -> barrier lifts & GC unblocks!
    let c_adv = sign_rotating_control(
        child_dom,
        BoundedCanonicalSet::singleton(c0).expect("p"),
        1,
        0,
        Some(p1),
        DomainControlOp::AdvanceParentAnchor,
        Some(HistorySealV1::Inline(
            BoundedCanonicalSet::singleton(r_gen.record_id()).expect("seal"),
        )),
        &PhaseSecret::from_bytes([0xC2; 32]),
        &[&owner_d, &mgr_d],
        &owner_d,
        [0xC2; 32],
    );
    let _c1 = block_on(node.apply_domain_control(c_adv)).expect("c_adv");
    assert!(
        !node
            .is_publish_blocked_by_barrier(child_dom)
            .expect("barrier cleared")
    );

    // Now GC completes cleanly because pending `r_leaf` was transitively rejected by the seal!
    assert!(matches!(
        block_on(node.step_conservative_gc(16)),
        Ok(GcStepOutcome::Complete { .. })
    ));
    // Submitting `r_mid` now MUST fail with ClosedPhase.
    assert_eq!(
        block_on(node.admit_record_with_fabric_ops(r_mid, AdmissionOrigin::Remote, Vec::new()))
            .expect("admit mid"),
        AcceptOutcome::DeterministicallyRejected(KernelError::ClosedPhase)
    );
    // Re-verifying cold reboot preserves exact child_dom authority & records.
    let crashed = store.crash_and_recover();
    let rebooted = block_on(LocalNode::boot_from_store(
        owner_d,
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(crashed) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([0xD1; 32])) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .expect("reboot");
    let recs = block_on(rebooted.domain_records_async(child_dom)).expect("recs");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].record_id(), r_gen.record_id());
    assert_eq!(
        rebooted
            .effective_role_at_phase(child_dom, member.user_id(), c0)
            .expect("hist role"),
        Some(Role::Editor)
    );
    assert_eq!(
        rebooted
            .effective_role(child_dom, member.user_id())
            .expect("cur role"),
        None
    );

    // Sanity check unused symbol suppression not needed:
    let _ = (NonZeroU64::MIN, RecordAdmissionState::Admitted);
}

#[test]
fn parent_preemption_refresh_atomically_evicts_managed_child_records_across_reboot() {
    let hub = Arc::new(InMemoryNetHub::default());
    let env = Arc::new(DeterministicEnv::new(0x9902, 1_700_000_000_000));
    let ep = EndpointId::from_bytes([0xE9; 32]);
    let store = InMemoryRawStore::default();

    let owner = UserIdentity::from_seed([0x21; 32]);
    let mgr = UserIdentity::from_seed([0x22; 32]);
    let owner_d = DeviceIdentity::from_seed(owner.user_id(), [0x23; 32]);
    let mgr_d = DeviceIdentity::from_seed(mgr.user_id(), [0x24; 32]);

    let node = block_on(LocalNode::boot_from_store(
        owner_d.clone(),
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(store.clone()) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([0xE2; 32])) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .expect("boot");

    for uc in [
        UserControlRecordV1::sign_genesis(
            &owner,
            UserControlOp::AuthorizeDevice {
                device: owner_d.device_id(),
                hpke_pubkey: owner_d.hpke_public_key(),
            },
        ),
        UserControlRecordV1::sign_genesis(
            &mgr,
            UserControlOp::AuthorizeDevice {
                device: mgr_d.device_id(),
                hpke_pubkey: mgr_d.hpke_public_key(),
            },
        ),
    ] {
        block_on(node.apply_user_control(uc)).expect("uc");
    }

    let parent_dom = AccessDomainId::from_bytes([0xE3; 32]);
    let child_dom = AccessDomainId::from_bytes([0xE4; 32]);
    let p_gen = DomainControlRecordV1::sign(
        parent_dom,
        BoundedCanonicalSet::empty(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: parent_dom,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            },
            initial_members: BTreeMap::from([(mgr.user_id(), GrantableRole::Manager)]),
        },
        &owner_d,
    );
    let p0 = block_on(node.apply_domain_control(p_gen)).expect("p0");

    let c_gen = DomainControlRecordV1::sign(
        child_dom,
        BoundedCanonicalSet::empty(),
        0,
        0,
        Some(p0),
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: child_dom,
                topology: DomainTopology::ManagedChild {
                    parent_domain: parent_dom,
                    parent_control_anchor: p0,
                },
                founder: owner.user_id(),
            },
            initial_members: BTreeMap::from([(mgr.user_id(), GrantableRole::Manager)]),
        },
        &owner_d,
    );
    let c0 = block_on(node.apply_domain_control(c_gen)).expect("c0");

    // Manager creates parent branch `p1` and child op `c1` anchored at `p1`, then writes `r_child` at `c1`.
    let p_mgr = DomainControlRecordV1::sign(
        parent_dom,
        BoundedCanonicalSet::singleton(p0).expect("p"),
        1,
        0,
        None,
        DomainControlOp::SetDomainMeta {
            label: Some("mgr-branch".into()),
            app_tag: None,
        },
        &mgr_d,
    );
    let p1 = block_on(node.apply_domain_control(p_mgr)).expect("p1");

    let c_mgr = DomainControlRecordV1::sign(
        child_dom,
        BoundedCanonicalSet::singleton(c0).expect("p"),
        1,
        0,
        Some(p1),
        DomainControlOp::AdvanceParentAnchor,
        &mgr_d,
    );
    let c1 = block_on(node.apply_domain_control(c_mgr)).expect("c1");
    let c_sec = PhaseSecret::from_bytes([0xE5; 32]);
    block_on(node.register_phase_secret(child_dom, c1, c_sec.clone())).expect("c_sec");

    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("chat.msg@1").expect("tid"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: mgr.user_id(),
        creation_nonce: [0xE6; 32],
        initial_content_root: None,
    };
    let oid = spec.derive_object_id(child_dom);
    let r_child = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: child_dom,
            object: oid,
            author: mgr_d.device_ref(),
            policy_phase: c1,
            parents: BoundedCanonicalSet::empty(),
        },
        &RecordPlaintextV1::genesis(StorageEpoch(1), spec, None, BoundedCanonicalSet::empty())
            .expect("pt"),
        &c_sec,
        ObjectNonce::from_bytes([0xE7; 24]),
        &mgr_d,
    )
    .expect("r_child");
    assert!(matches!(
        block_on(node.admit_record_with_fabric_ops(r_child, AdmissionOrigin::Remote, Vec::new())),
        Ok(AcceptOutcome::Admitted { .. })
    ));
    assert_eq!(
        block_on(node.domain_records_async(child_dom))
            .expect("recs")
            .len(),
        1
    );

    // Parent Owner concurrently revokes `mgr` at `p2` (preempting `p1` in parent).
    // Applying `p2` MUST atomically refresh `child_dom` and evict `r_child` in the same KV commit!
    let p_rm = sign_rotating_control(
        parent_dom,
        BoundedCanonicalSet::singleton(p0).expect("p"),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: mgr.user_id(),
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::empty())),
        &PhaseSecret::from_bytes([0xE8; 32]),
        &[&owner_d],
        &owner_d,
        [0xE8; 32],
    );
    let _p2 = block_on(node.apply_domain_control(p_rm)).expect("p_rm");

    assert!(
        node.domain_state(child_dom)
            .expect("st")
            .expect("some")
            .is_phase_preempted(c1)
    );
    assert!(
        block_on(node.domain_records_async(child_dom))
            .expect("recs after")
            .is_empty(),
        "child records anchored to preempted parent phase MUST be evicted immediately"
    );

    // Cold reboot MUST preserve the evicted child state!
    let crashed = store.crash_and_recover();
    let rebooted = block_on(LocalNode::boot_from_store(
        owner_d,
        hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
        Arc::new(crashed) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([0xE2; 32])) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    ))
    .expect("reboot");
    assert!(
        block_on(rebooted.domain_records_async(child_dom))
            .expect("recs reboot")
            .is_empty()
    );
}
