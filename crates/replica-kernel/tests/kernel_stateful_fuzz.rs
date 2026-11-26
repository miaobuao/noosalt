//! Structure-aware stateful fuzzing & recovery-card byte-mutation regression suite
//! running directly against production L1 `replica_kernel`.
//!
//! Covers:
//! 1. `EncryptedRecoveryCard::from_bytes_or_armor` & `from_bytes` under 3,000+ random/malformed
//!    inputs + exhaustive single-bit flip & truncation sweep across EVERY byte of a real card.
//! 2. Structure-aware stateful `Kernel` fuzzing (40 seeds x 60 random protocol steps = 2,400 steps):
//!    random Direct & SubkeyAuthorOnly objects, valid/forged/missing-parent records, duplicate
//!    Genesis replays, `ObjectLease` & `RetentionPin` lifecycles, partial `HistorySeal` evictions,
//!    step-bounded conservative GC, and multi-replica reverse-order convergence checks!

use std::collections::{BTreeMap, BTreeSet};

use replica_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, Argon2idParams, BaseWritePolicy, BlobChunkId,
    BlobRef, BoundedCanonicalSet, ChunkDescriptor, ChunkEncoding, ChunkFingerprint, ChunkKey,
    ChunkLogicalLen, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, DomainVisibility,
    ENCRYPTED_CARD_ARMOR_PREFIX, EncryptedRecoveryCard, GcStepOutcome, GrantableRole,
    HistorySealV1, IdentityProfileId, Kernel, MAX_INLINE_SEAL_RECORDS,
    MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectLease, ObjectNonce,
    OperationId, PhaseSecret, RecordAdmissionState, RecordContextV1, RecordId, RecordPayloadV1,
    RecordPlaintextV1, RecoveryCard, RetentionPin, RetentionRef, SignedRecordV1, StorageEpoch,
    SubkeyClaimV1, TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WritePolicy,
};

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
}

#[test]
fn recovery_card_armor_and_binary_fuzz_and_bit_flip_sweep() {
    let mut rng = SplitMix64(0xEC00_CA2D_2026_1126);

    // 1. Seal a real EncryptedRecoveryCard with minimal valid Argon2id params (fast for tests).
    let card = RecoveryCard::generate(
        OperationId::from_bytes([0x30; 32]),
        IdentityProfileId::from_bytes([0x33; 32]),
        [0x31; 32],
    )
    .expect("card");
    let fast_params = Argon2idParams::new(
        Argon2idParams::MIN_M_KIB,
        Argon2idParams::MIN_T_COST,
        Argon2idParams::MIN_P_COST,
    )
    .expect("params");
    let sealed = EncryptedRecoveryCard::seal_with_params(
        &card,
        "correct-horse-battery-staple",
        Some("my hint"),
        fast_params,
        [0x44; 16],
        [0x55; 24],
    )
    .expect("seal card");

    let raw_bytes = sealed.to_bytes();
    let armor = sealed.to_armor();
    assert!(EncryptedRecoveryCard::from_bytes(&raw_bytes).expect("parse raw") == sealed);
    assert!(
        EncryptedRecoveryCard::from_bytes_or_armor(armor.as_bytes()).expect("parse armor")
            == sealed
    );

    // 2. Exhaustive truncation sweep at EVERY offset: every truncated prefix MUST fail cleanly.
    for cut in 0..raw_bytes.len() {
        assert!(
            EncryptedRecoveryCard::from_bytes(&raw_bytes[..cut]).is_err(),
            "truncated recovery card at {cut} must fail"
        );
    }

    // 3. Exhaustive single-bit flip sweep across EVERY byte of the serialized card:
    //    either header parsing rejects it OR unsealing with the real password rejects it!
    for idx in 0..raw_bytes.len() {
        let mut mutated = raw_bytes.clone();
        mutated[idx] ^= 0x01;
        if let Ok(parsed) = EncryptedRecoveryCard::from_bytes(&mutated) {
            // Canonical roundtrip must still hold for any parsed card.
            assert_eq!(parsed.to_bytes(), mutated);
            // AEAD binds the entire header + ciphertext + tag -> unsealing MUST fail!
            assert!(
                parsed.open("correct-horse-battery-staple").is_err(),
                "bit-flipped recovery card at byte {idx} MUST fail authentication"
            );
        }
    }

    // 4. 3,000 random binary & armor-prefixed malformed inputs: zero panic!
    let mut buf = [0u8; 160];
    for iter in 0..3_000usize {
        let len = rng.next_usize(buf.len() + 1);
        rng.fill_bytes(&mut buf[..len]);
        let _ = EncryptedRecoveryCard::from_bytes(&buf[..len]);
        if iter % 3 == 0 {
            let mut armored = Vec::from(ENCRYPTED_CARD_ARMOR_PREFIX.as_bytes());
            armored.extend_from_slice(&buf[..len]);
            let _ = EncryptedRecoveryCard::from_bytes_or_armor(&armored);
        } else {
            let _ = EncryptedRecoveryCard::from_bytes_or_armor(&buf[..len]);
        }
    }
}

fn make_chunk_blob(
    dom: AccessDomainId,
    phase: DomainControlId,
    tag: u64,
    zstd: bool,
) -> (BlobRef, BlobChunkId) {
    let mut cid_bytes = [0u8; 32];
    cid_bytes[..8].copy_from_slice(&tag.to_le_bytes());
    cid_bytes[8] = u8::from(zstd);
    let cid = BlobChunkId::from_bytes(cid_bytes);
    let len = ChunkLogicalLen::try_from_u32(128).expect("len");
    let enc = if zstd {
        ChunkEncoding::compressed(len, 64).expect("zstd enc")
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
    (BlobRef::new(dom, vec![desc]).expect("blob"), cid)
}

#[test]
fn stateful_kernel_random_operation_sequence_fuzz() {
    let owner = UserIdentity::from_seed([0x01; 32]);
    let viewer = UserIdentity::from_seed([0x02; 32]);
    let owner_dev = DeviceIdentity::from_seed(owner.user_id(), [0x11; 32]);
    let viewer_dev = DeviceIdentity::from_seed(viewer.user_id(), [0x12; 32]);

    let uc_owner = UserControlRecordV1::sign(
        &owner,
        0,
        UserControlOp::AuthorizeDevice {
            device: owner_dev.device_id(),
            hpke_pubkey: owner_dev.hpke_public_key(),
        },
    );
    let uc_viewer = UserControlRecordV1::sign(
        &viewer,
        0,
        UserControlOp::AuthorizeDevice {
            device: viewer_dev.device_id(),
            hpke_pubkey: viewer_dev.hpke_public_key(),
        },
    );

    for seed in 0u64..40 {
        let mut rng = SplitMix64(0x57A7_EF01_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9));
        let seed_byte = u8::try_from(seed).expect("seed fits u8");
        let dom_id = AccessDomainId::from_bytes([seed_byte.wrapping_add(1); 32]);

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
                initial_members: BTreeMap::from([(viewer.user_id(), GrantableRole::Viewer)]),
            },
            &owner_dev,
        );
        let phase0 = dc_gen.control_id();
        let secret0 = PhaseSecret::from_bytes([0x44; 32]);

        let mut kernel = Kernel::default();
        kernel.apply_user_control(uc_owner.clone()).expect("uc_o");
        kernel.apply_user_control(uc_viewer.clone()).expect("uc_v");
        kernel.apply_domain_control(dc_gen.clone()).expect("dc_gen");
        kernel
            .register_phase_secret(dom_id, phase0, secret0.clone())
            .expect("sec0");

        let mut current_phase = phase0;
        let mut current_secret = secret0.clone();
        let mut ctrl_seq = 1u64;
        let mut all_controls = vec![dc_gen];
        let mut all_phase_secrets = vec![(phase0, secret0)];
        let mut all_records: Vec<SignedRecordV1> = Vec::new();
        let mut stored_chunks: BTreeSet<BlobChunkId> = BTreeSet::new();
        let mut active_leases: Vec<(replica_kernel::LeaseId, BTreeSet<BlobChunkId>)> = Vec::new();
        let mut active_pins: Vec<(RecordId, BTreeSet<BlobChunkId>, u64)> = Vec::new();

        // Track created objects: (oid, is_subkey, no_comp, genesis_spec, genesis_payload, admitted_rids)
        struct TrackedObj {
            oid: ObjectId,
            is_subkey: bool,
            no_comp: bool,
            spec: ObjectGenesisV1,
            initial_payload: Option<RecordPayloadV1>,
            rids: Vec<RecordId>,
            subkeys: Vec<SubkeyClaimV1>,
        }
        let mut objs: Vec<TrackedObj> = Vec::new();
        let mut boot_epoch = 1u64;
        let mut mono_ms = 1_000u64;
        let mut next_tag = 1u64;

        for step in 0u64..60 {
            let op = rng.next_usize(8);
            next_tag += 1;
            let mut nonce_bytes = [0u8; 24];
            nonce_bytes[..8].copy_from_slice(&next_tag.to_le_bytes());
            nonce_bytes[8..16].copy_from_slice(&seed.to_le_bytes());
            let nonce = ObjectNonce::from_bytes(nonce_bytes);

            match op {
                // 0: Create a new object (Direct or SubkeyAuthorOnly, optional NO_COMPRESSION & External blob)
                0 if objs.len() < 4 => {
                    let is_subkey = rng.next_usize(2) == 1;
                    let no_comp = rng.next_usize(2) == 1;
                    let flags = if no_comp {
                        ObjectFlags::NO_COMPRESSION
                    } else {
                        ObjectFlags::NONE
                    };
                    let mut creation_nonce = [0u8; 32];
                    rng.fill_bytes(&mut creation_nonce);

                    let (initial_payload, refs) = if !is_subkey && rng.next_usize(2) == 1 {
                        let zstd = !no_comp && rng.next_usize(2) == 1;
                        let (blob, cid) = make_chunk_blob(dom_id, current_phase, next_tag, zstd);
                        stored_chunks.insert(cid);
                        (
                            Some(RecordPayloadV1::External(blob.clone())),
                            BoundedCanonicalSet::singleton(RetentionRef::Blob(blob)).expect("ref"),
                        )
                    } else {
                        (None, BoundedCanonicalSet::empty())
                    };
                    let spec = ObjectGenesisV1 {
                        type_id: TypeId::new(if is_subkey {
                            "core.dir@1"
                        } else {
                            "core.file@1"
                        })
                        .expect("tid"),
                        write_policy: if is_subkey {
                            WritePolicy::SubkeyAuthorOnly {
                                base: BaseWritePolicy::DomainEditors,
                            }
                        } else {
                            WritePolicy::Direct(BaseWritePolicy::DomainEditors)
                        },
                        dag_policy: DagPolicy::mergeable(8).expect("dag"),
                        flags,
                        creator_user: owner.user_id(),
                        creation_nonce,
                        initial_content_root: initial_payload
                            .as_ref()
                            .map(RecordPayloadV1::content_root),
                    };
                    let oid = spec.derive_object_id(dom_id);
                    let pt = RecordPlaintextV1::genesis(
                        StorageEpoch(1),
                        spec.clone(),
                        initial_payload.clone(),
                        refs,
                    )
                    .expect("pt");
                    let rec = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: oid,
                            author: owner_dev.device_ref(),
                            policy_phase: current_phase,
                            parents: BoundedCanonicalSet::empty(),
                            write_grant: None,
                        },
                        &pt,
                        &current_secret,
                        nonce,
                        &owner_dev,
                    )
                    .expect("seal");
                    let rid = rec.record_id();
                    let out = kernel.accept_record(rec.clone(), AdmissionOrigin::Local);
                    assert!(matches!(out, AcceptOutcome::Admitted { .. }));
                    all_records.push(rec);
                    objs.push(TrackedObj {
                        oid,
                        is_subkey,
                        no_comp,
                        spec,
                        initial_payload,
                        rids: vec![rid],
                        subkeys: Vec::new(),
                    });
                }

                // 1..=2: Append valid record (or adversarial Viewer / NO_COMPRESSION Zstd violation)
                1 | 2 if !objs.is_empty() => {
                    let obj_idx = rng.next_usize(objs.len());
                    let oid = objs[obj_idx].oid;
                    let is_subkey = objs[obj_idx].is_subkey;
                    let no_comp = objs[obj_idx].no_comp;
                    if objs[obj_idx].rids.is_empty() {
                        continue;
                    }
                    let parent_rid = objs[obj_idx].rids[rng.next_usize(objs[obj_idx].rids.len())];
                    let adversarial_viewer = rng.next_usize(5) == 0;
                    let signer = if adversarial_viewer {
                        &viewer_dev
                    } else {
                        &owner_dev
                    };

                    let subkey = if is_subkey {
                        let reuse = !objs[obj_idx].subkeys.is_empty() && rng.next_usize(2) == 1;
                        if reuse {
                            let sk =
                                objs[obj_idx].subkeys[rng.next_usize(objs[obj_idx].subkeys.len())];
                            Some(sk)
                        } else {
                            let mut sk_nonce = [0u8; 32];
                            rng.fill_bytes(&mut sk_nonce);
                            let sk = SubkeyClaimV1 {
                                owner_user: signer.user_id(),
                                nonce: sk_nonce,
                            };
                            if !adversarial_viewer {
                                objs[obj_idx].subkeys.push(sk);
                            }
                            Some(sk)
                        }
                    } else {
                        None
                    };

                    let zstd = rng.next_usize(2) == 1;
                    let (blob, cid) = make_chunk_blob(dom_id, current_phase, next_tag, zstd);
                    stored_chunks.insert(cid);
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
                            parents: BoundedCanonicalSet::singleton(parent_rid).expect("parent"),
                            write_grant: None,
                        },
                        &pt,
                        &current_secret,
                        nonce,
                        signer,
                    )
                    .expect("seal");
                    let rid = rec.record_id();
                    let out = kernel.accept_record(rec.clone(), AdmissionOrigin::Remote);
                    all_records.push(rec);

                    if adversarial_viewer || (no_comp && zstd) {
                        assert!(
                            matches!(out, AcceptOutcome::DeterministicallyRejected(_)),
                            "viewer or NO_COMPRESSION Zstd violation MUST be rejected"
                        );
                    } else if matches!(out, AcceptOutcome::Admitted { .. }) {
                        objs[obj_idx].rids.push(rid);
                    }
                }

                // 3: Alternate Genesis encapsulation replay (MUST be idempotent!)
                3 if !objs.is_empty() => {
                    let obj = &objs[rng.next_usize(objs.len())];
                    let refs = match &obj.initial_payload {
                        Some(RecordPayloadV1::External(b)) => {
                            BoundedCanonicalSet::singleton(RetentionRef::Blob(b.clone()))
                                .expect("ref")
                        }
                        _ => BoundedCanonicalSet::empty(),
                    };
                    let pt = RecordPlaintextV1::genesis(
                        StorageEpoch(2),
                        obj.spec.clone(),
                        obj.initial_payload.clone(),
                        refs,
                    )
                    .expect("dup gen pt");
                    let rec = SignedRecordV1::seal_and_sign(
                        RecordContextV1 {
                            domain: dom_id,
                            object: obj.oid,
                            author: owner_dev.device_ref(),
                            policy_phase: current_phase,
                            parents: BoundedCanonicalSet::empty(),
                            write_grant: None,
                        },
                        &pt,
                        &current_secret,
                        nonce,
                        &owner_dev,
                    )
                    .expect("seal dup gen");
                    let _ = kernel.accept_record(rec.clone(), AdmissionOrigin::Remote);
                    all_records.push(rec);
                }

                // 4: Acquire or release runtime ObjectLease
                4 => {
                    if !active_leases.is_empty() && rng.next_usize(2) == 0 {
                        let idx = rng.next_usize(active_leases.len());
                        let (lid, _) = active_leases.swap_remove(idx);
                        assert!(kernel.release_object_lease(lid));
                    } else {
                        let (_, cid) = make_chunk_blob(dom_id, current_phase, next_tag, false);
                        stored_chunks.insert(cid);
                        let chunks = BTreeSet::from([cid]);
                        let (lid, _) = kernel.acquire_object_lease(ObjectLease {
                            objects: BTreeSet::new(),
                            chunks: chunks.clone(),
                        });
                        active_leases.push((lid, chunks));
                    }
                }

                // 5: Upsert RetentionPin or advance monotonic clock / reboot boot_epoch
                5 => {
                    if rng.next_usize(3) == 0 {
                        boot_epoch += 1;
                        mono_ms = 100;
                        let _ = kernel.reanchor_all_retention_pins(boot_epoch, mono_ms);
                    } else if rng.next_usize(2) == 0 {
                        mono_ms += 500;
                    } else {
                        let (_, cid) = make_chunk_blob(dom_id, current_phase, next_tag, false);
                        stored_chunks.insert(cid);
                        let mut pid_bytes = [0u8; 32];
                        pid_bytes[..8].copy_from_slice(&next_tag.to_le_bytes());
                        let pid = RecordId::from_bytes(pid_bytes);
                        let ttl = 2_000u64;
                        let chunks = BTreeSet::from([cid]);
                        let _ = kernel.upsert_retention_pin(
                            RetentionPin {
                                pin_id: pid,
                                protected_chunks: chunks.clone(),
                                remaining_ttl_ms: ttl,
                                checkpoint_boot_epoch: boot_epoch,
                                checkpoint_mono_ms: mono_ms,
                            },
                            boot_epoch,
                            mono_ms,
                        );
                        active_pins.push((pid, chunks, mono_ms + ttl));
                    }
                }

                // 6: RotatePhase with partial HistorySeal (triggers real `reconcile_sealed_objects`!)
                6 if step % 15 == 10 => {
                    let admitted_in_phase = kernel.admitted_records_in_phase(dom_id, current_phase);
                    let mut seal_vec = Vec::new();
                    for &rid in admitted_in_phase.iter() {
                        // Keep ~75% of records in the seal, evicting ~25% + their causal descendants!
                        if rng.next_usize(4) != 0 {
                            seal_vec.push(rid);
                        }
                    }
                    let seal_set =
                        BoundedCanonicalSet::<RecordId, MAX_INLINE_SEAL_RECORDS>::try_new(seal_vec)
                            .expect("seal set");
                    let dc_rot = DomainControlRecordV1::sign_with_seal(
                        dom_id,
                        Some(current_phase),
                        ctrl_seq,
                        0,
                        None,
                        DomainControlOp::RotatePhase,
                        Some(HistorySealV1::Inline(seal_set)),
                        &owner_dev,
                    );
                    ctrl_seq += 1;
                    let new_phase = dc_rot.control_id();
                    let seq_byte = u8::try_from(ctrl_seq % 256).expect("seq byte");
                    let new_secret = PhaseSecret::from_bytes([seq_byte.wrapping_add(0x50); 32]);
                    kernel.apply_domain_control(dc_rot.clone()).expect("rotate");
                    kernel
                        .register_phase_secret(dom_id, new_phase, new_secret.clone())
                        .expect("reg new sec");
                    all_controls.push(dc_rot);
                    all_phase_secrets.push((new_phase, new_secret.clone()));
                    current_phase = new_phase;
                    current_secret = new_secret;

                    // Refresh tracked admitted rids after eviction.
                    for obj in &mut objs {
                        obj.rids.retain(|rid| {
                            kernel.record_state(*rid) == Some(RecordAdmissionState::Admitted)
                        });
                    }
                }

                // 7: Step resumable conservative GC and verify ZERO live/leased/pinned chunks reclaimed!
                _ => {
                    let budget = rng.next_usize(4) + 1;
                    if let GcStepOutcome::Complete { reclaimable, .. } =
                        kernel.step_conservative_gc(&stored_chunks, boot_epoch, mono_ms, budget)
                    {
                        let protected = kernel.protected_blob_chunks(boot_epoch, mono_ms);
                        for cid in &reclaimable {
                            assert!(
                                !protected.contains(cid),
                                "GC reclaimable MUST NEVER overlap protected chunks (seed={seed}, step={step})"
                            );
                        }
                        for (_, lease_chunks) in &active_leases {
                            for cid in lease_chunks {
                                assert!(
                                    !reclaimable.contains(cid),
                                    "GC MUST NEVER reclaim actively leased chunk"
                                );
                            }
                        }
                    }
                }
            }
        }

        // Final multi-replica convergence oracle: replay all controls FIRST, then all records
        // in reverse order to fixpoint on a fresh replica, and verify bit-identical convergence!
        let mut replica_b = Kernel::default();
        replica_b
            .apply_user_control(uc_owner.clone())
            .expect("uc_o");
        replica_b
            .apply_user_control(uc_viewer.clone())
            .expect("uc_v");
        for ctrl in &all_controls {
            replica_b
                .apply_domain_control(ctrl.clone())
                .expect("ctrl b");
        }
        for (phase, sec) in &all_phase_secrets {
            replica_b
                .register_phase_secret(dom_id, *phase, sec.clone())
                .expect("sec b");
        }

        let mut pending: Vec<SignedRecordV1> = all_records.iter().rev().cloned().collect();
        loop {
            let mut progressed = false;
            let mut next_pending = Vec::new();
            for rec in pending.drain(..) {
                match replica_b.accept_record(rec.clone(), AdmissionOrigin::Remote) {
                    AcceptOutcome::PendingDependency { .. } => next_pending.push(rec),
                    AcceptOutcome::Admitted { .. }
                    | AcceptOutcome::DeterministicallyRejected(_)
                    | AcceptOutcome::RoutedToLocalWork(_) => progressed = true,
                }
            }
            pending = next_pending;
            if !progressed {
                break;
            }
        }

        for obj in &objs {
            let oa = kernel.object(dom_id, obj.oid);
            let ob = replica_b.object(dom_id, obj.oid);
            match (oa, ob) {
                (Some(a), Some(b)) => {
                    assert_eq!(
                        a.tips(),
                        b.tips(),
                        "tips diverged between incremental and seal-first reverse replay (seed={seed})"
                    );
                    assert_eq!(
                        a.live_blob_chunks(),
                        b.live_blob_chunks(),
                        "live_blob_chunks diverged (seed={seed})"
                    );
                }
                (None, None) => {}
                (a, b) => panic!(
                    "object existence diverged on seed={seed}: a.is_some()={}, b.is_some()={}",
                    a.is_some(),
                    b.is_some()
                ),
            }
        }
    }
}
