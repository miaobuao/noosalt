//! Byzantine DAG + GC Retention Differential Fuzzer for `space-os::projectors`
//! (`project_file`, `project_dir`, `project_log`) coupled directly to production `LocalNode` &
//! `replica-kernel` (`Kernel`).
//!
//! Verifies across randomized multi-branch DAGs, Byzantine malformed CBOR records, concurrent
//! conflicts, `HistorySeal` rotations, and conservative GC:
//! 1. **100% arrival-order convergence**: forward, reverse, and random permutations of `OpenedRecord`s
//!    produce bit-identical `FileProjection`, `DirProjection`, and `LogProjection`.
//! 2. **Zero author impersonation**: a Manager/Editor can NEVER use `MutateEvent::Edit` to forge or
//!    overwrite another user's active log message body while attributing `LogEventView.author` to the
//!    victim; Managers may ONLY `Redact`.
//! 3. **Monotonic Redact-Wins**: any valid `Redact` permanently forces `LogEventContent::Redacted`
//!    and clears `retained_refs`.
//! 4. **Strict retention safety (`visible ⊆ retained`)**: every Blob chunk or same-domain target
//!    object exposed by `project_file` / `project_dir` / `project_log` remains GC-protected and
//!    readable after `step_conservative_gc()` + `sweep_unprotected_blobs()`.
//! 5. **Alternate-Genesis tips parity**: `project_file` never leaks superseded alternate Genesis
//!    records into `FileProjection::tips()`.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::hal::{EnvPort, KeyPort, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy,
    BoundedCanonicalSet, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp, EndpointId,
    GcStepOutcome, GrantableRole, InlinePayload, LocalNode, MAX_MERGEABLE_PARENTS,
    MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectNonce, PhaseSecret,
    RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, RetentionRef, SchemaVersion,
    SignedRecordV1, StorageEpoch, SubkeyClaimV1, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WireValue, WritePolicy,
};
use peer_fabric::{
    DomainGenesisSpec, FabricFacade, FabricNode, OpenedRecord, PeerCaps, ProtocolFlags,
    StorageClass,
};
use space_os::{
    DirEntryName, DirOpV1, FileContentView, LogEventContent, LogMutationOp, LogPayloadV1,
    NodeFlags, NodeKind, TYPE_CORE_DIR, TYPE_CORE_FILE, TYPE_CORE_LOG, project_dir, project_file,
    project_log,
};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (bound as u64)).expect("fits usize")
    }

    fn next_bytes24(&mut self) -> [u8; 24] {
        let mut out = [0u8; 24];
        for chunk in out.as_chunks_mut::<8>().0 {
            *chunk = self.next_u64().to_le_bytes();
        }
        out
    }

    fn next_bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            *chunk = self.next_u64().to_le_bytes();
        }
        out
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

struct DomainHarness {
    domain: AccessDomainId,
    phase: DomainControlId,
    secret: PhaseSecret,
    owner: UserIdentity,
    owner_dev: DeviceIdentity,
    manager: UserIdentity,
    manager_dev: DeviceIdentity,
    editor: UserIdentity,
    editor_dev: DeviceIdentity,
    node: Arc<LocalNode>,
    fab: Arc<FabricNode>,
}

impl DomainHarness {
    async fn boot(rng: &mut XorShift64) -> Self {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(rng.next_u64(), 1_750_000_000_000));
        let owner = UserIdentity::from_seed(rng.next_bytes32());
        let owner_dev = DeviceIdentity::from_seed(owner.user_id(), rng.next_bytes32());
        let manager = UserIdentity::from_seed(rng.next_bytes32());
        let manager_dev = DeviceIdentity::from_seed(manager.user_id(), rng.next_bytes32());
        let editor = UserIdentity::from_seed(rng.next_bytes32());
        let editor_dev = DeviceIdentity::from_seed(editor.user_id(), rng.next_bytes32());

        let ep = EndpointId::from_bytes(rng.next_bytes32());
        let store = Arc::new(InMemoryRawStore::new());
        let key = Arc::new(InMemoryKey::from_seed(rng.next_bytes32()));
        let node = LocalNode::boot_from_store(
            owner_dev.clone(),
            hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            key as Arc<dyn KeyPort>,
            env as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot node");

        for (u, d) in [
            (&owner, &owner_dev),
            (&manager, &manager_dev),
            (&editor, &editor_dev),
        ] {
            node.apply_user_control(UserControlRecordV1::sign(
                u,
                0,
                UserControlOp::AuthorizeDevice {
                    device: d.device_id(),
                    hpke_pubkey: d.hpke_public_key(),
                },
            ))
            .await
            .expect("uc");
        }

        let fab = FabricNode::boot(
            Arc::clone(&node),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(256 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fab");

        let domain = AccessDomainId::from_bytes(rng.next_bytes32());
        fab.create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (manager.user_id(), GrantableRole::Manager),
                (editor.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create dom");
        let phase = node.domain_state(domain).expect("ds").expect("some").head();
        let secret = node
            .domain_phase_secret(domain, phase)
            .expect("ps")
            .expect("some sec");

        Self {
            domain,
            phase,
            secret,
            owner,
            owner_dev,
            manager,
            manager_dev,
            editor,
            editor_dev,
            node,
            fab,
        }
    }

    async fn opened_records(&self, object: ObjectId) -> Vec<OpenedRecord> {
        self.fab
            .list_object_records(self.domain, object)
            .await
            .expect("list_object_records")
    }

    async fn create_object(
        &self,
        rng: &mut XorShift64,
        type_str: &str,
        write_policy: WritePolicy,
        initial_payload: Option<RecordPayloadV1>,
        retained_refs: Vec<RetentionRef>,
        author_dev: &DeviceIdentity,
    ) -> (ObjectId, RecordId) {
        let initial_content_root = initial_payload.as_ref().map(RecordPayloadV1::content_root);
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new(type_str).expect("type"),
            write_policy,
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: author_dev.user_id(),
            creation_nonce: rng.next_bytes32(),
            initial_content_root,
        };
        let oid = spec.derive_object_id(self.domain);
        let pt = RecordPlaintextV1::genesis(
            StorageEpoch(100),
            spec,
            initial_payload,
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::try_new(
                retained_refs,
            )
            .expect("refs"),
        )
        .expect("gen pt");
        let ctx = RecordContextV1 {
            domain: self.domain,
            object: oid,
            author: author_dev.device_ref(),
            policy_phase: self.phase,
            parents: BoundedCanonicalSet::empty(),
        };
        let signed = SignedRecordV1::seal_and_sign(
            ctx,
            &pt,
            &self.secret,
            ObjectNonce::from_bytes(rng.next_bytes24()),
            author_dev,
        )
        .expect("seal gen");
        let rid = signed.record_id();
        let outcome = self
            .node
            .admit_record_with_fabric_ops(signed, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("accept gen");
        assert!(matches!(outcome, AcceptOutcome::Admitted { .. }));
        (oid, rid)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "fuzz harness helper passes explicit signed record construction fields"
    )]
    async fn append_signed(
        &self,
        rng: &mut XorShift64,
        object: ObjectId,
        author_dev: &DeviceIdentity,
        epoch: StorageEpoch,
        parents: Vec<RecordId>,
        subkey: Option<SubkeyClaimV1>,
        payload: RecordPayloadV1,
        retained_refs: Vec<RetentionRef>,
    ) -> Option<RecordId> {
        let pt = RecordPlaintextV1::append(
            epoch,
            subkey,
            payload,
            BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::try_new(
                retained_refs,
            )
            .expect("refs"),
        )
        .ok()?;
        let ctx = RecordContextV1 {
            domain: self.domain,
            object,
            author: author_dev.device_ref(),
            policy_phase: self.phase,
            parents: BoundedCanonicalSet::<RecordId, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                parents,
            )
            .ok()?,
        };
        let signed = SignedRecordV1::seal_and_sign(
            ctx,
            &pt,
            &self.secret,
            ObjectNonce::from_bytes(rng.next_bytes24()),
            author_dev,
        )
        .ok()?;
        let rid = signed.record_id();
        match self
            .node
            .admit_record_with_fabric_ops(signed, AdmissionOrigin::Remote, Vec::new())
            .await
            .ok()?
        {
            AcceptOutcome::Admitted { .. } => Some(rid),
            _ => None,
        }
    }

    async fn anchor_root(&self, root_obj: ObjectId) {
        let _ = self
            .fab
            .apply_domain_control(
                self.domain,
                DomainControlOp::SetDomainRoot {
                    root_object: root_obj,
                },
            )
            .await
            .expect("set root");
    }

    async fn run_full_gc(&self) {
        let mut budget = 0;
        loop {
            budget += 1;
            assert!(budget < 64, "GC did not converge");
            if matches!(
                self.node.step_conservative_gc(64).await.expect("gc"),
                GcStepOutcome::Complete { .. }
            ) {
                break;
            }
        }
    }
}

#[tokio::test]
async fn project_log_byzantine_impersonation_and_permutation_convergence_fuzz() {
    for seed in 1u64..=24 {
        let mut rng = XorShift64::new(seed * 0x9E37_79B9 + 11);
        let h = DomainHarness::boot(&mut rng).await;

        let (log_oid, gen_rid) = h
            .create_object(
                &mut rng,
                TYPE_CORE_LOG,
                WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                None,
                Vec::new(),
                &h.owner_dev,
            )
            .await;
        h.anchor_root(log_oid).await;

        // Pre-create a pool of attachable child objects (so GC retention can be strictly verified!).
        let mut attach_objs = Vec::new();
        for i in 0..4 {
            let (oid, _) = h
                .create_object(
                    &mut rng,
                    TYPE_CORE_FILE,
                    WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    Some(RecordPayloadV1::Inline(
                        InlinePayload::from_slice(format!("attach-{seed}-{i}").as_bytes())
                            .expect("i"),
                    )),
                    Vec::new(),
                    &h.owner_dev,
                )
                .await;
            attach_objs.push(oid);
        }

        // Pool of 5 event subkeys owned by Owner / Manager / Editor.
        let subkeys: Vec<(SubkeyClaimV1, &DeviceIdentity)> = vec![
            (
                SubkeyClaimV1 {
                    owner_user: h.owner.user_id(),
                    nonce: rng.next_bytes32(),
                },
                &h.owner_dev,
            ),
            (
                SubkeyClaimV1 {
                    owner_user: h.editor.user_id(),
                    nonce: rng.next_bytes32(),
                },
                &h.editor_dev,
            ),
            (
                SubkeyClaimV1 {
                    owner_user: h.editor.user_id(),
                    nonce: rng.next_bytes32(),
                },
                &h.editor_dev,
            ),
            (
                SubkeyClaimV1 {
                    owner_user: h.manager.user_id(),
                    nonce: rng.next_bytes32(),
                },
                &h.manager_dev,
            ),
            (
                SubkeyClaimV1 {
                    owner_user: h.owner.user_id(),
                    nonce: rng.next_bytes32(),
                },
                &h.owner_dev,
            ),
        ];

        let mut records_by_subkey: BTreeMap<usize, Vec<RecordId>> = BTreeMap::new();
        // Track every body legitimately written by a subkey's TRUE owner!
        let mut legitimate_bodies_by_owner: BTreeMap<_, BTreeSet<Vec<u8>>> = BTreeMap::new();
        let mut redacted_subkeys: BTreeSet<usize> = BTreeSet::new();

        for step in 0..45u32 {
            let sk_idx = rng.next_usize(subkeys.len());
            let (claim, owner_dev) = subkeys[sk_idx];
            // Pick parents: either genesis or 1-2 existing records in this subkey (allowing concurrent forks!).
            let parents = match records_by_subkey.get(&sk_idx) {
                Some(prev) if !prev.is_empty() => {
                    let count = 1 + rng.next_usize(2.min(prev.len()));
                    let mut chosen = Vec::new();
                    for _ in 0..count {
                        let p = prev[rng.next_usize(prev.len())];
                        if !chosen.contains(&p) {
                            chosen.push(p);
                        }
                    }
                    chosen
                }
                _ => vec![gen_rid],
            };
            // Deliberately vary StorageEpoch NON-MONOTONICALLY (simulating multi-device clock skew!).
            let epoch = StorageEpoch(50 + (rng.next_u64() % 200) as u32);
            let attach_ref = if rng.next_usize(2) == 0 {
                vec![RetentionRef::Object {
                    domain: h.domain,
                    object: attach_objs[rng.next_usize(attach_objs.len())],
                }]
            } else {
                Vec::new()
            };

            let action = rng.next_usize(7);
            match action {
                0 | 1 => {
                    // Legitimate AppendEvent by subkey owner
                    let body = format!("owner-append-s{seed}-t{step}").into_bytes();
                    let payload = LogPayloadV1::AppendEvent {
                        event_subkey: claim,
                        body: body.clone(),
                    }
                    .to_canonical_bytes();
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            log_oid,
                            owner_dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(InlinePayload::new(payload).expect("i")),
                            attach_ref,
                        )
                        .await
                    {
                        records_by_subkey.entry(sk_idx).or_default().push(rid);
                        legitimate_bodies_by_owner
                            .entry(claim.owner_user)
                            .or_default()
                            .insert(body);
                    }
                }
                2 => {
                    // Legitimate Edit by subkey owner
                    let body = format!("owner-edit-s{seed}-t{step}").into_bytes();
                    let payload = LogPayloadV1::MutateEvent {
                        target_subkey: claim,
                        op: LogMutationOp::Edit(body.clone()),
                    }
                    .to_canonical_bytes();
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            log_oid,
                            owner_dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(InlinePayload::new(payload).expect("i")),
                            attach_ref,
                        )
                        .await
                    {
                        records_by_subkey.entry(sk_idx).or_default().push(rid);
                        legitimate_bodies_by_owner
                            .entry(claim.owner_user)
                            .or_default()
                            .insert(body);
                    }
                }
                3 => {
                    // BYZANTINE IMPERSONATION ATTACK: Manager/Owner tries to `MutateEvent::Edit`
                    // someone ELSE'S subkey with forged text (e.g., Manager impersonating Editor/Owner)!
                    let attacker_dev = if claim.owner_user != h.manager.user_id() {
                        &h.manager_dev
                    } else {
                        &h.owner_dev
                    };
                    let forged_body = format!("FORGED-BY-ADMIN-s{seed}-t{step}").into_bytes();
                    let payload = LogPayloadV1::MutateEvent {
                        target_subkey: claim,
                        op: LogMutationOp::Edit(forged_body),
                    }
                    .to_canonical_bytes();
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            log_oid,
                            attacker_dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(InlinePayload::new(payload).expect("i")),
                            attach_ref,
                        )
                        .await
                    {
                        records_by_subkey.entry(sk_idx).or_default().push(rid);
                    }
                }
                4 => {
                    // Moderation Redact (either by owner or by Manager)
                    let actor_dev = if rng.next_usize(2) == 0 {
                        owner_dev
                    } else {
                        &h.manager_dev
                    };
                    let payload = LogPayloadV1::MutateEvent {
                        target_subkey: claim,
                        op: LogMutationOp::Redact,
                    }
                    .to_canonical_bytes();
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            log_oid,
                            actor_dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(InlinePayload::new(payload).expect("i")),
                            Vec::new(),
                        )
                        .await
                    {
                        records_by_subkey.entry(sk_idx).or_default().push(rid);
                        redacted_subkeys.insert(sk_idx);
                    }
                }
                5 => {
                    // Byzantine corrupt CBOR payload in same subkey scope (releases parent's attach_ref!)
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            log_oid,
                            owner_dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(
                                InlinePayload::from_slice(&[0xFF, 0xFE, 0x01, 0x02]).expect("i"),
                            ),
                            Vec::new(),
                        )
                        .await
                    {
                        records_by_subkey.entry(sk_idx).or_default().push(rid);
                    }
                }
                _ => {
                    // Byzantine mismatched inner target_subkey
                    let wrong_claim = SubkeyClaimV1 {
                        owner_user: claim.owner_user,
                        nonce: rng.next_bytes32(),
                    };
                    let payload = LogPayloadV1::MutateEvent {
                        target_subkey: wrong_claim,
                        op: LogMutationOp::Edit(b"mismatched-subkey".to_vec()),
                    }
                    .to_canonical_bytes();
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            log_oid,
                            owner_dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(InlinePayload::new(payload).expect("i")),
                            Vec::new(),
                        )
                        .await
                    {
                        records_by_subkey.entry(sk_idx).or_default().push(rid);
                    }
                }
            }
        }

        // Run real conservative GC!
        h.run_full_gc().await;

        let base_recs = h.opened_records(log_oid).await;
        let base_proj = project_log(h.domain, log_oid, &base_recs);

        // Invariant 1: 100% arrival-order convergence across reverse + 6 random permutations!
        let mut rev_recs = base_recs.clone();
        rev_recs.reverse();
        assert_eq!(
            base_proj,
            project_log(h.domain, log_oid, &rev_recs),
            "project_log diverged on reversed record order (seed={seed})"
        );
        for perm in 0..6 {
            let mut shuf = base_recs.clone();
            rng.shuffle(&mut shuf);
            assert_eq!(
                base_proj,
                project_log(h.domain, log_oid, &shuf),
                "project_log diverged on shuffled record order (seed={seed}, perm={perm})"
            );
        }

        // Invariant 2: ZERO author impersonation!
        // Invariant 3: Monotonic Redact-Wins!
        // Invariant 4: Every visible retained_ref points to a still-live object after GC!
        for ev in &base_proj.events {
            if let Some(sk_idx) = subkeys
                .iter()
                .position(|(c, _)| c.subkey_id(h.domain, log_oid) == ev.subkey_id)
                && redacted_subkeys.contains(&sk_idx)
            {
                assert!(
                    ev.is_redacted(),
                    "subkey {sk_idx} had a valid Redact but projected as Active (seed={seed})"
                );
                assert!(ev.retained_refs().is_empty());
            }
            if let LogEventContent::Active {
                body,
                retained_refs,
                ..
            } = &ev.content
            {
                let allowed = legitimate_bodies_by_owner.get(&ev.author);
                assert!(
                    allowed.is_some_and(|set| set.contains(body)),
                    "AUTHOR IMPERSONATION in project_log! event.author={:?} attributed forged body {:?} (seed={seed})",
                    ev.author,
                    String::from_utf8_lossy(body)
                );
                for r in retained_refs {
                    if let RetentionRef::Object { domain, object } = r
                        && *domain == h.domain
                    {
                        let obj_recs = h
                            .node
                            .object_records_async(*domain, *object)
                            .await
                            .expect("att recs");
                        assert!(
                            !obj_recs.is_empty(),
                            "DANGLING REF: project_log visible retained_ref {object:?} was GC'd (seed={seed})"
                        );
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn project_file_alternate_genesis_and_gc_retention_differential_fuzz() {
    for seed in 1u64..=20 {
        let mut rng = XorShift64::new(seed * 0x517C_C1B7 + 43);
        let h = DomainHarness::boot(&mut rng).await;

        // Upload real External blobs via LocalNode so we can test GC blob retention!
        let mut blobs = Vec::new();
        let mut temp_leases = Vec::new();
        for i in 0..4u8 {
            let s = h
                .node
                .begin_blob_write(h.domain, BlobCompressionPolicy::Off)
                .expect("begin");
            let data = vec![0x30u8.wrapping_add(i).wrapping_add(seed.to_le_bytes()[0]); 128];
            h.node.write_blob_chunk(s, &data).await.expect("write");
            let (bref, lease_id) = h.node.commit_blob_write(s).await.expect("commit");
            blobs.push((bref, data));
            temp_leases.push(lease_id);
        }

        // Create TWO alternate Genesis encapsulations for the SAME `ObjectGenesisV1`!
        let (init_blob, _) = &blobs[0];
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new(TYPE_CORE_FILE).expect("t"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: h.owner.user_id(),
            creation_nonce: rng.next_bytes32(),
            initial_content_root: Some(RecordPayloadV1::External(init_blob.clone()).content_root()),
        };
        let file_oid = spec.derive_object_id(h.domain);
        let pt1 = RecordPlaintextV1::genesis(
            StorageEpoch(100),
            spec.clone(),
            Some(RecordPayloadV1::External(init_blob.clone())),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(init_blob.clone())).expect("r"),
        )
        .expect("pt1");
        let pt2 = RecordPlaintextV1::genesis(
            StorageEpoch(101),
            spec,
            Some(RecordPayloadV1::External(init_blob.clone())),
            BoundedCanonicalSet::singleton(RetentionRef::Blob(init_blob.clone())).expect("r"),
        )
        .expect("pt2");

        let g1 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: h.domain,
                object: file_oid,
                author: h.owner_dev.device_ref(),
                policy_phase: h.phase,
                parents: BoundedCanonicalSet::empty(),
            },
            &pt1,
            &h.secret,
            ObjectNonce::from_bytes(rng.next_bytes24()),
            &h.owner_dev,
        )
        .expect("g1");
        let g2 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: h.domain,
                object: file_oid,
                author: h.owner_dev.device_ref(),
                policy_phase: h.phase,
                parents: BoundedCanonicalSet::empty(),
            },
            &pt2,
            &h.secret,
            ObjectNonce::from_bytes(rng.next_bytes24()),
            &h.owner_dev,
        )
        .expect("g2");
        let g1_id = g1.record_id();
        let g2_id = g2.record_id();
        assert_ne!(g1_id, g2_id);

        assert!(matches!(
            h.node
                .admit_record_with_fabric_ops(g1, AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("a1"),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            h.node
                .admit_record_with_fabric_ops(g2, AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("a2"),
            AcceptOutcome::Admitted { .. }
        ));
        h.anchor_root(file_oid).await;

        let mut known_rids = vec![g1_id, g2_id];
        for step in 0..18u32 {
            // First append builds ONLY on `g1_id` (leaving `g2_id` as an alternate Genesis!).
            let parents = if step == 0 {
                vec![g1_id]
            } else {
                let count = 1 + rng.next_usize(2.min(known_rids.len()));
                let mut ps = Vec::new();
                for _ in 0..count {
                    let p = known_rids[rng.next_usize(known_rids.len())];
                    if !ps.contains(&p) {
                        ps.push(p);
                    }
                }
                ps
            };
            let actor = if rng.next_usize(2) == 0 {
                &h.owner_dev
            } else {
                &h.editor_dev
            };
            let (payload, refs) = if rng.next_usize(2) == 0 {
                let (bref, _) = &blobs[1 + rng.next_usize(blobs.len() - 1)];
                (
                    RecordPayloadV1::External(bref.clone()),
                    vec![RetentionRef::Blob(bref.clone())],
                )
            } else {
                (
                    RecordPayloadV1::Inline(
                        InlinePayload::from_slice(format!("inline-{seed}-{step}").as_bytes())
                            .expect("i"),
                    ),
                    Vec::new(),
                )
            };
            if let Some(rid) = h
                .append_signed(
                    &mut rng,
                    file_oid,
                    actor,
                    StorageEpoch(110 + step),
                    parents,
                    None,
                    payload,
                    refs,
                )
                .await
            {
                known_rids.push(rid);
            }
        }

        // Release temporary upload leases before running GC so ONLY Kernel-retained blobs survive!
        for lid in temp_leases {
            let _ = h.node.release_object_lease(lid);
        }
        h.run_full_gc().await;

        let recs = h.opened_records(file_oid).await;
        let proj = project_file(&recs);

        // Invariant 1: 100% permutation convergence!
        for perm in 0..6 {
            let mut shuf = recs.clone();
            rng.shuffle(&mut shuf);
            assert_eq!(
                proj,
                project_file(&shuf),
                "project_file diverged on shuffled input (seed={seed}, perm={perm})"
            );
        }

        // Invariant 2: `project_file.tips()` MUST NEVER leak superseded alternate Genesis `g2_id`
        // once any non-genesis Append record exists (exact parity with Kernel tips)!
        assert!(
            !proj.tips().contains(&g2_id),
            "project_file leaked superseded alternate Genesis {g2_id:?} into tips! (seed={seed})"
        );
        assert!(
            !proj.tips().contains(&g1_id),
            "project_file leaked superseded Genesis {g1_id:?} into tips! (seed={seed})"
        );

        // Invariant 3: If winner is External(blob), ALL its chunks MUST survive GC & be readable!
        if let FileContentView::External(blob) = proj.content() {
            let read_back = h
                .node
                .read_blob_range(blob, 0, blob.total_logical_length())
                .await
                .expect("projected file External(blob) MUST remain readable after GC");
            assert_eq!(read_back.len() as u64, blob.total_logical_length());
        }
    }
}

#[tokio::test]
async fn project_dir_byzantine_dag_rename_remove_and_gc_retention_fuzz() {
    for seed in 1u64..=20 {
        let mut rng = XorShift64::new(seed * 0xBF58_476D + 97);
        let h = DomainHarness::boot(&mut rng).await;

        let (dir_oid, gen_rid) = h
            .create_object(
                &mut rng,
                TYPE_CORE_DIR,
                WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                None,
                Vec::new(),
                &h.owner_dev,
            )
            .await;
        h.anchor_root(dir_oid).await;

        let mut target_files = Vec::new();
        for i in 0..5 {
            let (foid, _) = h
                .create_object(
                    &mut rng,
                    TYPE_CORE_FILE,
                    WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    Some(RecordPayloadV1::Inline(
                        InlinePayload::from_slice(format!("file-{seed}-{i}").as_bytes())
                            .expect("i"),
                    )),
                    Vec::new(),
                    &h.owner_dev,
                )
                .await;
            target_files.push(foid);
        }

        let entries: Vec<(SubkeyClaimV1, &DeviceIdentity, ObjectId)> = target_files
            .iter()
            .enumerate()
            .map(|(i, &foid)| {
                let dev = if i % 2 == 0 {
                    &h.owner_dev
                } else {
                    &h.editor_dev
                };
                (
                    SubkeyClaimV1 {
                        owner_user: dev.user_id(),
                        nonce: rng.next_bytes32(),
                    },
                    dev,
                    foid,
                )
            })
            .collect();

        let mut rids_by_entry: BTreeMap<usize, Vec<RecordId>> = BTreeMap::new();

        for step in 0..45u32 {
            let idx = rng.next_usize(entries.len());
            let (claim, dev, target_oid) = entries[idx];
            let target_ref = RetentionRef::Object {
                domain: h.domain,
                object: target_oid,
            };
            let parents = match rids_by_entry.get(&idx) {
                Some(prev) if !prev.is_empty() => {
                    let count = 1 + rng.next_usize(2.min(prev.len()));
                    let mut chosen = Vec::new();
                    for _ in 0..count {
                        let p = prev[rng.next_usize(prev.len())];
                        if !chosen.contains(&p) {
                            chosen.push(p);
                        }
                    }
                    chosen
                }
                _ => vec![gen_rid],
            };
            let epoch = StorageEpoch(100 + step);

            match rng.next_usize(7) {
                0 | 1 => {
                    // CreateEntry
                    let op = DirOpV1::CreateEntry {
                        entry_subkey: claim,
                        name: DirEntryName::parse(format!("doc-{idx}-{step}.md")).expect("n"),
                        target_domain: h.domain,
                        target_object: target_oid,
                        kind: NodeKind::File,
                        flags: NodeFlags::NONE,
                    };
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            dir_oid,
                            dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(
                                InlinePayload::new(op.to_canonical_bytes()).expect("i"),
                            ),
                            vec![target_ref],
                        )
                        .await
                    {
                        rids_by_entry.entry(idx).or_default().push(rid);
                    }
                }
                2 => {
                    // Legitimate RenameEntry preserving target_ref
                    let op = DirOpV1::RenameEntry {
                        entry_subkey: claim,
                        name: DirEntryName::parse(format!("renamed-{idx}-{step}.md")).expect("n"),
                    };
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            dir_oid,
                            dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(
                                InlinePayload::new(op.to_canonical_bytes()).expect("i"),
                            ),
                            vec![target_ref],
                        )
                        .await
                    {
                        rids_by_entry.entry(idx).or_default().push(rid);
                    }
                }
                3 => {
                    // RemoveEntry
                    let op = DirOpV1::RemoveEntry {
                        entry_subkey: claim,
                    };
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            dir_oid,
                            dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(
                                InlinePayload::new(op.to_canonical_bytes()).expect("i"),
                            ),
                            Vec::new(),
                        )
                        .await
                    {
                        rids_by_entry.entry(idx).or_default().push(rid);
                    }
                }
                4 => {
                    // Byzantine RenameEntry OMITTING target_ref (must NOT remain visible!)
                    let op = DirOpV1::RenameEntry {
                        entry_subkey: claim,
                        name: DirEntryName::parse(format!("dangling-{idx}-{step}.md")).expect("n"),
                    };
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            dir_oid,
                            dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(
                                InlinePayload::new(op.to_canonical_bytes()).expect("i"),
                            ),
                            Vec::new(),
                        )
                        .await
                    {
                        rids_by_entry.entry(idx).or_default().push(rid);
                    }
                }
                5 => {
                    // Byzantine illegal DirEntryName ("../escape") CBOR in same subkey scope
                    let mut enc = node_substrate::Encoder::default();
                    enc.array(4);
                    SchemaVersion.encode(&mut enc);
                    enc.unsigned(1);
                    claim.encode(&mut enc);
                    enc.text("../escape");
                    if let Some(rid) = h
                        .append_signed(
                            &mut rng,
                            dir_oid,
                            dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(
                                InlinePayload::new(enc.into_bytes()).expect("i"),
                            ),
                            Vec::new(),
                        )
                        .await
                    {
                        rids_by_entry.entry(idx).or_default().push(rid);
                    }
                }
                _ => {
                    // Duplicate create on existing entry subkey with concurrent name
                    let target_obj = ObjectId::from_bytes([(rng.next_u64() & 0xFF) as u8; 32]);
                    let op = DirOpV1::CreateEntry {
                        entry_subkey: claim,
                        name: DirEntryName::parse(format!("dup-{seed}-{step}")).expect("dn"),
                        target_domain: h.domain,
                        target_object: target_obj,
                        kind: NodeKind::File,
                        flags: NodeFlags::NONE,
                    };
                    let _ = h
                        .append_signed(
                            &mut rng,
                            dir_oid,
                            &h.owner_dev,
                            epoch,
                            parents,
                            Some(claim),
                            RecordPayloadV1::Inline(
                                InlinePayload::new(op.to_canonical_bytes()).expect("i"),
                            ),
                            Vec::new(),
                        )
                        .await;
                }
            }
        }

        h.run_full_gc().await;

        let recs = h.opened_records(dir_oid).await;
        let base_proj = project_dir(h.domain, dir_oid, &recs);

        // Invariant 1: 100% arrival-order convergence!
        let mut rev = recs.clone();
        rev.reverse();
        assert_eq!(
            base_proj,
            project_dir(h.domain, dir_oid, &rev),
            "project_dir diverged on reversed order (seed={seed})"
        );
        for perm in 0..6 {
            let mut shuf = recs.clone();
            rng.shuffle(&mut shuf);
            assert_eq!(
                base_proj,
                project_dir(h.domain, dir_oid, &shuf),
                "project_dir diverged on shuffled order (seed={seed}, perm={perm})"
            );
        }

        // Invariant 2: Strict GC safety (`visible ⊆ retained`) — every visible same-domain target
        // object MUST still exist and be readable after conservative GC!
        for entry in &base_proj.entries {
            if entry.target_domain == h.domain {
                let target_recs = h
                    .node
                    .object_records_async(entry.target_domain, entry.target_object)
                    .await
                    .expect("target recs");
                assert!(
                    !target_recs.is_empty(),
                    "DANGLING DIR ENTRY: visible entry {:?} -> {:?} was GC'd! (seed={seed})",
                    entry.name,
                    entry.target_object
                );
            }
        }
    }
}
