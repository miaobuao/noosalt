//! Pre-release performance & scalability acceptance benchmark suite.
//!
//! Measures throughput, latency, and algorithmic scaling across every layer of the stack:
//! - Cryptographic primitives & transparent blob chunk compression
//! - Domain membership control chains, causal record admission, DAG rebuild, and conservative GC
//! - Durable node substrate on real SQLite WAL disk storage (ingest, cold boot, queries, streaming blobs)
//! - Distributed peer synchronization, state digest calculation, and blind drop intake
//! - Deterministic projectors, capability VFS syscalls, and encrypted local filesystem
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "standalone benchmark harness formats performance tables and JSON reports"
)]

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    native::run();
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    use bytes::Bytes;
    use driver_storage::SqliteRawStore;
    use node_bootstrap::{BootstrapNet, boot_with_ports};
    use node_substrate::hal::RawStorePort;
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        AccessDomainId, AdmissionOrigin, BlobCompressionPolicy, BlobCompressionPreset,
        BoundedCanonicalSet, CachePolicy, DeviceIdentity, EndpointId, EnvPort, GrantableRole,
        InlinePayload, LocalNode, ObjectFlags, ObjectGenesisV1, PhaseSecret, RecordContextV1,
        RecordId, RecordPayloadV1, RecordPlaintextV1, SignedRecordV1, StorageEpoch, SubkeyClaimV1,
        TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WireValue, WritePolicy,
    };
    use peer_fabric::{
        DropTtlMs, FabricFacade, FabricNode, OpenedRecord, PeerCaps, ProtocolFlags, StorageClass,
        UserDropPayloadV1,
    };
    use protocol_core::{
        BlobChunkId, DomainControlId, DomainIndexKey, HpkeKeyPair, ObjectNonce, SigningKeyPair,
        derive_phase_secret_commit, hpke_seal,
    };
    use replica_kernel::{
        BaseWritePolicy, BlobRef, CipherObjectV1, DagPolicy, DomainControlOp,
        DomainControlRecordV1, DomainGenesisV1, DomainTopology, KeyDistributionPayloadV1,
        ManifestBranchNodeV1, MemoryReplica, ObjectId, RefScope, RetentionRef, SealedChunk,
        derive_parents_digest, open_chunk, open_key_distribution_shard, seal_chunk,
        seal_manifest_branch, seal_sharded_key_distribution,
    };
    use space_os::vfs::{LocalFsBackend, SpaceVfsBackend};
    use space_os::{
        DirEntryName, DirOpV1, LogPayloadV1, NodeFlags, NodeKind, TYPE_CORE_DIR, TYPE_CORE_FILE,
        TYPE_CORE_LOG, project_dir, project_file, project_log,
    };
    use space_vfs::{VfsBackend, VfsLogFlags, VfsLogReadDirection, VfsPath};

    struct BenchRow {
        suite: &'static str,
        name: String,
        scale: u64,
        total_ms: f64,
        per_op_us: f64,
        throughput: f64,
        unit: &'static str,
    }

    impl BenchRow {
        fn from_ops(
            suite: &'static str,
            name: impl Into<String>,
            ops: u64,
            elapsed_s: f64,
        ) -> Self {
            let total_ms = elapsed_s * 1_000.0;
            let per_op_us = if ops > 0 {
                (elapsed_s * 1_000_000.0) / (ops as f64)
            } else {
                0.0
            };
            let throughput = if elapsed_s > 0.0 {
                (ops as f64) / elapsed_s
            } else {
                0.0
            };
            Self {
                suite,
                name: name.into(),
                scale: ops,
                total_ms,
                per_op_us,
                throughput,
                unit: "ops/s",
            }
        }

        fn from_bytes(
            suite: &'static str,
            name: impl Into<String>,
            bytes: u64,
            elapsed_s: f64,
        ) -> Self {
            let total_ms = elapsed_s * 1_000.0;
            let mib = (bytes as f64) / (1024.0 * 1024.0);
            let throughput = if elapsed_s > 0.0 {
                mib / elapsed_s
            } else {
                0.0
            };
            Self {
                suite,
                name: name.into(),
                scale: bytes,
                total_ms,
                per_op_us: total_ms * 1_000.0,
                throughput,
                unit: "MiB/s",
            }
        }
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "spacekernel-perf-bench-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn seed32(tag: u8, n: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = tag;
        out[1..9].copy_from_slice(&n.to_le_bytes());
        out
    }

    fn make_incompressible_buf(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let bytes = x.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    fn make_compressible_buf(len: usize) -> Vec<u8> {
        let line = b"spacekernel structured telemetry record payload alpha=42 beta=99 status=ok\n";
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let rem = len - out.len();
            out.extend_from_slice(&line[..rem.min(line.len())]);
        }
        out
    }

    fn bench_crypto_and_blob(rows: &mut Vec<BenchRow>) {
        // 1. Ed25519 sign throughput
        let signer = SigningKeyPair::from_seed([7; 32]);
        let msg = b"spacekernel-benchmark-payload-message-32b";
        let sign_iters = 2_000u64;
        let t0 = Instant::now();
        for _ in 0..sign_iters {
            let sig = signer.sign(b"bench/sign/v1", msg);
            std::hint::black_box(sig);
        }
        rows.push(BenchRow::from_ops(
            "crypto",
            "ed25519_sign",
            sign_iters,
            t0.elapsed().as_secs_f64(),
        ));

        // 2. HPKE open throughput
        let hpke = HpkeKeyPair::from_seed([9; 32]);
        let sealed = hpke_seal(
            &hpke.public_key(),
            b"bench/hpke/v1",
            b"aad-context",
            b"32-byte-phase-secret-material-00",
            [17; 32],
        )
        .expect("hpke seal");
        let hpke_iters = 1_500u64;
        let t0 = Instant::now();
        for _ in 0..hpke_iters {
            let plain = hpke
                .open(&sealed, b"bench/hpke/v1", b"aad-context")
                .expect("hpke open");
            std::hint::black_box(plain);
        }
        rows.push(BenchRow::from_ops(
            "crypto",
            "hpke_open",
            hpke_iters,
            t0.elapsed().as_secs_f64(),
        ));

        // 3. 4 MiB Blob chunk seal / id / open (compressible vs incompressible)
        let domain = AccessDomainId::from_bytes([1; 32]);
        let phase = DomainControlId::from_bytes([2; 32]);
        let secret = PhaseSecret::from_bytes([3; 32]);
        let index = DomainIndexKey::derive_from_phase_secret(domain, &secret);
        let comp_buf = make_compressible_buf(4 * 1024 * 1024);
        let rand_buf = make_incompressible_buf(4 * 1024 * 1024, 12345);
        let chunk_rounds = 8u64;

        let mut comp_sealed = None;
        let t0 = Instant::now();
        for i in 0..chunk_rounds {
            let res = seal_chunk(
                &index,
                phase,
                &comp_buf,
                BlobCompressionPolicy::Auto(BlobCompressionPreset::Balanced),
                |_| None,
                seed32(10, i),
                ObjectNonce::from_bytes([i as u8; 24]),
            )
            .expect("seal compressible");
            if let SealedChunk::Fresh { object, descriptor } = res {
                comp_sealed = Some((object, descriptor));
            }
        }
        rows.push(BenchRow::from_bytes(
            "crypto",
            "blob_seal_4mib_compressible",
            chunk_rounds * (comp_buf.len() as u64),
            t0.elapsed().as_secs_f64(),
        ));

        let (comp_obj, comp_desc) = comp_sealed.expect("comp sealed");
        let t0 = Instant::now();
        for _ in 0..chunk_rounds {
            let plain = open_chunk(&index, &comp_desc, &comp_obj).expect("open comp");
            std::hint::black_box(plain.len());
        }
        rows.push(BenchRow::from_bytes(
            "crypto",
            "blob_open_4mib_compressible",
            chunk_rounds * (comp_buf.len() as u64),
            t0.elapsed().as_secs_f64(),
        ));

        let mut rand_sealed = None;
        let t0 = Instant::now();
        for i in 0..chunk_rounds {
            let res = seal_chunk(
                &index,
                phase,
                &rand_buf,
                BlobCompressionPolicy::Auto(BlobCompressionPreset::Balanced),
                |_| None,
                seed32(20, i),
                ObjectNonce::from_bytes([i as u8; 24]),
            )
            .expect("seal random");
            if let SealedChunk::Fresh { object, descriptor } = res {
                rand_sealed = Some((object, descriptor));
            }
        }
        rows.push(BenchRow::from_bytes(
            "crypto",
            "blob_seal_4mib_incompressible",
            chunk_rounds * (rand_buf.len() as u64),
            t0.elapsed().as_secs_f64(),
        ));

        let (rand_obj, rand_desc) = rand_sealed.expect("rand sealed");
        let t0 = Instant::now();
        for _ in 0..chunk_rounds {
            let plain = open_chunk(&index, &rand_desc, &rand_obj).expect("open rand");
            std::hint::black_box(plain.len());
        }
        rows.push(BenchRow::from_bytes(
            "crypto",
            "blob_open_4mib_incompressible",
            chunk_rounds * (rand_buf.len() as u64),
            t0.elapsed().as_secs_f64(),
        ));

        let id_rounds = 16u64;
        let t0 = Instant::now();
        for _ in 0..id_rounds {
            let id = rand_obj.id();
            std::hint::black_box(id);
        }
        rows.push(BenchRow::from_bytes(
            "crypto",
            "cipher_object_id_4mib",
            id_rounds * (rand_buf.len() as u64),
            t0.elapsed().as_secs_f64(),
        ));
    }

    fn setup_kernel_with_members(
        member_count: usize,
    ) -> (
        MemoryReplica,
        UserIdentity,
        DeviceIdentity,
        AccessDomainId,
        DomainControlId,
        PhaseSecret,
        Vec<UserIdentity>,
    ) {
        let mut kernel = MemoryReplica::default();
        let owner = UserIdentity::from_seed([1; 32]);
        let owner_dev = DeviceIdentity::from_seed(owner.user_id(), [11; 32]);
        let uc0 = UserControlRecordV1::sign(
            &owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: owner_dev.device_id(),
                hpke_pubkey: owner_dev.hpke_public_key(),
            },
        );
        kernel.apply_user_control(uc0).expect("owner uc");

        let domain = AccessDomainId::from_bytes([42; 32]);
        let genesis = DomainGenesisV1 {
            domain,
            topology: DomainTopology::Root,
            founder: owner.user_id(),
        };
        let phase_secret = PhaseSecret::from_bytes([88; 32]);
        let dc0 = DomainControlRecordV1::sign_with_seal_and_commit(
            domain,
            BoundedCanonicalSet::empty(),
            0,
            0,
            None,
            DomainControlOp::Genesis {
                spec: genesis,
                initial_members: BTreeMap::new(),
            },
            None,
            Some(derive_phase_secret_commit(domain, &phase_secret)),
            &owner_dev,
        );
        let mut head = kernel.apply_domain_control(dc0).expect("dc0").control_id;
        kernel
            .register_phase_secret(domain, head, phase_secret.clone())
            .expect("reg phase secret");

        let mut members = Vec::with_capacity(member_count);
        for i in 1..=member_count {
            let u = UserIdentity::from_seed(seed32(55, i as u64));
            let dc = DomainControlRecordV1::sign(
                domain,
                BoundedCanonicalSet::singleton(head).expect("parent"),
                i as u64,
                0,
                None,
                DomainControlOp::SetMemberRole {
                    user: u.user_id(),
                    role: GrantableRole::Editor,
                },
                &owner_dev,
            );
            head = kernel
                .apply_domain_control(dc)
                .expect("add member")
                .control_id;
            members.push(u);
        }

        (
            kernel,
            owner,
            owner_dev,
            domain,
            head,
            phase_secret,
            members,
        )
    }

    fn bench_kernel_scaling(rows: &mut Vec<BenchRow>) {
        // 1. Domain membership scaling (M = 200, 600)
        for member_count in [200usize, 600] {
            let t0 = Instant::now();
            let (mut kernel, owner, owner_dev, parent_domain, mut parent_head, _sec, members) =
                setup_kernel_with_members(member_count);
            rows.push(BenchRow::from_ops(
                "kernel",
                format!("domain_add_members_{member_count}"),
                member_count as u64,
                t0.elapsed().as_secs_f64(),
            ));

            // Child domain barrier check after 200 parent control updates
            if member_count == 200 {
                let child_domain = AccessDomainId::from_bytes([43; 32]);
                let mut child_members = BTreeMap::new();
                for u in members.iter().take(150) {
                    child_members.insert(u.user_id(), GrantableRole::Editor);
                }
                let child_genesis = DomainGenesisV1 {
                    domain: child_domain,
                    topology: DomainTopology::ManagedChild {
                        parent_domain,
                        parent_control_anchor: parent_head,
                    },
                    founder: owner.user_id(),
                };
                let child_secret = PhaseSecret::from_bytes([89; 32]);
                let child_dc0 = DomainControlRecordV1::sign_with_seal_and_commit(
                    child_domain,
                    BoundedCanonicalSet::empty(),
                    0,
                    0,
                    Some(parent_head),
                    DomainControlOp::Genesis {
                        spec: child_genesis,
                        initial_members: child_members,
                    },
                    None,
                    Some(derive_phase_secret_commit(child_domain, &child_secret)),
                    &owner_dev,
                );
                let child_head = kernel
                    .apply_domain_control(child_dc0)
                    .expect("child dc0")
                    .control_id;
                kernel
                    .register_phase_secret(child_domain, child_head, child_secret)
                    .expect("child secret");

                // Advance parent by 200 non-removal controls
                for j in 0..200u64 {
                    let extra = UserIdentity::from_seed(seed32(77, j));
                    let dc = DomainControlRecordV1::sign(
                        parent_domain,
                        BoundedCanonicalSet::singleton(parent_head).expect("parent"),
                        (member_count as u64) + 1 + j,
                        0,
                        None,
                        DomainControlOp::SetMemberRole {
                            user: extra.user_id(),
                            role: GrantableRole::Viewer,
                        },
                        &owner_dev,
                    );
                    parent_head = kernel
                        .apply_domain_control(dc)
                        .expect("extra parent add")
                        .control_id;
                }

                let checks = 500u64;
                let parent_dom = kernel.domain(parent_domain).expect("parent");
                let child_dom = kernel.domain(child_domain).expect("child");
                let t0 = Instant::now();
                for _ in 0..checks {
                    let blocked = child_dom.has_unrotated_parent_revocation(Some(parent_dom));
                    std::hint::black_box(blocked);
                }
                rows.push(BenchRow::from_ops(
                    "kernel",
                    "child_barrier_check_150m_200ops",
                    checks,
                    t0.elapsed().as_secs_f64(),
                ));
            }
        }

        // 2. MemoryReplica::accept_record scaling inside a 200-member domain (N = 500, 1500)
        for n in [500usize, 1_500] {
            let (mut kernel, owner, owner_dev, domain, head, phase_secret, _) =
                setup_kernel_with_members(200);
            let gen_spec = ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_LOG).expect("type"),
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                dag_policy: DagPolicy::author_chained(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: owner.user_id(),
                creation_nonce: seed32(31, n as u64),
                initial_content_root: None,
            };
            let obj_id = gen_spec.derive_object_id(domain);
            let genesis_pt = RecordPlaintextV1::genesis(
                StorageEpoch(1),
                gen_spec,
                None,
                BoundedCanonicalSet::empty(),
            )
            .expect("gen pt");
            let gen_rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: obj_id,
                    author: owner_dev.device_ref(),
                    policy_phase: head,
                    parents: BoundedCanonicalSet::empty(),
                },
                &genesis_pt,
                &phase_secret,
                ObjectNonce::from_bytes([1; 24]),
                &owner_dev,
            )
            .expect("gen rec");
            let mut prev_id = gen_rec.record_id();
            kernel.accept_record(gen_rec, AdmissionOrigin::Local);

            let mut records = Vec::with_capacity(n);
            for i in 0..n {
                let subkey = SubkeyClaimV1 {
                    owner_user: owner.user_id(),
                    nonce: seed32(32, i as u64),
                };
                let body = LogPayloadV1::AppendEvent {
                    event_subkey: subkey,
                    body: format!("message payload #{i}").into_bytes(),
                }
                .to_canonical_bytes();
                let pt = RecordPlaintextV1::append(
                    StorageEpoch(1),
                    Some(subkey),
                    RecordPayloadV1::Inline(InlinePayload::new(body).expect("inline")),
                    BoundedCanonicalSet::empty(),
                )
                .expect("pt");
                let mut nonce = [0u8; 24];
                nonce[0..8].copy_from_slice(&(i as u64 + 2).to_le_bytes());
                let rec = SignedRecordV1::seal_and_sign(
                    RecordContextV1 {
                        domain,
                        object: obj_id,
                        author: owner_dev.device_ref(),
                        policy_phase: head,
                        parents: BoundedCanonicalSet::singleton(prev_id).expect("parent"),
                    },
                    &pt,
                    &phase_secret,
                    ObjectNonce::from_bytes(nonce),
                    &owner_dev,
                )
                .expect("rec");
                prev_id = rec.record_id();
                records.push(rec);
            }

            let t0 = Instant::now();
            for rec in records {
                let out = kernel.accept_record(rec, AdmissionOrigin::Remote);
                std::hint::black_box(out);
            }
            rows.push(BenchRow::from_ops(
                "kernel",
                format!("accept_record_200m_n{n}"),
                n as u64,
                t0.elapsed().as_secs_f64(),
            ));
        }
    }

    async fn bench_substrate_and_sqlite(rows: &mut Vec<BenchRow>) {
        // 1. Real SQLite WAL LocalNode ingest scaling (N = 100, 300)
        for n in [100usize, 300] {
            let dir = TempDirGuard::new("sqlite-ingest");
            let sqlite = Arc::new(SqliteRawStore::open(&dir.path).expect("sqlite"));
            let hub = InMemoryNetHub::new();
            let env = Arc::new(DeterministicEnv::new(101, 1_700_000_000_000));
            let owner = UserIdentity::from_seed([1; 32]);
            let dev = DeviceIdentity::from_seed(owner.user_id(), [11; 32]);
            let net = hub.register_endpoint(EndpointId::from_bytes([1; 32]));
            let key = Arc::new(InMemoryKey::from_seed([2; 32]));

            let node = LocalNode::boot_from_store(
                dev.clone(),
                net,
                sqlite,
                key,
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("boot");
            let uc = UserControlRecordV1::sign(
                &owner,
                0,
                UserControlOp::AuthorizeDevice {
                    device: dev.device_id(),
                    hpke_pubkey: dev.hpke_public_key(),
                },
            );
            node.apply_user_control(uc).await.expect("uc");

            let domain = AccessDomainId::from_bytes([50; 32]);
            let dom_genesis = DomainGenesisV1 {
                domain,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            };
            let secret = PhaseSecret::from_bytes([6; 32]);
            let dc0 = DomainControlRecordV1::sign_with_seal_and_commit(
                domain,
                BoundedCanonicalSet::empty(),
                0,
                0,
                None,
                DomainControlOp::Genesis {
                    spec: dom_genesis,
                    initial_members: BTreeMap::new(),
                },
                None,
                Some(derive_phase_secret_commit(domain, &secret)),
                &dev,
            );
            let head = node.apply_domain_control(dc0).await.expect("dc0");
            node.register_phase_secret(domain, head, secret.clone())
                .await
                .expect("sec");

            let obj_spec = ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_LOG).expect("type"),
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                dag_policy: DagPolicy::author_chained(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: owner.user_id(),
                creation_nonce: seed32(60, n as u64),
                initial_content_root: None,
            };
            let obj_id = obj_spec.derive_object_id(domain);
            let gen_pt = RecordPlaintextV1::genesis(
                StorageEpoch(1),
                obj_spec,
                None,
                BoundedCanonicalSet::empty(),
            )
            .expect("pt");
            let gen_rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: obj_id,
                    author: dev.device_ref(),
                    policy_phase: head,
                    parents: BoundedCanonicalSet::empty(),
                },
                &gen_pt,
                &secret,
                ObjectNonce::from_bytes([1; 24]),
                &dev,
            )
            .expect("gen rec");
            let mut prev_id = gen_rec.record_id();
            node.admit_record_with_fabric_ops(gen_rec, AdmissionOrigin::Local, Vec::new())
                .await
                .expect("admit gen");

            let mut records = Vec::with_capacity(n);
            for i in 0..n {
                let subkey = SubkeyClaimV1 {
                    owner_user: owner.user_id(),
                    nonce: seed32(61, i as u64),
                };
                let body = LogPayloadV1::AppendEvent {
                    event_subkey: subkey,
                    body: vec![b'x'; 256],
                }
                .to_canonical_bytes();
                let pt = RecordPlaintextV1::append(
                    StorageEpoch(1),
                    Some(subkey),
                    RecordPayloadV1::Inline(InlinePayload::new(body).expect("in")),
                    BoundedCanonicalSet::empty(),
                )
                .expect("pt");
                let mut nonce = [0u8; 24];
                nonce[0..8].copy_from_slice(&(i as u64 + 2).to_le_bytes());
                let rec = SignedRecordV1::seal_and_sign(
                    RecordContextV1 {
                        domain,
                        object: obj_id,
                        author: dev.device_ref(),
                        policy_phase: head,
                        parents: BoundedCanonicalSet::singleton(prev_id).expect("parent"),
                    },
                    &pt,
                    &secret,
                    ObjectNonce::from_bytes(nonce),
                    &dev,
                )
                .expect("rec");
                prev_id = rec.record_id();
                records.push(rec);
            }

            let target_rid = prev_id;
            let t0 = Instant::now();
            for rec in records {
                node.admit_record_with_fabric_ops(rec, AdmissionOrigin::Local, Vec::new())
                    .await
                    .expect("admit");
            }
            rows.push(BenchRow::from_ops(
                "substrate",
                format!("sqlite_admit_record_n{n}"),
                n as u64,
                t0.elapsed().as_secs_f64(),
            ));

            // 2. Real SQLite streaming blob write (16 MiB) + range read + cold boot
            if n == 300 {
                let blob_data = make_incompressible_buf(16 * 1024 * 1024, 999);
                let t0 = Instant::now();
                let sid = node
                    .begin_blob_write(
                        domain,
                        BlobCompressionPolicy::Auto(BlobCompressionPreset::Balanced),
                    )
                    .expect("begin blob");
                for chunk in blob_data.chunks(2 * 1024 * 1024) {
                    node.write_blob_chunk(sid, chunk)
                        .await
                        .expect("write chunk");
                }
                let (blob_ref, lease) = node.commit_blob_write(sid).await.expect("commit blob");
                rows.push(BenchRow::from_bytes(
                    "substrate",
                    "sqlite_blob_stream_write_16mib",
                    blob_data.len() as u64,
                    t0.elapsed().as_secs_f64(),
                ));

                let t0 = Instant::now();
                let read_back = node
                    .read_blob_range(&blob_ref, 0, blob_data.len() as u64)
                    .await
                    .expect("read blob");
                assert_eq!(read_back.len(), blob_data.len());
                rows.push(BenchRow::from_bytes(
                    "substrate",
                    "sqlite_blob_range_read_16mib",
                    blob_data.len() as u64,
                    t0.elapsed().as_secs_f64(),
                ));

                // Point lookup get_record_async x 200
                let t0 = Instant::now();
                for _ in 0..200 {
                    let r = node
                        .get_record_async(domain, target_rid)
                        .await
                        .expect("get_record");
                    assert!(r.is_some());
                }
                rows.push(BenchRow::from_ops(
                    "substrate",
                    "local_node_get_record",
                    200,
                    t0.elapsed().as_secs_f64(),
                ));

                node.release_object_lease(lease).expect("release lease");
                drop(node);

                // Cold boot from real SQLite disk with 300 persisted KV records + 16 MiB blobs
                let t0 = Instant::now();
                let sqlite2 = Arc::new(SqliteRawStore::open(&dir.path).expect("reopen sqlite"));
                let net2 = hub.register_endpoint(EndpointId::from_bytes([2; 32]));
                let key2 = Arc::new(InMemoryKey::from_seed([2; 32]));
                let booted = LocalNode::boot_from_store(
                    dev.clone(),
                    net2,
                    sqlite2,
                    key2,
                    Arc::clone(&env) as Arc<dyn EnvPort>,
                )
                .await
                .expect("cold boot");
                std::hint::black_box(
                    booted
                        .domain_record_ids_in_scope_async(domain, None)
                        .await
                        .expect("ids")
                        .len(),
                );
                rows.push(BenchRow::from_ops(
                    "substrate",
                    "sqlite_cold_boot_300rec_16mib",
                    1,
                    t0.elapsed().as_secs_f64(),
                ));
            }
        }

        // 3. In-memory LocalNode ingest scaling + conservative GC mark scaling
        for n in [200usize, 600, 1_500] {
            let store = Arc::new(InMemoryRawStore::new());
            let hub = InMemoryNetHub::new();
            let env = Arc::new(DeterministicEnv::new(202, 1_700_000_000_000));
            let owner = UserIdentity::from_seed([3; 32]);
            let dev = DeviceIdentity::from_seed(owner.user_id(), [13; 32]);
            let net = hub.register_endpoint(EndpointId::from_bytes([3; 32]));
            let key = Arc::new(InMemoryKey::from_seed([4; 32]));
            let node = LocalNode::boot_from_store(
                dev.clone(),
                net,
                Arc::clone(&store) as Arc<dyn RawStorePort>,
                key,
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("boot mem");
            let uc = UserControlRecordV1::sign(
                &owner,
                0,
                UserControlOp::AuthorizeDevice {
                    device: dev.device_id(),
                    hpke_pubkey: dev.hpke_public_key(),
                },
            );
            node.apply_user_control(uc).await.expect("uc");
            let domain = AccessDomainId::from_bytes([51; 32]);
            let dom_genesis = DomainGenesisV1 {
                domain,
                topology: DomainTopology::Root,
                founder: owner.user_id(),
            };
            let secret = PhaseSecret::from_bytes([7; 32]);
            let dc0 = DomainControlRecordV1::sign_with_seal_and_commit(
                domain,
                BoundedCanonicalSet::empty(),
                0,
                0,
                None,
                DomainControlOp::Genesis {
                    spec: dom_genesis,
                    initial_members: BTreeMap::new(),
                },
                None,
                Some(derive_phase_secret_commit(domain, &secret)),
                &dev,
            );
            let head = node.apply_domain_control(dc0).await.expect("dc0");
            node.register_phase_secret(domain, head, secret.clone())
                .await
                .expect("sec");

            let obj_spec = ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_LOG).expect("type"),
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                dag_policy: DagPolicy::author_chained(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: owner.user_id(),
                creation_nonce: seed32(62, n as u64),
                initial_content_root: None,
            };
            let obj_id = obj_spec.derive_object_id(domain);
            let gen_pt = RecordPlaintextV1::genesis(
                StorageEpoch(1),
                obj_spec,
                None,
                BoundedCanonicalSet::empty(),
            )
            .expect("pt");
            let gen_rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: obj_id,
                    author: dev.device_ref(),
                    policy_phase: head,
                    parents: BoundedCanonicalSet::empty(),
                },
                &gen_pt,
                &secret,
                ObjectNonce::from_bytes([1; 24]),
                &dev,
            )
            .expect("gen rec");
            let mut prev_id = gen_rec.record_id();
            node.admit_record_with_fabric_ops(gen_rec, AdmissionOrigin::Local, Vec::new())
                .await
                .expect("admit gen");

            let mut records = Vec::with_capacity(n);
            for i in 0..n {
                let subkey = SubkeyClaimV1 {
                    owner_user: owner.user_id(),
                    nonce: seed32(63, i as u64),
                };
                let body = LogPayloadV1::AppendEvent {
                    event_subkey: subkey,
                    body: vec![b'y'; 512],
                }
                .to_canonical_bytes();
                let pt = RecordPlaintextV1::append(
                    StorageEpoch(1),
                    Some(subkey),
                    RecordPayloadV1::Inline(InlinePayload::new(body).expect("in")),
                    BoundedCanonicalSet::empty(),
                )
                .expect("pt");
                let mut nonce = [0u8; 24];
                nonce[0..8].copy_from_slice(&(i as u64 + 2).to_le_bytes());
                let rec = SignedRecordV1::seal_and_sign(
                    RecordContextV1 {
                        domain,
                        object: obj_id,
                        author: dev.device_ref(),
                        policy_phase: head,
                        parents: BoundedCanonicalSet::singleton(prev_id).expect("parent"),
                    },
                    &pt,
                    &secret,
                    ObjectNonce::from_bytes(nonce),
                    &dev,
                )
                .expect("rec");
                prev_id = rec.record_id();
                records.push(rec);
            }

            let t0 = Instant::now();
            for rec in records {
                node.admit_record_with_fabric_ops(rec, AdmissionOrigin::Local, Vec::new())
                    .await
                    .expect("admit");
            }
            rows.push(BenchRow::from_ops(
                "substrate",
                format!("mem_admit_record_n{n}"),
                n as u64,
                t0.elapsed().as_secs_f64(),
            ));

            // Conservative GC mark pass over 500 stored blob chunks
            if n == 600 {
                let stored: Vec<(BlobChunkId, Bytes)> = (0..500u64)
                    .map(|i| {
                        (
                            BlobChunkId::from_bytes(seed32(91, i)),
                            Bytes::from_static(b"gc-bench-chunk"),
                        )
                    })
                    .collect();
                store
                    .put_blob_chunks(stored)
                    .await
                    .expect("put bench chunks");
                let gc_iters = 50u64;
                let t0 = Instant::now();
                for _ in 0..gc_iters {
                    let res = node.step_gc_mark_only(10_000).await.expect("gc mark");
                    std::hint::black_box(res);
                }
                rows.push(BenchRow::from_ops(
                    "substrate",
                    "conservative_gc_500_chunks",
                    gc_iters,
                    t0.elapsed().as_secs_f64(),
                ));
            }
        }
    }

    async fn bench_fabric_sync_and_drop(rows: &mut Vec<BenchRow>) {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(303, 1_700_000_000_000));

        let alice_u = UserIdentity::from_seed([10; 32]);
        let alice_d = DeviceIdentity::from_seed(alice_u.user_id(), [110; 32]);
        let bob_u = UserIdentity::from_seed([20; 32]);
        let bob_d = DeviceIdentity::from_seed(bob_u.user_id(), [120; 32]);

        let alice_ep = EndpointId::from_bytes([10; 32]);
        let bob_ep = EndpointId::from_bytes([20; 32]);

        let alice = boot_with_ports(
            alice_d.clone(),
            StorageClass::AlwaysOn,
            BootstrapNet::Custom(hub.register_endpoint(alice_ep)),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([11; 32])),
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot alice");
        let bob = boot_with_ports(
            bob_d.clone(),
            StorageClass::AlwaysOn,
            BootstrapNet::Custom(hub.register_endpoint(bob_ep)),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([21; 32])),
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot bob");

        let uc_a = UserControlRecordV1::sign(
            &alice_u,
            0,
            UserControlOp::AuthorizeDevice {
                device: alice_d.device_id(),
                hpke_pubkey: alice_d.hpke_public_key(),
            },
        );
        let uc_b = UserControlRecordV1::sign(
            &bob_u,
            0,
            UserControlOp::AuthorizeDevice {
                device: bob_d.device_id(),
                hpke_pubkey: bob_d.hpke_public_key(),
            },
        );
        for n in [&alice, &bob] {
            n.local.apply_user_control(uc_a.clone()).await.expect("uca");
            n.local.apply_user_control(uc_b.clone()).await.expect("ucb");
        }

        let domain = AccessDomainId::from_bytes([0x61; 32]);
        let mut init_members = BTreeMap::new();
        init_members.insert(bob_u.user_id(), GrantableRole::Editor);
        let space = alice
            .os
            .create_space(domain, "BenchSpace", "/", init_members, [0x62; 32])
            .await
            .expect("create space");

        // Share domain controls & phase secrets with Bob
        let dom = alice
            .local
            .domain_state(domain)
            .expect("dom")
            .expect("exists");
        for dc in dom.control_records_topo() {
            bob.local
                .apply_domain_control(dc.clone())
                .await
                .expect("dc");
            let cid = dc.control_id();
            if let Some(sec) = alice.local.domain_phase_secret(domain, cid).expect("sec") {
                bob.local
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("reg");
            }
        }

        // Append 250 records on Alice, then measure full catchup sync on Bob
        let vfs_a = SpaceVfsBackend::new(
            Arc::clone(&alice.fabric) as Arc<dyn FabricFacade>,
            domain,
            space.files_dir,
        );
        let log_path = VfsPath::parse("/bench.log").expect("p");
        vfs_a
            .create_log(&log_path, VfsLogFlags::EMPTY)
            .await
            .expect("create log");
        for i in 0..250u64 {
            vfs_a
                .append_log(&log_path, format!("sync-event-{i}").as_bytes())
                .await
                .expect("append");
        }

        let t0 = Instant::now();
        bob.fabric
            .sync_with_peer(alice_ep, domain)
            .await
            .expect("sync 250");
        rows.push(BenchRow::from_ops(
            "fabric",
            "sync_with_peer_250_records",
            250,
            t0.elapsed().as_secs_f64(),
        ));

        // Measure emit_state_digest x 100 at 250 records
        let t0 = Instant::now();
        for _ in 0..100 {
            alice
                .fabric
                .emit_state_digest(domain)
                .await
                .expect("digest");
        }
        rows.push(BenchRow::from_ops(
            "fabric",
            "emit_state_digest_250rec",
            100,
            t0.elapsed().as_secs_f64(),
        ));

        // Add 150 members to domain on Bob (custodian) & Alice, then benchmark DropPut
        for i in 0..150u64 {
            let extra = UserIdentity::from_seed(seed32(88, i));
            let dom_snap = alice.local.domain_state(domain).expect("d").expect("d");
            let head = dom_snap.head();
            let next_seq = dom_snap.control_count() as u64;
            let dc = DomainControlRecordV1::sign(
                domain,
                BoundedCanonicalSet::singleton(head).expect("parent"),
                next_seq,
                0,
                None,
                DomainControlOp::SetMemberRole {
                    user: extra.user_id(),
                    role: GrantableRole::Viewer,
                },
                &alice_d,
            );
            alice
                .local
                .apply_domain_control(dc.clone())
                .await
                .expect("add a");
            bob.local.apply_domain_control(dc).await.expect("add b");
        }

        let drop_iters = 50u64;
        let t0 = Instant::now();
        for i in 0..drop_iters {
            let payload = UserDropPayloadV1::GovernanceProposal {
                domain,
                proposal_id: RecordId::from_bytes(seed32(99, i)),
                payload: vec![7u8; 256],
            };
            let dec = alice
                .fabric
                .send_user_drop_hpke(
                    bob_ep,
                    domain,
                    bob_u.user_id(),
                    &payload,
                    DropTtlMs::new(60_000).expect("ttl"),
                )
                .await
                .expect("drop put");
            std::hint::black_box(dec);
        }
        rows.push(BenchRow::from_ops(
            "fabric",
            "drop_put_150m_custodian",
            drop_iters,
            t0.elapsed().as_secs_f64(),
        ));

        alice.shutdown().await;
        bob.shutdown().await;
    }

    fn make_chain_opened_records(
        domain: AccessDomainId,
        object: ObjectId,
        n: usize,
        for_dir: bool,
    ) -> Vec<OpenedRecord> {
        let owner = UserIdentity::from_seed([71; 32]);
        let dev = DeviceIdentity::from_seed(owner.user_id(), [72; 32]);
        let phase = DomainControlId::from_bytes([73; 32]);
        let secret = PhaseSecret::from_bytes([74; 32]);

        let gen_spec = ObjectGenesisV1 {
            type_id: TypeId::new(if for_dir {
                TYPE_CORE_DIR
            } else {
                TYPE_CORE_LOG
            })
            .expect("t"),
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: BaseWritePolicy::DomainEditors,
            },
            dag_policy: DagPolicy::author_chained(8).expect("d"),
            flags: ObjectFlags::NONE,
            creator_user: owner.user_id(),
            creation_nonce: seed32(75, n as u64),
            initial_content_root: None,
        };
        let gen_pt = RecordPlaintextV1::genesis(
            StorageEpoch(1),
            gen_spec,
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("gen pt");
        let gen_rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::empty(),
            },
            &gen_pt,
            &secret,
            ObjectNonce::from_bytes([1; 24]),
            &dev,
        )
        .expect("gen rec");

        let mut out = Vec::with_capacity(n + 1);
        let mut prev = gen_rec.record_id();
        out.push(OpenedRecord {
            record_id: prev,
            signed: gen_rec,
            plaintext: gen_pt,
            causal_height: 0,
            scope: RefScope::Object,
        });

        for i in 0..n {
            let subkey = SubkeyClaimV1 {
                owner_user: owner.user_id(),
                nonce: seed32(76, i as u64),
            };
            let sid = subkey.subkey_id(domain, object);
            let (payload_bytes, retained) = if for_dir {
                let child_obj = ObjectId::from_bytes(seed32(77, i as u64));
                let op = DirOpV1::CreateEntry {
                    entry_subkey: subkey,
                    name: DirEntryName::parse(format!("file_{i:05}.txt")).expect("name"),
                    target_domain: domain,
                    target_object: child_obj,
                    kind: NodeKind::File,
                    flags: NodeFlags::NONE,
                };
                (
                    op.to_canonical_bytes(),
                    BoundedCanonicalSet::singleton(RetentionRef::Object {
                        domain,
                        object: child_obj,
                    })
                    .expect("ret"),
                )
            } else {
                let op = LogPayloadV1::AppendEvent {
                    event_subkey: subkey,
                    body: format!("log body #{i}").into_bytes(),
                };
                (op.to_canonical_bytes(), BoundedCanonicalSet::empty())
            };
            let pt = RecordPlaintextV1::append(
                StorageEpoch(1),
                Some(subkey),
                RecordPayloadV1::Inline(InlinePayload::new(payload_bytes).expect("in")),
                retained,
            )
            .expect("pt");
            let mut nonce = [0u8; 24];
            nonce[0..8].copy_from_slice(&(i as u64 + 2).to_le_bytes());
            let rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object,
                    author: dev.device_ref(),
                    policy_phase: phase,
                    parents: BoundedCanonicalSet::singleton(prev).expect("p"),
                },
                &pt,
                &secret,
                ObjectNonce::from_bytes(nonce),
                &dev,
            )
            .expect("rec");
            prev = rec.record_id();
            out.push(OpenedRecord {
                record_id: prev,
                signed: rec,
                plaintext: pt,
                causal_height: (i + 1) as u64,
                scope: RefScope::Subkey(sid),
            });
        }
        // Reverse order mimics worst-case arbitrary/hash-sorted arrival order!
        out.reverse();
        out
    }

    fn bench_projectors(rows: &mut Vec<BenchRow>) {
        let domain = AccessDomainId::from_bytes([80; 32]);
        let obj = ObjectId::from_bytes([81; 32]);

        for n in [300usize, 1_000, 2_000] {
            let log_recs = make_chain_opened_records(domain, obj, n, false);
            let t0 = Instant::now();
            let proj = project_log(domain, obj, &log_recs);
            assert_eq!(proj.events.len(), n);
            rows.push(BenchRow::from_ops(
                "projectors",
                format!("project_log_rev_n{n}"),
                n as u64,
                t0.elapsed().as_secs_f64(),
            ));

            let dir_recs = make_chain_opened_records(domain, obj, n, true);
            let t0 = Instant::now();
            let dproj = project_dir(domain, obj, &dir_recs);
            assert_eq!(dproj.entries.len(), n);
            rows.push(BenchRow::from_ops(
                "projectors",
                format!("project_dir_rev_n{n}"),
                n as u64,
                t0.elapsed().as_secs_f64(),
            ));
        }

        // File projection on 1,000-version chain
        let owner = UserIdentity::from_seed([82; 32]);
        let dev = DeviceIdentity::from_seed(owner.user_id(), [83; 32]);
        let phase = DomainControlId::from_bytes([84; 32]);
        let secret = PhaseSecret::from_bytes([85; 32]);
        let gen_spec = ObjectGenesisV1 {
            type_id: TypeId::new(TYPE_CORE_FILE).expect("t"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(64).expect("d"),
            flags: ObjectFlags::NONE,
            creator_user: owner.user_id(),
            creation_nonce: [86; 32],
            initial_content_root: None,
        };
        let fobj = gen_spec.derive_object_id(domain);
        let mut frecs = Vec::with_capacity(1_001);
        let gpt = RecordPlaintextV1::genesis(
            StorageEpoch(1),
            gen_spec,
            None,
            BoundedCanonicalSet::empty(),
        )
        .expect("gpt");
        let grec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object: fobj,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::empty(),
            },
            &gpt,
            &secret,
            ObjectNonce::from_bytes([1; 24]),
            &dev,
        )
        .expect("grec");
        let mut prev = grec.record_id();
        frecs.push(OpenedRecord {
            record_id: prev,
            signed: grec,
            plaintext: gpt,
            causal_height: 0,
            scope: RefScope::Object,
        });
        for i in 0..1_000usize {
            let pt = RecordPlaintextV1::append(
                StorageEpoch(1),
                None,
                RecordPayloadV1::Inline(InlinePayload::new(vec![b'a'; 1024]).expect("in")),
                BoundedCanonicalSet::empty(),
            )
            .expect("pt");
            let mut nonce = [0u8; 24];
            nonce[0..8].copy_from_slice(&(i as u64 + 2).to_le_bytes());
            let rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: fobj,
                    author: dev.device_ref(),
                    policy_phase: phase,
                    parents: BoundedCanonicalSet::singleton(prev).expect("p"),
                },
                &pt,
                &secret,
                ObjectNonce::from_bytes(nonce),
                &dev,
            )
            .expect("rec");
            prev = rec.record_id();
            frecs.push(OpenedRecord {
                record_id: prev,
                signed: rec,
                plaintext: pt,
                causal_height: (i + 1) as u64,
                scope: RefScope::Object,
            });
        }
        frecs.reverse();
        let t0 = Instant::now();
        let fp = project_file(&frecs);
        assert!(fp.current_record().is_some());
        rows.push(BenchRow::from_ops(
            "projectors",
            "project_file_rev_n1000",
            1_000,
            t0.elapsed().as_secs_f64(),
        ));
    }

    async fn bench_vfs_end_to_end(rows: &mut Vec<BenchRow>) {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(404, 1_700_000_000_000));
        let owner = UserIdentity::from_seed([90; 32]);
        let dev = DeviceIdentity::from_seed(owner.user_id(), [91; 32]);
        let local = LocalNode::boot_from_store(
            dev.clone(),
            hub.register_endpoint(EndpointId::from_bytes([90; 32])),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([92; 32])),
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot");
        let uc = UserControlRecordV1::sign(
            &owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: dev.device_id(),
                hpke_pubkey: dev.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("uc");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("fabric");
        let os = space_os::SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricFacade>);
        let domain = AccessDomainId::from_bytes([0x71; 32]);
        let space = os
            .create_space(domain, "VfsBench", "/", BTreeMap::new(), [0x72; 32])
            .await
            .expect("space");
        let vfs = SpaceVfsBackend::new(
            Arc::clone(&fabric) as Arc<dyn FabricFacade>,
            domain,
            space.files_dir,
        );

        // 1. AppendLog 200 messages + read_log page(50) x 20
        let log_path = VfsPath::parse("/chat.log").expect("p");
        vfs.create_log(&log_path, VfsLogFlags::EMPTY)
            .await
            .expect("create log");
        let t0 = Instant::now();
        for i in 0..200u64 {
            vfs.append_log(&log_path, format!("hello message #{i}").as_bytes())
                .await
                .expect("append");
        }
        rows.push(BenchRow::from_ops(
            "vfs",
            "vfs_append_log_200",
            200,
            t0.elapsed().as_secs_f64(),
        ));

        let t0 = Instant::now();
        for _ in 0..20 {
            let page = vfs
                .read_log(&log_path, None, 50, VfsLogReadDirection::Backward)
                .await
                .expect("read log");
            assert_eq!(page.events.len(), 50);
        }
        rows.push(BenchRow::from_ops(
            "vfs",
            "vfs_read_log_page50_of_200",
            20,
            t0.elapsed().as_secs_f64(),
        ));

        // 2. Directory with 80 files -> readdir x 10 + nested walk/stat x 50
        let dir_path = VfsPath::parse("/docs").expect("p");
        vfs.mkdir(&dir_path).await.expect("mkdir");
        for i in 0..80u64 {
            let p = VfsPath::parse(&format!("/docs/doc_{i:03}.txt")).expect("p");
            vfs.write(&p, format!("document content #{i}").as_bytes())
                .await
                .expect("write");
        }

        let t0 = Instant::now();
        for _ in 0..10 {
            let entries = vfs.readdir(&dir_path).await.expect("readdir");
            assert_eq!(entries.len(), 80);
        }
        rows.push(BenchRow::from_ops(
            "vfs",
            "vfs_readdir_80_files",
            10,
            t0.elapsed().as_secs_f64(),
        ));

        let deep_file = VfsPath::parse("/docs/doc_042.txt").expect("p");
        let t0 = Instant::now();
        for _ in 0..50 {
            let st = vfs.stat(&deep_file).await.expect("stat");
            std::hint::black_box(st.size);
        }
        rows.push(BenchRow::from_ops(
            "vfs",
            "vfs_stat_in_80_file_dir",
            50,
            t0.elapsed().as_secs_f64(),
        ));

        // Also benchmark LocalNode::get_record_async & domain_owns_blob_chunk_async across 80+ objects
        let last_rid = local
            .domain_record_ids_in_scope_async(domain, None)
            .await
            .expect("ids")
            .into_iter()
            .next_back()
            .expect("at least one record");
        let t0 = Instant::now();
        for _ in 0..500 {
            let found = local
                .get_record_async(domain, last_rid)
                .await
                .expect("get_record");
            assert!(found.is_some());
        }
        rows.push(BenchRow::from_ops(
            "substrate",
            "get_record_80_objects",
            500,
            t0.elapsed().as_secs_f64(),
        ));

        let missing_chunk = BlobChunkId::from_bytes([0xEE; 32]);
        let t0 = Instant::now();
        for _ in 0..500 {
            let owned = local
                .domain_owns_blob_chunk_async(domain, missing_chunk)
                .await
                .expect("owns");
            assert!(!owned);
        }
        rows.push(BenchRow::from_ops(
            "substrate",
            "domain_owns_blob_chunk_80_objs",
            500,
            t0.elapsed().as_secs_f64(),
        ));

        // 3. LocalFsBackend 100 writes + 100 readdir
        let local_fs =
            LocalFsBackend::new(Arc::clone(&fabric) as Arc<dyn FabricFacade>, "bench_local");
        let ldir = VfsPath::parse("/cache").expect("p");
        local_fs.mkdir(&ldir).await.expect("mkdir local");
        let t0 = Instant::now();
        for i in 0..100u64 {
            let p = VfsPath::parse(&format!("/cache/item_{i:03}.json")).expect("p");
            local_fs
                .write(&p, format!("{{\"i\":{i}}}").as_bytes())
                .await
                .expect("write local");
        }
        rows.push(BenchRow::from_ops(
            "vfs",
            "local_fs_write_100_files",
            100,
            t0.elapsed().as_secs_f64(),
        ));

        let t0 = Instant::now();
        for _ in 0..100 {
            let entries = local_fs.readdir(&ldir).await.expect("readdir local");
            assert_eq!(entries.len(), 100);
        }
        rows.push(BenchRow::from_ops(
            "vfs",
            "local_fs_readdir_100_files",
            100,
            t0.elapsed().as_secs_f64(),
        ));
    }

    async fn bench_bigdata_scaling(rows: &mut Vec<BenchRow>) {
        // 1. Real SQLite disk Group Commit (`admit_record_batch` of 300 records in 1 fsync)
        //    + Normalized KV Cold Boot + Bounded LRU Cold Read under tight `CachePolicy`.
        {
            let dir = TempDirGuard::new("bigdata-group-commit");
            let sqlite = Arc::new(SqliteRawStore::open(&dir.path).expect("open sqlite"));
            let hub = InMemoryNetHub::new();
            let env = Arc::new(DeterministicEnv::new(401, 1_700_000_000_000));
            let owner = UserIdentity::from_seed([41; 32]);
            let dev = DeviceIdentity::from_seed(owner.user_id(), [141; 32]);
            let node = LocalNode::boot_from_store(
                dev.clone(),
                hub.register_endpoint(EndpointId::from_bytes([41; 32])),
                sqlite,
                Arc::new(InMemoryKey::from_seed([42; 32])),
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("boot sqlite");
            let uc = UserControlRecordV1::sign(
                &owner,
                0,
                UserControlOp::AuthorizeDevice {
                    device: dev.device_id(),
                    hpke_pubkey: dev.hpke_public_key(),
                },
            );
            node.apply_user_control(uc).await.expect("uc");
            let domain = AccessDomainId::from_bytes([0xB1; 32]);
            let secret = PhaseSecret::from_bytes([0xB2; 32]);
            let dc0 = DomainControlRecordV1::sign_with_seal_and_commit(
                domain,
                BoundedCanonicalSet::empty(),
                0,
                0,
                None,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain,
                        topology: DomainTopology::Root,
                        founder: owner.user_id(),
                    },
                    initial_members: BTreeMap::new(),
                },
                None,
                Some(derive_phase_secret_commit(domain, &secret)),
                &dev,
            );
            let phase = node.apply_domain_control(dc0).await.expect("dc0");
            node.register_phase_secret(domain, phase, secret.clone())
                .await
                .expect("sec");

            let obj_spec = ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_LOG).expect("type"),
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                dag_policy: DagPolicy::author_chained(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: owner.user_id(),
                creation_nonce: [0xB3; 32],
                initial_content_root: None,
            };
            let obj_id = obj_spec.derive_object_id(domain);
            let gen_pt = RecordPlaintextV1::genesis(
                StorageEpoch(1),
                obj_spec,
                None,
                BoundedCanonicalSet::empty(),
            )
            .expect("gen pt");
            let gen_rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: obj_id,
                    author: dev.device_ref(),
                    policy_phase: phase,
                    parents: BoundedCanonicalSet::empty(),
                },
                &gen_pt,
                &secret,
                ObjectNonce::from_bytes([1; 24]),
                &dev,
            )
            .expect("gen");
            let mut prev_id = gen_rec.record_id();
            node.admit_record_with_fabric_ops(gen_rec, AdmissionOrigin::Local, Vec::new())
                .await
                .expect("admit gen");

            node.set_cache_policy(CachePolicy {
                max_cached_objects: 4_096,
                max_cached_records: 16_384,
            })
            .expect("set baseline cache policy");

            let mut all_rids = Vec::with_capacity(2_000);
            let mut batch = Vec::with_capacity(300);
            for i in 0..300u64 {
                let subkey = SubkeyClaimV1 {
                    owner_user: owner.user_id(),
                    nonce: seed32(0xB4, i),
                };
                let body = LogPayloadV1::AppendEvent {
                    event_subkey: subkey,
                    body: vec![b'z'; 512],
                }
                .to_canonical_bytes();
                let pt = RecordPlaintextV1::append(
                    StorageEpoch(1),
                    Some(subkey),
                    RecordPayloadV1::Inline(InlinePayload::new(body).expect("in")),
                    BoundedCanonicalSet::empty(),
                )
                .expect("pt");
                let mut nonce = [0u8; 24];
                nonce[0..8].copy_from_slice(&(i + 2).to_le_bytes());
                let rec = SignedRecordV1::seal_and_sign(
                    RecordContextV1 {
                        domain,
                        object: obj_id,
                        author: dev.device_ref(),
                        policy_phase: phase,
                        parents: BoundedCanonicalSet::singleton(prev_id).expect("parent"),
                    },
                    &pt,
                    &secret,
                    ObjectNonce::from_bytes(nonce),
                    &dev,
                )
                .expect("rec");
                prev_id = rec.record_id();
                all_rids.push(prev_id);
                batch.push(rec);
            }

            let t0 = Instant::now();
            node.admit_record_batch(batch, AdmissionOrigin::Local, Vec::new())
                .await
                .expect("group commit batch 300");
            rows.push(BenchRow::from_ops(
                "bigdata",
                "sqlite_group_commit_batch_300",
                300,
                t0.elapsed().as_secs_f64(),
            ));

            // Append 1,700 more records (2,000 total) to measure cold boot + disk-backed LRU reads!
            let mut extra_batch = Vec::with_capacity(1_700);
            for i in 300..2_000u64 {
                let subkey = SubkeyClaimV1 {
                    owner_user: owner.user_id(),
                    nonce: seed32(0xB4, i),
                };
                let body = LogPayloadV1::AppendEvent {
                    event_subkey: subkey,
                    body: vec![b'z'; 512],
                }
                .to_canonical_bytes();
                let pt = RecordPlaintextV1::append(
                    StorageEpoch(1),
                    Some(subkey),
                    RecordPayloadV1::Inline(InlinePayload::new(body).expect("in")),
                    BoundedCanonicalSet::empty(),
                )
                .expect("pt");
                let mut nonce = [0u8; 24];
                nonce[0..8].copy_from_slice(&(i + 2).to_le_bytes());
                let rec = SignedRecordV1::seal_and_sign(
                    RecordContextV1 {
                        domain,
                        object: obj_id,
                        author: dev.device_ref(),
                        policy_phase: phase,
                        parents: BoundedCanonicalSet::singleton(prev_id).expect("parent"),
                    },
                    &pt,
                    &secret,
                    ObjectNonce::from_bytes(nonce),
                    &dev,
                )
                .expect("rec");
                prev_id = rec.record_id();
                all_rids.push(prev_id);
                extra_batch.push(rec);
            }
            node.admit_record_batch(extra_batch, AdmissionOrigin::Local, Vec::new())
                .await
                .expect("admit 1700 more");
            drop(node);

            // Cold boot from real SQLite disk with 2,000 normalized KV record rows (metadata-only boot)
            let sqlite_boot = Arc::new(SqliteRawStore::open(&dir.path).expect("reopen sqlite"));
            let t0 = Instant::now();
            let booted = LocalNode::boot_from_store(
                dev.clone(),
                hub.register_endpoint(EndpointId::from_bytes([42; 32])),
                sqlite_boot,
                Arc::new(InMemoryKey::from_seed([42; 32])),
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("cold boot 2000");
            std::hint::black_box(
                booted
                    .domain_record_ids_in_scope_async(domain, None)
                    .await
                    .expect("ids")
                    .len(),
            );
            rows.push(BenchRow::from_ops(
                "bigdata",
                "sqlite_cold_boot_2000rec",
                1,
                t0.elapsed().as_secs_f64(),
            ));

            // Constrain LRU read cache to exercise real disk-backed point reads across 2,000 persisted rows
            booted
                .set_cache_policy(CachePolicy {
                    max_cached_objects: 1,
                    max_cached_records: 32,
                })
                .expect("set tight cache policy");
            let lru_reads = 200u64;
            let t0 = Instant::now();
            for i in 0..lru_reads {
                let rid = all_rids[((i as usize) * 10) % all_rids.len()];
                let rec = booted
                    .get_record_async(domain, rid)
                    .await
                    .expect("lru disk read");
                assert!(rec.is_some());
            }
            rows.push(BenchRow::from_ops(
                "bigdata",
                "sqlite_lru_cold_read_2000rec",
                lru_reads,
                t0.elapsed().as_secs_f64(),
            ));
            drop(booted);
        }

        // 2. Large-file Merkle B-Tree Manifest (height-2 over 140 chunks: 128 + 12 leaf branches + root):
        //    200 random 4 KiB point reads via O(log_128 N) branch traversal.
        {
            let domain = AccessDomainId::from_bytes([0xC1; 32]);
            let phase = DomainControlId::from_bytes([0xC2; 32]);
            let secret = PhaseSecret::from_bytes([0xC3; 32]);
            let index = DomainIndexKey::derive_from_phase_secret(domain, &secret);
            let chunk_plain = vec![0x5Au8; 64 * 1024];
            let SealedChunk::Fresh {
                object: data_obj,
                descriptor: base_desc,
            } = seal_chunk(
                &index,
                phase,
                &chunk_plain,
                BlobCompressionPolicy::Off,
                |_| None,
                [0xC4; 32],
                ObjectNonce::from_bytes([0xC5; 24]),
            )
            .expect("seal data chunk")
            else {
                panic!("expected fresh chunk");
            };
            let mut store: BTreeMap<BlobChunkId, CipherObjectV1> = BTreeMap::new();
            store.insert(base_desc.chunk_id(), data_obj);

            let leaf1_node = ManifestBranchNodeV1::Leaf(vec![base_desc.clone(); 128]);
            let (leaf1_obj, leaf1_ref) = seal_manifest_branch(
                domain,
                &leaf1_node,
                seed32(0xC6, 1),
                ObjectNonce::from_bytes([1; 24]),
            )
            .expect("seal leaf1");
            store.insert(leaf1_ref.chunk_id(), leaf1_obj);

            let leaf2_node = ManifestBranchNodeV1::Leaf(vec![base_desc; 12]);
            let (leaf2_obj, leaf2_ref) = seal_manifest_branch(
                domain,
                &leaf2_node,
                seed32(0xC6, 2),
                ObjectNonce::from_bytes([2; 24]),
            )
            .expect("seal leaf2");
            store.insert(leaf2_ref.chunk_id(), leaf2_obj);

            let root_node = ManifestBranchNodeV1::Internal(vec![leaf1_ref, leaf2_ref]);
            let (root_obj, root_ref) = seal_manifest_branch(
                domain,
                &root_node,
                seed32(0xC6, 3),
                ObjectNonce::from_bytes([3; 24]),
            )
            .expect("seal root");
            store.insert(root_ref.chunk_id(), root_obj);

            let blob_ref = BlobRef::from_tree(domain, root_ref).expect("btree blob ref");
            assert!(blob_ref.tree_root().is_some());

            let reads = 200u64;
            let t0 = Instant::now();
            for i in 0..reads {
                let offset = ((i * 37) % 140) * (64 * 1024) + 1024;
                let slice = replica_kernel::read_blob_range(
                    &blob_ref,
                    offset,
                    4096,
                    |_| Some(index.clone()),
                    |cid| store.get(&cid).cloned(),
                )
                .expect("btree read");
                std::hint::black_box(slice.len());
            }
            rows.push(BenchRow::from_ops(
                "bigdata",
                "btree_manifest_4k_rand_read_h2",
                reads,
                t0.elapsed().as_secs_f64(),
            ));
        }

        // 3. RBSR Negentropy Delta Sync (4,512 total records, 12-record delta between two FabricNodes).
        {
            let hub = InMemoryNetHub::new();
            let env = Arc::new(DeterministicEnv::new(403, 1_700_000_000_000));
            let alice_u = UserIdentity::from_seed([51; 32]);
            let alice_d = DeviceIdentity::from_seed(alice_u.user_id(), [151; 32]);
            let bob_u = UserIdentity::from_seed([52; 32]);
            let bob_d = DeviceIdentity::from_seed(bob_u.user_id(), [152; 32]);
            let alice_ep = EndpointId::from_bytes([51; 32]);
            let bob_ep = EndpointId::from_bytes([52; 32]);

            let alice = boot_with_ports(
                alice_d.clone(),
                StorageClass::AlwaysOn,
                BootstrapNet::Custom(hub.register_endpoint(alice_ep)),
                Arc::new(InMemoryRawStore::new()),
                Arc::new(InMemoryKey::from_seed([51; 32])),
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("boot alice");
            let bob = boot_with_ports(
                bob_d.clone(),
                StorageClass::AlwaysOn,
                BootstrapNet::Custom(hub.register_endpoint(bob_ep)),
                Arc::new(InMemoryRawStore::new()),
                Arc::new(InMemoryKey::from_seed([52; 32])),
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("boot bob");
            let uc_a = UserControlRecordV1::sign(
                &alice_u,
                0,
                UserControlOp::AuthorizeDevice {
                    device: alice_d.device_id(),
                    hpke_pubkey: alice_d.hpke_public_key(),
                },
            );
            let uc_b = UserControlRecordV1::sign(
                &bob_u,
                0,
                UserControlOp::AuthorizeDevice {
                    device: bob_d.device_id(),
                    hpke_pubkey: bob_d.hpke_public_key(),
                },
            );
            for n in [&alice, &bob] {
                n.local.apply_user_control(uc_a.clone()).await.expect("uca");
                n.local.apply_user_control(uc_b.clone()).await.expect("ucb");
            }
            let domain = AccessDomainId::from_bytes([0xD1; 32]);
            let secret = PhaseSecret::from_bytes([0xD2; 32]);
            let mut init_members = BTreeMap::new();
            init_members.insert(bob_u.user_id(), GrantableRole::Editor);
            let dc0 = DomainControlRecordV1::sign_with_seal_and_commit(
                domain,
                BoundedCanonicalSet::empty(),
                0,
                0,
                None,
                DomainControlOp::Genesis {
                    spec: DomainGenesisV1 {
                        domain,
                        topology: DomainTopology::Root,
                        founder: alice_u.user_id(),
                    },
                    initial_members: init_members,
                },
                None,
                Some(derive_phase_secret_commit(domain, &secret)),
                &alice_d,
            );
            let phase = dc0.control_id();
            for n in [&alice, &bob] {
                n.local.apply_domain_control(dc0.clone()).await.expect("dc");
                n.local
                    .register_phase_secret(domain, phase, secret.clone())
                    .await
                    .expect("sec");
            }

            let spec = ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_LOG).expect("type"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice_u.user_id(),
                creation_nonce: [0xD3; 32],
                initial_content_root: None,
            };
            let oid = spec.derive_object_id(domain);
            let gen_pt = RecordPlaintextV1::genesis(
                StorageEpoch(1),
                spec,
                None,
                BoundedCanonicalSet::empty(),
            )
            .expect("gen");
            let gen_rec = SignedRecordV1::seal_and_sign(
                RecordContextV1 {
                    domain,
                    object: oid,
                    author: alice_d.device_ref(),
                    policy_phase: phase,
                    parents: BoundedCanonicalSet::empty(),
                },
                &gen_pt,
                &secret,
                ObjectNonce::from_bytes([1; 24]),
                &alice_d,
            )
            .expect("gen rec");
            let mut prev = gen_rec.record_id();
            let mut all_recs = Vec::with_capacity(4_512);
            all_recs.push(gen_rec);
            for i in 1u64..4_512 {
                let pt = RecordPlaintextV1::append(
                    StorageEpoch(1),
                    None,
                    RecordPayloadV1::Inline(
                        InlinePayload::from_slice(format!("rbsr-bench-{i}").as_bytes())
                            .expect("in"),
                    ),
                    BoundedCanonicalSet::empty(),
                )
                .expect("pt");
                let mut nonce = [0u8; 24];
                nonce[0..8].copy_from_slice(&(i + 2).to_le_bytes());
                let rec = SignedRecordV1::seal_and_sign(
                    RecordContextV1 {
                        domain,
                        object: oid,
                        author: alice_d.device_ref(),
                        policy_phase: phase,
                        parents: BoundedCanonicalSet::singleton(prev).expect("p"),
                    },
                    &pt,
                    &secret,
                    ObjectNonce::from_bytes(nonce),
                    &alice_d,
                )
                .expect("rec");
                prev = rec.record_id();
                all_recs.push(rec);
            }
            alice
                .local
                .admit_record_batch(all_recs.clone(), AdmissionOrigin::Local, Vec::new())
                .await
                .expect("alice 4512");
            bob.local
                .admit_record_batch(
                    all_recs[..4_500].to_vec(),
                    AdmissionOrigin::Local,
                    Vec::new(),
                )
                .await
                .expect("bob 4500");

            let t0 = Instant::now();
            bob.fabric
                .sync_with_peer(alice_ep, domain)
                .await
                .expect("rbsr delta sync");
            rows.push(BenchRow::from_ops(
                "bigdata",
                "rbsr_delta_sync_4512_d12",
                12,
                t0.elapsed().as_secs_f64(),
            ));
            alice.shutdown().await;
            bob.shutdown().await;
        }

        // 4. Sharded HPKE Key Distribution Tree (10,000 recipients -> 157 shards, depth-2 16-ary Merkle):
        //    Tree seal time + single-member O(log S) lookup, Merkle proof verify, and HPKE open x 200.
        {
            let dom = AccessDomainId::from_bytes([0xE1; 32]);
            let secret = PhaseSecret::from_bytes([0xE2; 32]);
            let commit = derive_phase_secret_commit(dom, &secret);
            let mut recipients = Vec::with_capacity(10_000);
            let sample_user = node_substrate::UserId::from_bytes(seed32(0xE3, 2_500));
            let sample_dev = DeviceIdentity::from_seed(sample_user, seed32(0xE4, 2_500));
            for u_idx in 0u64..5_000 {
                let u = node_substrate::UserId::from_bytes(seed32(0xE3, u_idx));
                for d_idx in 0u8..2 {
                    if u_idx == 2_500 && d_idx == 0 {
                        recipients.push((sample_dev.device_ref(), sample_dev.hpke_public_key()));
                    } else {
                        let hpke = HpkeKeyPair::from_seed(seed32(0xE4 + d_idx, u_idx));
                        recipients.push((
                            node_substrate::DeviceRef {
                                user: u,
                                device: node_substrate::DeviceId::from_bytes(seed32(
                                    0xE6 + d_idx,
                                    u_idx,
                                )),
                            },
                            hpke.public_key(),
                        ));
                    }
                }
            }

            let parents_digest = derive_parents_digest(&[DomainControlId::from_bytes([0xE0; 32])]);
            let mut eph_ctr = 0u64;
            let t0 = Instant::now();
            let sealed = seal_sharded_key_distribution(
                dom,
                parents_digest,
                0,
                &secret,
                commit,
                &recipients,
                || {
                    eph_ctr += 1;
                    seed32(0xE9, eph_ctr)
                },
            )
            .expect("seal 10k");
            rows.push(BenchRow::from_ops(
                "bigdata",
                "sharded_hpke_seal_10k_recips",
                10_000,
                t0.elapsed().as_secs_f64(),
            ));

            let KeyDistributionPayloadV1::External {
                plan_root,
                shards_root,
                ..
            } = sealed.payload
            else {
                panic!("expected External");
            };
            let open_iters = 200u64;
            let t0 = Instant::now();
            for _ in 0..open_iters {
                let idx = sealed
                    .shards
                    .binary_search_by(|(s, _)| {
                        if sample_dev.user_id() < s.first_user() {
                            std::cmp::Ordering::Greater
                        } else if sample_dev.user_id() > s.last_user() {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .expect("shard idx");
                let (shard, proof) = &sealed.shards[idx];
                let sec = open_key_distribution_shard(
                    &sample_dev,
                    dom,
                    parents_digest,
                    0,
                    commit,
                    plan_root,
                    shards_root,
                    shard,
                    proof,
                )
                .expect("open");
                std::hint::black_box(sec);
            }
            rows.push(BenchRow::from_ops(
                "bigdata",
                "sharded_hpke_open_1_of_10k",
                open_iters,
                t0.elapsed().as_secs_f64(),
            ));
        }
    }

    pub(super) fn run() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let mut rows: Vec<BenchRow> = Vec::new();
        bench_crypto_and_blob(&mut rows);
        bench_kernel_scaling(&mut rows);
        bench_projectors(&mut rows);
        rt.block_on(async {
            Box::pin(bench_substrate_and_sqlite(&mut rows)).await;
            Box::pin(bench_fabric_sync_and_drop(&mut rows)).await;
            Box::pin(bench_vfs_end_to_end(&mut rows)).await;
            Box::pin(bench_bigdata_scaling(&mut rows)).await;
        });

        println!(
            "\n{:<12} {:<36} {:>10} {:>12} {:>14}",
            "SUITE", "BENCHMARK", "TOTAL(ms)", "LATENCY(us)", "THROUGHPUT"
        );
        println!("{}", "-".repeat(88));
        for r in &rows {
            println!(
                "{:<12} {:<36} {:>10.2} {:>12.1} {:>10.1} {}",
                r.suite, r.name, r.total_ms, r.per_op_us, r.throughput, r.unit
            );
        }

        if let Ok(path) = std::env::var("PERF_JSON_OUT") {
            let json_rows: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "suite": r.suite,
                        "name": r.name,
                        "scale": r.scale,
                        "total_ms": r.total_ms,
                        "per_op_us": r.per_op_us,
                        "throughput": r.throughput,
                        "unit": r.unit,
                    })
                })
                .collect();
            let doc = serde_json::json!({ "benchmarks": json_rows });
            std::fs::write(&path, serde_json::to_string_pretty(&doc).expect("json"))
                .expect("write PERF_JSON_OUT");
            println!("\nSaved JSON report to {path}");
        }
    }
}
