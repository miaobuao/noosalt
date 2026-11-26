//! Stage 3 Deterministic Multi-Node DST Chaos & Scale Verification Suite
//! (LayeredKernel Hard Acceptance Standard: identical seed + schedule => bit-identical output;
//! Assertion #8: > 256 concurrent tips full pagination).
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use bytes::Bytes;
use chacha20::ChaCha20Rng;
use chacha20::rand_core::{Rng, SeedableRng};
use n0_future::task::{AbortOnDropHandle, spawn};
use node_bootstrap::{BootstrapNet, boot_with_ports};
use node_substrate::hal::{EnvPort, KeyPort, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{
    DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawNet, InMemoryRawStore,
};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BlobChunkId, BlobCompressionPolicy, BlobCompressionV1,
    BoundedCanonicalSet, DagPolicy, DeviceIdentity, DomainControlId, DomainControlOp,
    DomainVisibility, EndpointId, GcStepOutcome, GrantableRole, InlinePayload, LocalNode,
    ObjectFlags, ObjectGenesisV1, ObjectId, RecordBodyV1, RecordId, RecordPayloadV1,
    RetentionPinRequest, RetentionRef, TipsPageLimit, TipsQuery, TypeId, UserControlOp,
    UserControlRecordV1, UserId, UserIdentity, WritePolicy,
};
use peer_fabric::{
    AppendRecordRequest, DomainGenesisSpec, DropEnvelopeV1, DropTtlMs, EphemeralChannel,
    EphemeralPayload, EphemeralPublishRequest, EphemeralTarget, FabricEvent, FabricFacade,
    FabricNode, PeerCaps, ProtocolFlags, StorageClass, derive_domain_drop_bucket,
};
use space_os::{NodeFlags, SpaceOs};
use space_vfs::{VfsCapability, VfsPath};

fn all_vfs_caps() -> BTreeSet<VfsCapability> {
    [
        VfsCapability::Read,
        VfsCapability::Write,
        VfsCapability::Create,
        VfsCapability::Delete,
        VfsCapability::List,
    ]
    .into_iter()
    .collect()
}

struct SimNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    env: Arc<DeterministicEnv>,
    net: Arc<InMemoryRawNet>,
    store: InMemoryRawStore,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    os: Arc<SpaceOs>,
    _stream_task: AbortOnDropHandle<()>,
}

async fn boot_dst_sim_node(
    device: DeviceIdentity,
    sc: StorageClass,
    net: Arc<InMemoryRawNet>,
    store: InMemoryRawStore,
    key_seed: [u8; 32],
    env: Arc<DeterministicEnv>,
) -> (
    Arc<LocalNode>,
    Arc<FabricNode>,
    Arc<SpaceOs>,
    AbortOnDropHandle<()>,
) {
    let local = LocalNode::boot_from_store(
        device,
        Arc::clone(&net) as Arc<dyn RawNetPort>,
        Arc::new(store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
        env as Arc<dyn EnvPort>,
    )
    .await
    .expect("boot dst local");
    let caps = PeerCaps::new(
        sc,
        NonZeroU32::new(48 * 1024).expect("nz"),
        ProtocolFlags::V1,
    );
    let fabric = FabricNode::boot(Arc::clone(&local), caps)
        .await
        .expect("boot dst fabric");
    // Only spawn synchronous request/response stream accept loop; mesh event delivery is driven
    // 100% explicitly by `pump_mesh_events_deterministically` under the seeded PRNG!
    let stream_task = AbortOnDropHandle::new(spawn(Arc::clone(&fabric).run_stream_accept_loop()));
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricFacade>);
    (local, fabric, os, stream_task)
}

/// Deterministic DST event scheduler: collects queued mesh events across all 5 nodes and
/// delivers them in PRNG-shuffled (seeded) order with ZERO Tokio task-scheduler nondeterminism!
async fn pump_mesh_events_deterministically(nodes: &[SimNode], rng: &mut ChaCha20Rng) {
    for _round in 0..8 {
        let mut pending = Vec::new();
        for (idx, n) in nodes.iter().enumerate() {
            while let Some(ev) = n.net.try_pop_mesh_event() {
                pending.push((idx, ev));
            }
        }
        if pending.is_empty() {
            break;
        }
        for i in (1..pending.len()).rev() {
            let j = (rng.next_u32() as usize) % (i + 1);
            pending.swap(i, j);
        }
        for (idx, ev) in pending {
            let _ = nodes[idx].fabric.process_mesh_event(ev).await;
        }
    }
}

/// Continuous global black-box Invariant Oracle for DST clusters.
/// Runs across ALL nodes after EVERY chaos step so any safety/security drift under arbitrary
/// partitions, crashes, GC sweeps, wall-clock jumps, revocations, or Byzantine probes fails fast.
struct ClusterOracleConfig {
    domains: Vec<AccessDomainId>,
    viewer_users: BTreeSet<UserId>,
    manager_or_owner_users: BTreeSet<UserId>,
    managers_only_objects: BTreeSet<(AccessDomainId, ObjectId)>,
    author_only_objects: BTreeMap<(AccessDomainId, ObjectId), UserId>,
    no_compression_objects: BTreeSet<(AccessDomainId, ObjectId)>,
    revoked_from_phase: BTreeMap<(AccessDomainId, UserId), DomainControlId>,
    pinned_chunks: Vec<(usize, RecordId, BlobChunkId)>,
}

async fn assert_cluster_invariants(nodes: &[SimNode], cfg: &ClusterOracleConfig, step_label: &str) {
    for (node_idx, node) in nodes.iter().enumerate() {
        for &domain in &cfg.domains {
            let Ok(Some(dom_state)) = node.local.domain_state(domain) else {
                continue;
            };
            let records = node
                .local
                .domain_records(domain)
                .expect("oracle domain_records");

            // Map each control_id -> chain index so we can enforce post-revocation exclusion.
            let phase_index: BTreeMap<DomainControlId, usize> = dom_state
                .control_records()
                .enumerate()
                .map(|(i, dc)| (dc.control_id(), i))
                .collect();

            for rec in &records {
                // O-1: Cryptographic outer signature MUST hold on every admitted record.
                assert!(
                    rec.verify_outer_signature().is_ok(),
                    "Oracle[{step_label}] Node {node_idx}: admitted record {:?} failed outer signature",
                    rec.record_id()
                );

                let author = rec.context.author.user;
                let key = (domain, rec.context.object);

                // O-2: Viewers MUST NEVER author any admitted record in any domain.
                assert!(
                    !cfg.viewer_users.contains(&author),
                    "Oracle[{step_label}] Node {node_idx}: Viewer {author:?} authored admitted record {:?}",
                    rec.record_id()
                );

                // O-3: Object WritePolicy (ManagersOnly / AuthorOnly) MUST NEVER be violated.
                if cfg.managers_only_objects.contains(&key) {
                    assert!(
                        cfg.manager_or_owner_users.contains(&author),
                        "Oracle[{step_label}] Node {node_idx}: non-manager {author:?} authored ManagersOnly object {key:?}"
                    );
                }
                if let Some(&creator) = cfg.author_only_objects.get(&key) {
                    assert!(
                        author == creator || cfg.manager_or_owner_users.contains(&author),
                        "Oracle[{step_label}] Node {node_idx}: unauthorized {author:?} authored AuthorOnly object {key:?}"
                    );
                }

                // O-4: Revoked users MUST NEVER author records in any phase >= revocation phase.
                if let Some(&rev_phase) = cfg.revoked_from_phase.get(&(domain, author))
                    && let (Some(&rec_idx), Some(&rev_idx)) = (
                        phase_index.get(&rec.context.policy_phase),
                        phase_index.get(&rev_phase),
                    )
                {
                    assert!(
                        rec_idx < rev_idx,
                        "Oracle[{step_label}] Node {node_idx}: revoked user {author:?} authored record {:?} at phase idx {rec_idx} >= revocation idx {rev_idx}",
                        rec.record_id()
                    );
                }

                // O-5: External(BlobRef) retention binding, same-domain chunks, and NO_COMPRESSION.
                if let Ok(Some(opened)) = node.fabric.get_record(domain, rec.record_id()).await {
                    let payload = match opened.plaintext.body() {
                        RecordBodyV1::Genesis {
                            initial_payload, ..
                        } => initial_payload.as_ref(),
                        RecordBodyV1::Append { payload } => Some(payload),
                    };
                    if let Some(RecordPayloadV1::External(blob)) = payload {
                        assert!(
                            blob.validate().is_ok(),
                            "Oracle[{step_label}] Node {node_idx}: admitted External BlobRef failed validate()"
                        );
                        assert!(
                            opened
                                .plaintext
                                .retained_refs()
                                .iter()
                                .any(|r| matches!(r, RetentionRef::Blob(b) if b == blob)),
                            "Oracle[{step_label}] Node {node_idx}: External BlobRef missing from retained_refs"
                        );
                        if cfg.no_compression_objects.contains(&key) {
                            for c in blob.chunks() {
                                assert_eq!(
                                    c.compression(),
                                    BlobCompressionV1::None,
                                    "Oracle[{step_label}] Node {node_idx}: NO_COMPRESSION object {key:?} admitted compressed chunk!"
                                );
                            }
                        }
                    }
                    if cfg.no_compression_objects.contains(&key) {
                        for r in opened.plaintext.retained_refs().iter() {
                            if let RetentionRef::Blob(b) = r {
                                for c in b.chunks() {
                                    assert_eq!(
                                        c.compression(),
                                        BlobCompressionV1::None,
                                        "Oracle[{step_label}] Node {node_idx}: NO_COMPRESSION object {key:?} retained compressed chunk!"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // O-6: Active monotonic RetentionPins MUST survive wall-clock jumps, crashes, and GC sweeps.
    for &(node_idx, pin_id, chunk_id) in &cfg.pinned_chunks {
        assert!(
            nodes[node_idx]
                .local
                .is_retention_pin_active(pin_id)
                .expect("pin active"),
            "Oracle[{step_label}] Node {node_idx}: active RetentionPin {pin_id:?} expired prematurely!"
        );
        assert!(
            nodes[node_idx]
                .local
                .get_raw_blob_chunk(chunk_id)
                .await
                .expect("raw chunk")
                .is_some(),
            "Oracle[{step_label}] Node {node_idx}: pinned chunk {chunk_id:?} was evicted by GC!"
        );
    }
}

async fn run_dst_chaos_scenario(seed: u64) -> Vec<u8> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let hub = InMemoryNetHub::new();

    let mut nodes: Vec<SimNode> = Vec::new();
    for i in 0u8..5 {
        let user = UserIdentity::from_seed([i.wrapping_add(1); 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [i.wrapping_add(51); 32]);
        let endpoint = EndpointId::from_bytes([i.wrapping_add(101); 32]);
        let env = Arc::new(DeterministicEnv::new(
            seed.wrapping_add(u64::from(i).wrapping_mul(1009)),
            1_700_000_000_000,
        ));
        let net = hub.register_endpoint(endpoint);
        let store = InMemoryRawStore::new();
        let sc = if i == 4 {
            StorageClass::AlwaysOn
        } else {
            StorageClass::Durable
        };
        let (local, fabric, os, stream_task) = boot_dst_sim_node(
            device.clone(),
            sc,
            Arc::clone(&net),
            store.clone(),
            [i.wrapping_add(201); 32],
            Arc::clone(&env),
        )
        .await;
        let uc = UserControlRecordV1::sign(
            &user,
            0,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("uc");
        nodes.push(SimNode {
            user,
            device,
            endpoint,
            env,
            net,
            store,
            local,
            fabric,
            os,
            _stream_task: stream_task,
        });
    }

    // Exchange all UserControls deterministically.
    for i in 0..nodes.len() {
        let ucs = nodes[i].local.all_user_controls().expect("ucs");
        for dst in &nodes {
            for uc in &ucs {
                dst.local
                    .apply_user_control(uc.clone())
                    .await
                    .expect("apply uc");
            }
        }
    }

    // Create shared Space domain with nodes 0..=3 as Editors/Owner and node 4 as AlwaysOn Viewer custodian.
    let domain = AccessDomainId::from_bytes([0xD5; 32]);
    let members = BTreeMap::from([
        (nodes[1].user.user_id(), GrantableRole::Editor),
        (nodes[2].user.user_id(), GrantableRole::Editor),
        (nodes[3].user.user_id(), GrantableRole::Editor),
        (nodes[4].user.user_id(), GrantableRole::Viewer),
    ]);
    let space = nodes[0]
        .os
        .create_space(domain, "Chaos Space", "/", members, [0xD6; 32])
        .await
        .expect("create chaos space");
    let dom = nodes[0]
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("ex");
    for n in &nodes {
        for dc in dom.control_records() {
            n.local.apply_domain_control(dc.clone()).await.expect("dc");
            let cid = dc.control_id();
            if let Some(sec) = nodes[0]
                .local
                .domain_phase_secret(domain, cid)
                .expect("sec")
            {
                n.local
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("reg sec");
            }
        }
        n.os.mount_space(domain, space.root_dir, VfsPath::parse("/").expect("r"));
        n.fabric.join_domain_topic(domain).await.expect("join");
    }

    // Pre-create shared AppendLog and 4 files so concurrent writers contend across partitions!
    let ns0 = nodes[0].os.open_process_namespace(all_vfs_caps());
    ns0.create_log(
        &VfsPath::parse("/events.log").expect("log"),
        NodeFlags::NONE,
    )
    .await
    .expect("create log");
    for idx in 0..4 {
        let p = VfsPath::parse(&format!("/doc-{idx}.txt")).expect("p");
        ns0.write_file(
            &p,
            format!("init-{idx}").as_bytes(),
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect("init file");
    }
    pump_mesh_events_deterministically(&nodes, &mut rng).await;
    for i in 1..nodes.len() {
        nodes[i]
            .fabric
            .sync_with_peer(nodes[0].endpoint, domain)
            .await
            .expect("initial sync");
    }

    let bucket = derive_domain_drop_bucket(domain, dom.head());
    let custodian_ep = nodes[4].endpoint;
    let mut active_partitions: BTreeSet<(usize, usize)> = BTreeSet::new();
    let oracle_cfg = ClusterOracleConfig {
        domains: vec![domain],
        viewer_users: [nodes[4].user.user_id()].into_iter().collect(),
        manager_or_owner_users: [nodes[0].user.user_id()].into_iter().collect(),
        managers_only_objects: BTreeSet::new(),
        author_only_objects: BTreeMap::new(),
        no_compression_objects: BTreeSet::new(),
        revoked_from_phase: BTreeMap::new(),
        pinned_chunks: Vec::new(),
    };

    // 80 deterministic chaos steps with continuous Global Invariant Oracle!
    for step in 0u32..80 {
        let delta = u64::from((rng.next_u32() % 400) + 50);
        for n in &nodes {
            n.env.advance_ms(delta);
        }

        let op = rng.next_u32() % 7;
        match op {
            0 | 1 => {
                let actor = (rng.next_u32() % 4) as usize;
                let file_idx = (rng.next_u32() % 4) as usize;
                let silent_drop = (rng.next_u32() % 2) == 0;
                if silent_drop {
                    for peer in &nodes {
                        if peer.endpoint != nodes[actor].endpoint {
                            hub.set_silent_gossip_drop(nodes[actor].endpoint, peer.endpoint, true);
                        }
                    }
                }
                let ns = nodes[actor].os.open_process_namespace(all_vfs_caps());
                let path = VfsPath::parse(&format!("/doc-{file_idx}.txt")).expect("p");
                let body = format!("step-{step}-actor-{actor}-seed-{seed}");
                let _ = ns
                    .write_file(
                        &path,
                        body.as_bytes(),
                        BlobCompressionPolicy::default(),
                        NodeFlags::NONE,
                    )
                    .await;
                if silent_drop {
                    for peer in &nodes {
                        if peer.endpoint != nodes[actor].endpoint {
                            hub.set_silent_gossip_drop(nodes[actor].endpoint, peer.endpoint, false);
                        }
                    }
                }
            }
            2 => {
                let actor = (rng.next_u32() % 4) as usize;
                let ns = nodes[actor].os.open_process_namespace(all_vfs_caps());
                let body = format!("log-{step}-by-{actor}");
                let _ = ns
                    .append_log(
                        &VfsPath::parse("/events.log").expect("p"),
                        body.into_bytes(),
                        Vec::new(),
                    )
                    .await;
            }
            3 => {
                let a = (rng.next_u32() % 5) as usize;
                let mut b = (rng.next_u32() % 5) as usize;
                if a == b {
                    b = (a + 1) % 5;
                }
                let pair = (a.min(b), a.max(b));
                if active_partitions.remove(&pair) {
                    hub.set_partition(nodes[pair.0].endpoint, nodes[pair.1].endpoint, false);
                } else {
                    active_partitions.insert(pair);
                    hub.set_partition(nodes[pair.0].endpoint, nodes[pair.1].endpoint, true);
                }
            }
            4 => {
                let a = (rng.next_u32() % 4) as usize;
                let b = (rng.next_u32() % 4) as usize;
                if a != b {
                    let _ = nodes[a]
                        .fabric
                        .sync_with_peer(nodes[b].endpoint, domain)
                        .await;
                }
            }
            5 => {
                let actor = (rng.next_u32() % 4) as usize;
                if let Ok(recs) = nodes[actor].local.domain_records(domain)
                    && let Some(rec) = recs.last()
                {
                    let _ = nodes[actor]
                        .fabric
                        .drop_put(
                            custodian_ep,
                            domain,
                            bucket,
                            DropEnvelopeV1::DomainRecord(rec.clone()),
                            DropTtlMs::new(3_000).expect("ttl"),
                        )
                        .await;
                }
            }
            _ => {
                let victim = 1 + (rng.next_u32() % 3) as usize;
                let recovered = nodes[victim].store.crash_and_recover();
                let old_dev = nodes[victim].device.clone();
                let old_ep = nodes[victim].endpoint;
                let old_env = Arc::clone(&nodes[victim].env);
                let new_net = hub.register_endpoint(old_ep);
                let (local, fabric, os, stream_task) = boot_dst_sim_node(
                    old_dev,
                    StorageClass::Durable,
                    Arc::clone(&new_net),
                    recovered.clone(),
                    [u8::try_from(victim).expect("victim < 5").wrapping_add(201); 32],
                    old_env,
                )
                .await;
                nodes[victim].net = new_net;
                nodes[victim].store = recovered;
                nodes[victim].local = local;
                nodes[victim].fabric = fabric;
                nodes[victim].os = os;
                nodes[victim]._stream_task = stream_task;
                nodes[victim].os.mount_space(
                    domain,
                    space.root_dir,
                    VfsPath::parse("/").expect("r"),
                );
                nodes[victim]
                    .fabric
                    .join_domain_topic(domain)
                    .await
                    .expect("rejoin");

                let _ = nodes[4].fabric.sweep_expired_drop_items().await;
                let gc_out = nodes[4]
                    .local
                    .step_conservative_gc(1_000)
                    .await
                    .expect("gc");
                assert!(matches!(gc_out, GcStepOutcome::Complete { .. }));
            }
        }
        pump_mesh_events_deterministically(&nodes, &mut rng).await;
        if step % 4 == 0 {
            assert_cluster_invariants(&nodes, &oracle_cfg, &format!("chaos-step-{step}")).await;
        }
    }

    // Heal ALL partitions & run deterministic full pairwise anti-entropy reconciliation!
    for (a, b) in active_partitions {
        hub.set_partition(nodes[a].endpoint, nodes[b].endpoint, false);
    }
    pump_mesh_events_deterministically(&nodes, &mut rng).await;
    for _round in 0..2 {
        for i in 0..nodes.len() {
            for j in 0..nodes.len() {
                if i != j {
                    nodes[i]
                        .fabric
                        .sync_with_peer(nodes[j].endpoint, domain)
                        .await
                        .expect("healed sync");
                }
            }
        }
    }
    assert_cluster_invariants(&nodes, &oracle_cfg, "chaos-final").await;

    // Verify 100% convergence across ALL 5 nodes!
    let ref_records: BTreeSet<RecordId> = nodes[0]
        .local
        .domain_records(domain)
        .expect("recs")
        .into_iter()
        .map(|r| r.record_id())
        .collect();
    assert!(
        ref_records.len() > 10,
        "Chaos run must produce substantial causal history"
    );

    let ref_ns = nodes[0].os.open_process_namespace(all_vfs_caps());
    let mut ref_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for idx in 0..4 {
        let p = format!("/doc-{idx}.txt");
        let bytes = ref_ns
            .read_file(&VfsPath::parse(&p).expect("p"))
            .await
            .expect("read");
        ref_files.insert(p, bytes);
    }
    let ref_log = ref_ns
        .read_log(&VfsPath::parse("/events.log").expect("p"))
        .await
        .expect("read log");

    for (idx, n) in nodes.iter().enumerate().skip(1) {
        let recs: BTreeSet<RecordId> = n
            .local
            .domain_records(domain)
            .expect("recs")
            .into_iter()
            .map(|r| r.record_id())
            .collect();
        assert_eq!(
            recs, ref_records,
            "Node {idx} must converge to exact same admitted RecordId set as Node 0"
        );
        let ns = n.os.open_process_namespace(all_vfs_caps());
        for (p, expected) in &ref_files {
            let actual = ns
                .read_file(&VfsPath::parse(p).expect("p"))
                .await
                .expect("read");
            assert_eq!(
                &actual, expected,
                "Node {idx} file {p} must converge deterministically to Node 0"
            );
        }
        let log = ns
            .read_log(&VfsPath::parse("/events.log").expect("p"))
            .await
            .expect("log");
        assert_eq!(
            log, ref_log,
            "Node {idx} AppendLog must converge deterministically to Node 0"
        );
    }

    // Build canonical state digest proving bit-identical determinism across runs with the same seed!
    let mut digest_buf = Vec::new();
    for rid in &ref_records {
        digest_buf.extend_from_slice(rid.as_bytes());
    }
    for (p, data) in &ref_files {
        digest_buf.extend_from_slice(p.as_bytes());
        digest_buf.extend_from_slice(data);
    }
    for entry in &ref_log {
        digest_buf.extend_from_slice(entry.subkey_id.as_bytes());
        if let Some(b) = entry.body() {
            digest_buf.extend_from_slice(b);
        }
    }
    digest_buf
}

#[tokio::test]
async fn dst_5_node_chaos_convergence_and_bit_identical_determinism() {
    let run1 = run_dst_chaos_scenario(0x5EED_0015_2026).await;
    let run2 = run_dst_chaos_scenario(0x5EED_0015_2026).await;
    assert_eq!(
        run1, run2,
        "LayeredKernel Hard Acceptance: identical seed + schedule MUST produce bit-identical state!"
    );

    // Sanity check a second distinct seed also converges cleanly and produces distinct history!
    let run3 = run_dst_chaos_scenario(0x5EED_0015_9999).await;
    assert_ne!(run1, run3);
}

/// LayeredKernel Assertion #8: Object with 260 (> 256) valid concurrent tips MUST be completely
/// enumerated across pages via `FabricFacade::read_tips` with consistent `snapshot_rev`, zero
/// duplicates, and zero omissions.
#[tokio::test]
async fn scale_260_concurrent_tips_full_pagination() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(309, 1_700_000_000_000));
    let user = UserIdentity::from_seed([91; 32]);
    let dev = DeviceIdentity::from_seed(user.user_id(), [92; 32]);
    let ep = EndpointId::from_bytes([93; 32]);

    let node = boot_with_ports(
        dev.clone(),
        StorageClass::Durable,
        BootstrapNet::Custom(hub.register_endpoint(ep)),
        Arc::new(InMemoryRawStore::new()) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([94; 32])) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    )
    .await
    .expect("boot");

    let uc = UserControlRecordV1::sign(
        &user,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    node.local.apply_user_control(uc).await.expect("uc");

    let domain = AccessDomainId::from_bytes([0x99; 32]);
    node.fabric
        .create_domain(DomainGenesisSpec {
            domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("domain");

    let init = RecordPayloadV1::Inline(
        InlinePayload::new(b"root-for-260-branches".to_vec()).expect("inline"),
    );
    let (obj_id, genesis_id) = node
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(64).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: user.user_id(),
                creation_nonce: [7; 32],
                initial_content_root: Some(init.content_root()),
            },
            Some(init),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("genesis");

    let mut expected_tips = BTreeSet::new();
    for i in 0u32..260 {
        let rid = node
            .fabric
            .append_record(AppendRecordRequest {
                domain,
                object: obj_id,
                parents: BoundedCanonicalSet::singleton(genesis_id).expect("parents"),
                subkey: None,
                payload: RecordPayloadV1::Inline(
                    InlinePayload::new(format!("branch-{i:04}").into_bytes()).expect("inline"),
                ),
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .expect("append branch");
        expected_tips.insert(rid);
    }
    assert_eq!(expected_tips.len(), 260);

    let mut collected = BTreeSet::new();
    let mut cursor = None;
    let mut snapshot_rev = None;
    let mut pages = 0usize;
    loop {
        let page = node
            .fabric
            .read_tips(TipsQuery {
                domain,
                object: obj_id,
                cursor,
                limit: TipsPageLimit::new(64).expect("limit"),
            })
            .await
            .expect("read_tips page");
        pages += 1;
        if let Some(rev) = snapshot_rev {
            assert_eq!(
                page.snapshot_rev(),
                rev,
                "snapshot_rev must remain stable across pages"
            );
        } else {
            snapshot_rev = Some(page.snapshot_rev());
        }
        for summary in page.items() {
            assert!(
                collected.insert(summary.record_id),
                "Paginated read_tips must never yield duplicate RecordId"
            );
        }
        match page.next_cursor() {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(pages, 5, "260 tips with limit 64 must span exactly 5 pages");
    assert_eq!(
        collected, expected_tips,
        "Paginated read_tips must enumerate ALL 260 concurrent tips without truncation!"
    );

    node.shutdown().await;
}

/// Adversarial Multi-Domain DST Soak with Continuous Global Invariant Oracle:
/// Exercises parent and managed subdomain, `ManagersOnly` with `NO_COMPRESSION`, `AuthorOnly`,
/// active Viewer / non-manager / non-author write & `EditDelta` probes, mid-chaos revocation,
/// pre-rotation fail-closed barrier, key rotation, +/-10-year wall-clock jumps, crashes,
/// conservative GC, and bit-identical determinism under seeded scheduling.
async fn run_dst_adversarial_revocation_oracle_scenario(seed: u64) -> Vec<u8> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let hub = InMemoryNetHub::new();

    // 0: Owner, 1: Manager, 2: Editor-A, 3: Editor-B (revoked mid-run), 4: AlwaysOn Viewer
    let mut nodes: Vec<SimNode> = Vec::new();
    for i in 0u8..5 {
        let user = UserIdentity::from_seed([i.wrapping_add(11); 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [i.wrapping_add(61); 32]);
        let endpoint = EndpointId::from_bytes([i.wrapping_add(111); 32]);
        let env = Arc::new(DeterministicEnv::new(
            seed.wrapping_add(u64::from(i).wrapping_mul(1301)),
            1_700_000_000_000,
        ));
        let net = hub.register_endpoint(endpoint);
        let store = InMemoryRawStore::new();
        let sc = if i == 4 {
            StorageClass::AlwaysOn
        } else {
            StorageClass::Durable
        };
        let (local, fabric, os, stream_task) = boot_dst_sim_node(
            device.clone(),
            sc,
            Arc::clone(&net),
            store.clone(),
            [i.wrapping_add(211); 32],
            Arc::clone(&env),
        )
        .await;
        let uc = UserControlRecordV1::sign(
            &user,
            0,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("uc");
        nodes.push(SimNode {
            user,
            device,
            endpoint,
            env,
            net,
            store,
            local,
            fabric,
            os,
            _stream_task: stream_task,
        });
    }

    // Exchange UserControls deterministically across all 5 nodes.
    for i in 0..nodes.len() {
        let ucs = nodes[i].local.all_user_controls().expect("ucs");
        for dst in &nodes {
            for uc in &ucs {
                dst.local.apply_user_control(uc.clone()).await.expect("uc");
            }
        }
    }

    let parent_domain = AccessDomainId::from_bytes([0xA1; 32]);
    let child_domain = AccessDomainId::from_bytes([0xA2; 32]);
    let members = BTreeMap::from([
        (nodes[1].user.user_id(), GrantableRole::Manager),
        (nodes[2].user.user_id(), GrantableRole::Editor),
        (nodes[3].user.user_id(), GrantableRole::Editor),
        (nodes[4].user.user_id(), GrantableRole::Viewer),
    ]);

    nodes[0]
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: members.clone(),
        })
        .await
        .expect("create parent domain");
    nodes[0]
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: child_domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: Some(parent_domain),
            initial_members: members,
        })
        .await
        .expect("create managed child domain");

    // Distribute both initial domain chains & phase secrets to all 5 nodes.
    for &dom_id in &[parent_domain, child_domain] {
        let dom = nodes[0]
            .local
            .domain_state(dom_id)
            .expect("dom")
            .expect("dom exists");
        for n in &nodes {
            for dc in dom.control_records() {
                n.local.apply_domain_control(dc.clone()).await.expect("dc");
                let cid = dc.control_id();
                if let Some(sec) = nodes[0]
                    .local
                    .domain_phase_secret(dom_id, cid)
                    .expect("sec")
                {
                    n.local
                        .register_phase_secret(dom_id, cid, sec)
                        .await
                        .expect("reg sec");
                }
            }
            n.fabric.join_domain_topic(dom_id).await.expect("join");
        }
    }

    // Object 1: ManagersOnly + NO_COMPRESSION in parent domain.
    let mgr_init = RecordPayloadV1::Inline(InlinePayload::new(b"mgr-init".to_vec()).expect("in"));
    let (mgr_obj, mut mgr_tip) = nodes[0]
        .fabric
        .create_object(
            parent_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::ManagersOnly),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NO_COMPRESSION,
                creator_user: nodes[0].user.user_id(),
                creation_nonce: [0x11; 32],
                initial_content_root: Some(mgr_init.content_root()),
            },
            Some(mgr_init),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create mgr obj");

    // Object 2: AuthorOnly created by Editor-A (node 2) in parent domain.
    let author_init =
        RecordPayloadV1::Inline(InlinePayload::new(b"author-init".to_vec()).expect("in"));
    let (author_obj, mut author_tip) = nodes[2]
        .fabric
        .create_object(
            parent_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::AuthorOnly),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: nodes[2].user.user_id(),
                creation_nonce: [0x22; 32],
                initial_content_root: Some(author_init.content_root()),
            },
            Some(author_init),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create author obj");

    // Object 3: DomainEditors object inside managed child domain.
    let child_init =
        RecordPayloadV1::Inline(InlinePayload::new(b"child-init".to_vec()).expect("in"));
    let (child_obj, mut child_tip) = nodes[0]
        .fabric
        .create_object(
            child_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: nodes[0].user.user_id(),
                creation_nonce: [0x33; 32],
                initial_content_root: Some(child_init.content_root()),
            },
            Some(child_init),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create child obj");

    // Initial full sync so all 5 nodes have all 3 objects.
    pump_mesh_events_deterministically(&nodes, &mut rng).await;
    for i in 0..nodes.len() {
        for j in 0..nodes.len() {
            if i != j {
                nodes[i]
                    .fabric
                    .sync_with_peer(nodes[j].endpoint, parent_domain)
                    .await
                    .expect("init parent sync");
                nodes[i]
                    .fabric
                    .sync_with_peer(nodes[j].endpoint, child_domain)
                    .await
                    .expect("init child sync");
            }
        }
    }

    // Register a durable monotonic RetentionPin on node 0 protecting a real sealed blob chunk
    // (NOT referenced by any DAG record, so ONLY the RetentionPin protects it from GC!)
    // with TTL = 10_000_000 ms (far exceeding simulated monotonic steps) to prove wall-clock
    // jumps (+/- 10 years) & GC NEVER expire or evict it!
    let pin_sid = nodes[0]
        .fabric
        .begin_blob_write(parent_domain, BlobCompressionPolicy::Off)
        .await
        .expect("begin pinned blob");
    nodes[0]
        .fabric
        .write_blob_chunk(
            pin_sid,
            Bytes::from_static(b"pinned-monotonically-real-chunk"),
        )
        .await
        .expect("write pinned blob");
    let pinned_blob = nodes[0]
        .fabric
        .commit_blob_write(pin_sid)
        .await
        .expect("commit pinned blob");
    let pinned_chunk_id = pinned_blob.chunks()[0].chunk_id();
    let pinned_id = RecordId::from_bytes([0xEF; 32]);
    let mut protected_set = BTreeSet::new();
    protected_set.insert(pinned_chunk_id);
    nodes[0]
        .local
        .pin_retention(
            RetentionPinRequest {
                pin_id: pinned_id,
                protected_chunks: protected_set,
                ttl_ms: NonZeroU64::new(10_000_000).expect("nz"),
            },
            Vec::new(),
        )
        .await
        .expect("pin retention");

    let mut oracle_cfg = ClusterOracleConfig {
        domains: vec![parent_domain, child_domain],
        viewer_users: [nodes[4].user.user_id()].into_iter().collect(),
        manager_or_owner_users: [nodes[0].user.user_id(), nodes[1].user.user_id()]
            .into_iter()
            .collect(),
        managers_only_objects: [(parent_domain, mgr_obj)].into_iter().collect(),
        author_only_objects: [((parent_domain, author_obj), nodes[2].user.user_id())]
            .into_iter()
            .collect(),
        no_compression_objects: [(parent_domain, mgr_obj)].into_iter().collect(),
        revoked_from_phase: BTreeMap::new(),
        pinned_chunks: vec![(0, pinned_id, pinned_chunk_id)],
    };

    let mut owner_events = nodes[0].fabric.watch();
    let mut revoked = false;
    let mut revoked_control_delivered_to_node3 = false;

    for step in 0u32..64 {
        let delta = u64::from((rng.next_u32() % 300) + 50);
        for n in &nodes {
            n.env.advance_ms(delta);
        }

        // Mid-run revocation of Editor-B (node 3) at step 32!
        if step == 32 {
            // Ensure node 0 has latest parent & child state before revoking.
            for &dom_id in &[parent_domain, child_domain] {
                for j in 1..nodes.len() {
                    let _ = nodes[0]
                        .fabric
                        .sync_with_peer(nodes[j].endpoint, dom_id)
                        .await;
                }
            }
            let rev_parent_phase = nodes[0]
                .fabric
                .apply_domain_control(
                    parent_domain,
                    DomainControlOp::RemoveMember {
                        user: nodes[3].user.user_id(),
                    },
                )
                .await
                .expect("revoke editor-b in parent");

            // managed child domain MUST immediately hit pre-rotation barrier!
            assert!(
                nodes[0]
                    .local
                    .is_publish_blocked_by_barrier(child_domain)
                    .expect("barrier check"),
                "Managed child domain MUST block publishing until parent anchor is rotated after revocation!"
            );
            assert!(
                nodes[0]
                    .fabric
                    .publish_ephemeral(EphemeralPublishRequest {
                        domain: child_domain,
                        channel: EphemeralChannel::new("edit").expect("ch"),
                        target: EphemeralTarget::EditDelta { object: child_obj },
                        payload: EphemeralPayload::new(b"blocked-by-barrier".to_vec())
                            .expect("payload"),
                    })
                    .await
                    .is_err(),
                "EditDelta MUST be blocked while managed child domain is under pre-rotation barrier!"
            );

            // Now rotate child domain anchor so remaining honest members resume cleanly.
            let rev_child_phase = nodes[0]
                .fabric
                .apply_domain_control(child_domain, DomainControlOp::AdvanceParentAnchor)
                .await
                .expect("advance child parent anchor");
            assert!(
                !nodes[0]
                    .local
                    .is_publish_blocked_by_barrier(child_domain)
                    .expect("barrier cleared")
            );

            // Sync revocation + rotated phase secrets to remaining honest nodes (1, 2, 4).
            for &dom_id in &[parent_domain, child_domain] {
                for idx in [1usize, 2, 4] {
                    nodes[idx]
                        .fabric
                        .sync_with_peer(nodes[0].endpoint, dom_id)
                        .await
                        .expect("sync post-revocation");
                }
            }
            oracle_cfg
                .revoked_from_phase
                .insert((parent_domain, nodes[3].user.user_id()), rev_parent_phase);
            oracle_cfg
                .revoked_from_phase
                .insert((child_domain, nodes[3].user.user_id()), rev_child_phase);
            revoked = true;
        }

        let op = rng.next_u32() % 8;
        match op {
            0 => {
                // Legitimate Manager/Owner external-blob write to ManagersOnly + NO_COMPRESSION object.
                // Uses highly compressible data with Policy::Off to verify NO_COMPRESSION end-to-end.
                let actor = if (rng.next_u32() % 2) == 0 { 0 } else { 1 };
                let sid = nodes[actor]
                    .fabric
                    .begin_blob_write(parent_domain, BlobCompressionPolicy::Off)
                    .await
                    .expect("begin off blob");
                let compressible = vec![b'Z'; 4096];
                nodes[actor]
                    .fabric
                    .write_blob_chunk(sid, Bytes::from(compressible))
                    .await
                    .expect("write off chunk");
                let blob_ref = nodes[actor]
                    .fabric
                    .commit_blob_write(sid)
                    .await
                    .expect("commit off blob");
                if let Ok(rid) = nodes[actor]
                    .fabric
                    .append_record(AppendRecordRequest {
                        domain: parent_domain,
                        object: mgr_obj,
                        parents: BoundedCanonicalSet::singleton(mgr_tip).expect("parents"),
                        subkey: None,
                        payload: RecordPayloadV1::External(blob_ref.clone()),
                        retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_ref))
                            .expect("refs"),
                    })
                    .await
                {
                    mgr_tip = rid;
                }
            }
            1 => {
                // Legitimate AuthorOnly write by Editor-A (node 2) or Manager (node 1).
                let actor = if (rng.next_u32() % 2) == 0 { 2 } else { 1 };
                if let Ok(rid) = nodes[actor]
                    .fabric
                    .append_record(AppendRecordRequest {
                        domain: parent_domain,
                        object: author_obj,
                        parents: BoundedCanonicalSet::singleton(author_tip).expect("parents"),
                        subkey: None,
                        payload: RecordPayloadV1::Inline(
                            InlinePayload::new(format!("author-{step}").into_bytes())
                                .expect("inline"),
                        ),
                        retained_refs: BoundedCanonicalSet::empty(),
                    })
                    .await
                {
                    author_tip = rid;
                }
            }
            2 => {
                // Legitimate child domain write by Owner/Manager/Editor-A (or Editor-B pre-revocation).
                let actor = if revoked {
                    (rng.next_u32() % 3) as usize
                } else {
                    (rng.next_u32() % 4) as usize
                };
                if let Ok(rid) = nodes[actor]
                    .fabric
                    .append_record(AppendRecordRequest {
                        domain: child_domain,
                        object: child_obj,
                        parents: BoundedCanonicalSet::singleton(child_tip).expect("parents"),
                        subkey: None,
                        payload: RecordPayloadV1::Inline(
                            InlinePayload::new(format!("child-{step}-by-{actor}").into_bytes())
                                .expect("inline"),
                        ),
                        retained_refs: BoundedCanonicalSet::empty(),
                    })
                    .await
                {
                    child_tip = rid;
                }
            }
            3 => {
                // Active Byzantine/Unauthorized probes (Viewer, non-manager on ManagersOnly,
                // non-author on AuthorOnly, and revoked Editor-B post-revocation) — ALL MUST fail!
                assert!(
                    nodes[4]
                        .fabric
                        .append_record(AppendRecordRequest {
                            domain: parent_domain,
                            object: author_obj,
                            parents: BoundedCanonicalSet::singleton(author_tip).expect("parents"),
                            subkey: None,
                            payload: RecordPayloadV1::Inline(
                                InlinePayload::new(b"viewer-forge".to_vec()).expect("inline"),
                            ),
                            retained_refs: BoundedCanonicalSet::empty(),
                        })
                        .await
                        .is_err(),
                    "Viewer MUST be rejected from appending records"
                );
                assert!(
                    nodes[4]
                        .fabric
                        .publish_ephemeral(EphemeralPublishRequest {
                            domain: parent_domain,
                            channel: EphemeralChannel::new("edit").expect("ch"),
                            target: EphemeralTarget::EditDelta { object: author_obj },
                            payload: EphemeralPayload::new(b"viewer-delta".to_vec())
                                .expect("payload"),
                        })
                        .await
                        .is_err(),
                    "Viewer MUST be rejected from publishing EditDelta"
                );
                assert!(
                    nodes[2]
                        .fabric
                        .append_record(AppendRecordRequest {
                            domain: parent_domain,
                            object: mgr_obj,
                            parents: BoundedCanonicalSet::singleton(mgr_tip).expect("parents"),
                            subkey: None,
                            payload: RecordPayloadV1::Inline(
                                InlinePayload::new(b"editor-on-mgr".to_vec()).expect("inline"),
                            ),
                            retained_refs: BoundedCanonicalSet::empty(),
                        })
                        .await
                        .is_err(),
                    "Plain Editor MUST be rejected on ManagersOnly object"
                );
                assert!(
                    nodes[2]
                        .fabric
                        .publish_ephemeral(EphemeralPublishRequest {
                            domain: parent_domain,
                            channel: EphemeralChannel::new("edit").expect("ch"),
                            target: EphemeralTarget::EditDelta { object: mgr_obj },
                            payload: EphemeralPayload::new(b"editor-delta-on-mgr".to_vec())
                                .expect("payload"),
                        })
                        .await
                        .is_err(),
                    "Plain Editor MUST be rejected from EditDelta on ManagersOnly object"
                );
                assert!(
                    nodes[3]
                        .fabric
                        .publish_ephemeral(EphemeralPublishRequest {
                            domain: parent_domain,
                            channel: EphemeralChannel::new("edit").expect("ch"),
                            target: EphemeralTarget::EditDelta { object: author_obj },
                            payload: EphemeralPayload::new(b"other-editor-on-author".to_vec())
                                .expect("payload"),
                        })
                        .await
                        .is_err(),
                    "Non-author Editor MUST be rejected from EditDelta on AuthorOnly object"
                );
                if revoked {
                    if !revoked_control_delivered_to_node3 {
                        // Phase 1 (Byzantine/stale revoked peer): node 3 refuses to accept its own
                        // eviction and fires an EditDelta + record under its stale phase. Honest
                        // nodes MUST reject/drop it completely (verified by owner_events + Oracle)!
                        let _ = nodes[3]
                            .fabric
                            .publish_ephemeral(EphemeralPublishRequest {
                                domain: child_domain,
                                channel: EphemeralChannel::new("edit").expect("ch"),
                                target: EphemeralTarget::EditDelta { object: child_obj },
                                payload: EphemeralPayload::new(
                                    b"rogue-stale-revoked-delta".to_vec(),
                                )
                                .expect("payload"),
                            })
                            .await;
                        // Now deliver the parent revocation control record to node 3 so subsequent
                        // probes ALSO verify node 3's local fail-closed rejection.
                        if let Some(p_dom) =
                            nodes[0].local.domain_state(parent_domain).expect("pdom")
                        {
                            for dc in p_dom.control_records() {
                                let _ = nodes[3].local.apply_domain_control(dc.clone()).await;
                            }
                        }
                        revoked_control_delivered_to_node3 = true;
                    } else {
                        // Phase 2 (revocation-aware node 3): local publish on BOTH parent & child
                        // MUST fail closed immediately!
                        assert!(
                            nodes[3]
                                .fabric
                                .publish_ephemeral(EphemeralPublishRequest {
                                    domain: parent_domain,
                                    channel: EphemeralChannel::new("edit").expect("ch"),
                                    target: EphemeralTarget::EditDelta { object: author_obj },
                                    payload: EphemeralPayload::new(
                                        b"revoked-parent-delta".to_vec(),
                                    )
                                    .expect("payload"),
                                })
                                .await
                                .is_err(),
                            "Revoked Editor-B MUST be rejected locally from EditDelta on parent domain"
                        );
                        assert!(
                            nodes[3]
                                .fabric
                                .publish_ephemeral(EphemeralPublishRequest {
                                    domain: child_domain,
                                    channel: EphemeralChannel::new("edit").expect("ch"),
                                    target: EphemeralTarget::EditDelta { object: child_obj },
                                    payload: EphemeralPayload::new(b"revoked-child-delta".to_vec())
                                        .expect("payload"),
                                })
                                .await
                                .is_err(),
                            "Revoked Editor-B MUST be rejected locally from EditDelta on child domain"
                        );
                    }
                }
            }
            4 => {
                // Adversarial +/-10-year wall-clock jump + conservative GC on all nodes!
                let jump_forward = (rng.next_u32() % 2) == 0;
                let jumped_wall = if jump_forward {
                    1_700_000_000_000u64 + 10 * 365 * 86_400 * 1_000
                } else {
                    1_500_000_000_000u64
                };
                for n in &nodes {
                    n.env.jump_wall_clock_ms(jumped_wall);
                    let gc_out = n.local.step_conservative_gc(1_000).await.expect("gc");
                    assert!(matches!(gc_out, GcStepOutcome::Complete { .. }));
                }
            }
            5 => {
                // Pairwise anti-entropy sync between honest nodes.
                let pool: &[usize] = if revoked {
                    &[0, 1, 2, 4]
                } else {
                    &[0, 1, 2, 3, 4]
                };
                let a = pool[(rng.next_u32() as usize) % pool.len()];
                let b = pool[(rng.next_u32() as usize) % pool.len()];
                if a != b {
                    let dom = if (rng.next_u32() % 2) == 0 {
                        parent_domain
                    } else {
                        child_domain
                    };
                    let _ = nodes[a].fabric.sync_with_peer(nodes[b].endpoint, dom).await;
                }
            }
            6 => {
                // Cold crash & recovery of node 1 or 2 (plus GC on node 0).
                let victim = 1 + (rng.next_u32() % 2) as usize;
                let recovered = nodes[victim].store.crash_and_recover();
                let old_dev = nodes[victim].device.clone();
                let old_ep = nodes[victim].endpoint;
                let old_env = Arc::clone(&nodes[victim].env);
                let new_net = hub.register_endpoint(old_ep);
                let (local, fabric, os, stream_task) = boot_dst_sim_node(
                    old_dev,
                    StorageClass::Durable,
                    Arc::clone(&new_net),
                    recovered.clone(),
                    [u8::try_from(victim).expect("victim < 5").wrapping_add(211); 32],
                    old_env,
                )
                .await;
                nodes[victim].net = new_net;
                nodes[victim].store = recovered;
                nodes[victim].local = local;
                nodes[victim].fabric = fabric;
                nodes[victim].os = os;
                nodes[victim]._stream_task = stream_task;
                nodes[victim]
                    .fabric
                    .join_domain_topic(parent_domain)
                    .await
                    .expect("rejoin parent");
                nodes[victim]
                    .fabric
                    .join_domain_topic(child_domain)
                    .await
                    .expect("rejoin child");
            }
            _ => {
                // Legitimate EditDelta from Editor-A on AuthorOnly object (must succeed!).
                let _ = nodes[2]
                    .fabric
                    .publish_ephemeral(EphemeralPublishRequest {
                        domain: parent_domain,
                        channel: EphemeralChannel::new("edit").expect("ch"),
                        target: EphemeralTarget::EditDelta { object: author_obj },
                        payload: EphemeralPayload::new(format!("live-delta-{step}").into_bytes())
                            .expect("payload"),
                    })
                    .await;
            }
        }

        pump_mesh_events_deterministically(&nodes, &mut rng).await;

        // Verify ZERO unauthorized EditDelta ever reached Owner's event subscriber!
        while let Ok(ev) = owner_events.try_recv() {
            if let FabricEvent::EphemeralReceived(msg) = ev
                && let EphemeralTarget::EditDelta { object } = msg.target
            {
                assert_ne!(
                    msg.author.user,
                    nodes[4].user.user_id(),
                    "Viewer EditDelta MUST NEVER be delivered to honest subscribers"
                );
                if revoked {
                    assert_ne!(
                        msg.author.user,
                        nodes[3].user.user_id(),
                        "Revoked Editor-B EditDelta MUST NEVER be delivered to honest subscribers!"
                    );
                }
                if object == mgr_obj {
                    assert!(
                        oracle_cfg.manager_or_owner_users.contains(&msg.author.user),
                        "Non-manager EditDelta MUST NEVER be delivered for ManagersOnly object"
                    );
                }
            }
        }

        // Run the full Global Invariant Oracle AFTER EVERY SINGLE STEP!
        assert_cluster_invariants(&nodes, &oracle_cfg, &format!("adv-step-{step}")).await;
    }

    // Final pairwise sync among all remaining honest nodes (0, 1, 2, 4) and verify full convergence!
    let honest = [0usize, 1, 2, 4];
    for &dom_id in &[parent_domain, child_domain] {
        for _round in 0..2 {
            for &i in &honest {
                for &j in &honest {
                    if i != j {
                        nodes[i]
                            .fabric
                            .sync_with_peer(nodes[j].endpoint, dom_id)
                            .await
                            .expect("final honest sync");
                    }
                }
            }
        }
    }
    assert_cluster_invariants(&nodes, &oracle_cfg, "adv-final").await;

    let mut digest = Vec::new();
    for &dom_id in &[parent_domain, child_domain] {
        let ref_ids: BTreeSet<RecordId> = nodes[0]
            .local
            .domain_records(dom_id)
            .expect("ref recs")
            .into_iter()
            .map(|r| r.record_id())
            .collect();
        for &idx in &honest[1..] {
            let ids: BTreeSet<RecordId> = nodes[idx]
                .local
                .domain_records(dom_id)
                .expect("node recs")
                .into_iter()
                .map(|r| r.record_id())
                .collect();
            assert_eq!(
                ids, ref_ids,
                "Honest node {idx} must converge bit-identically on domain {dom_id:?}"
            );
        }
        for rid in &ref_ids {
            digest.extend_from_slice(rid.as_bytes());
        }
    }
    digest
}

#[tokio::test]
async fn dst_adversarial_revocation_policy_and_oracle_soak() {
    let d1 = run_dst_adversarial_revocation_oracle_scenario(0xAD00_0015_2026).await;
    let d2 = run_dst_adversarial_revocation_oracle_scenario(0xAD00_0015_2026).await;
    assert_eq!(
        d1, d2,
        "Adversarial revocation + oracle DST scenario MUST be bit-identical for identical seeds"
    );
    assert!(
        !d1.is_empty(),
        "Adversarial DST scenario must produce non-empty causal history"
    );
}
