//! Stage 3 Deterministic Multi-Node DST Chaos & Scale Verification Suite
//! (LayeredKernel Hard Acceptance Standard: identical seed + schedule => bit-identical output;
//! Assertion #8: > 256 concurrent tips full pagination).
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chacha20::ChaCha20Rng;
use chacha20::rand_core::{Rng, SeedableRng};
use n0_future::task::{AbortOnDropHandle, spawn};
use node_bootstrap::boot_with_ports;
use node_substrate::hal::{EnvPort, KeyPort, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{
    DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawNet, InMemoryRawStore,
};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BlobCompressionPolicy, CanonicalSet, DagPolicy,
    DeviceIdentity, DomainVisibility, EndpointId, GcStepOutcome, LocalNode, ObjectFlags,
    ObjectGenesisV1, PeerCaps, RecordId, RecordPayloadV1, Role, StorageClass, TipsQuery, TypeId,
    UserControlOp, UserControlRecordV1, UserIdentity, WritePolicy,
};
use peer_fabric::{
    AppendRecordRequest, DomainGenesisSpec, DropEnvelopeV1, FabricFacade, FabricNode,
    derive_domain_drop_bucket,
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
    let caps = PeerCaps {
        storage_class: sc,
        max_frame_bytes: 48 * 1024,
        protocol_flags: 1,
    };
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

async fn run_dst_chaos_scenario(seed: u64) -> Vec<u8> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let hub = InMemoryNetHub::new();

    let mut nodes: Vec<SimNode> = Vec::new();
    for i in 0u8..5 {
        let user = UserIdentity::from_seed([i.wrapping_add(1); 32]);
        let device = DeviceIdentity::from_seed(user.user_id, [i.wrapping_add(51); 32]);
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
                device: device.device_id,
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
    let members = vec![
        (nodes[0].user.user_id, Role::Owner),
        (nodes[1].user.user_id, Role::Editor),
        (nodes[2].user.user_id, Role::Editor),
        (nodes[3].user.user_id, Role::Editor),
        (nodes[4].user.user_id, Role::Viewer),
    ];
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
        for dc in &dom.control_records {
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

    let bucket = derive_domain_drop_bucket(domain, dom.head);
    let custodian_ep = nodes[4].endpoint;
    let mut active_partitions: BTreeSet<(usize, usize)> = BTreeSet::new();

    // 80 deterministic chaos steps!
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
                            3_000,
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
        if let Some(ref b) = entry.body {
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
    let dev = DeviceIdentity::from_seed(user.user_id, [92; 32]);
    let ep = EndpointId::from_bytes([93; 32]);

    let node = boot_with_ports(
        dev.clone(),
        StorageClass::Durable,
        hub.register_endpoint(ep),
        Arc::new(InMemoryRawStore::new()) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([94; 32])) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
        None,
    )
    .await
    .expect("boot");

    let uc = UserControlRecordV1::sign(
        &user,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id,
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
            initial_members: vec![(user.user_id, Role::Owner)],
        })
        .await
        .expect("domain");

    let init = RecordPayloadV1::Inline(b"root-for-260-branches".to_vec());
    let (obj_id, genesis_id) = node
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::Mergeable {
                    max_parents_per_record: 64,
                },
                flags: ObjectFlags::NONE,
                creator_user: user.user_id,
                creation_nonce: [7; 32],
                initial_content_root: Some(init.content_root()),
            },
            Some(init),
            CanonicalSet::default(),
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
                parents: CanonicalSet::singleton(genesis_id),
                subkey: None,
                payload: RecordPayloadV1::Inline(format!("branch-{i:04}").into_bytes()),
                retained_refs: CanonicalSet::default(),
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
                limit: 64,
            })
            .await
            .expect("read_tips page");
        pages += 1;
        if let Some(rev) = snapshot_rev {
            assert_eq!(
                page.snapshot_rev, rev,
                "snapshot_rev must remain stable across pages"
            );
        } else {
            snapshot_rev = Some(page.snapshot_rev);
        }
        for summary in &page.items {
            assert!(
                collected.insert(summary.record_id),
                "Paginated read_tips must never yield duplicate RecordId"
            );
        }
        match page.next_cursor {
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
