//! Real Peripheral Driver Integration Verification Suite:
//! - Real `SqliteRawStore` (WAL + `PRAGMA synchronous=FULL` + exclusive writer lock) + `FileKeyPort`
//!   (`0o600`) crash/restart durability & GC reclamation.
//! - Real 3-node `IrohNetDriver` (real QUIC + real `iroh-gossip` over loopback `MemoryLookup`)
//!   `PeerLink` handshake, `Sync`/`Fetch` (large compressed `External(BlobRef)`), live `iroh-gossip`,
//!   and offline blind `Drop` HPKE onboarding & delivery after sender shutdown.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use driver_iroh::{
    GOSSIP_CONFIG_MAX_MESSAGE_SIZE, GOSSIP_ENVELOPE_OVERHEAD_BYTES, IrohDriverConfig,
    IrohTransportMode,
};
use driver_keyhost::FileKeyPort;
use driver_storage::SqliteRawStore;
use node_bootstrap::{
    BootstrapNet, BootstrappedNode, NativeBootstrapConfig, NativeKeyMode, boot_native,
    boot_with_ports, embedded_sys_apps_available,
};
use node_substrate::hal::{AlpnId, EnvPort, KeyPort, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryNetHub};
use node_substrate::{
    AccessDomainId, DeviceIdentity, EndpointId, GcStepOutcome, GrantableRole, UserControlOp,
    UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    DropEnvelopeV1, DropPutDecision, DropTtlMs, EphemeralChannel, EphemeralPayload,
    EphemeralPublishRequest, EphemeralTarget, FabricDataPlane, FabricEvent, SPACEKERNEL_ALPN,
    StorageClass, UserDropPayloadV1, derive_domain_blind_mailbox, derive_user_blind_mailbox,
};
use space_fs::FsPath;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("spacekernel-driver-test-{prefix}-{pid}-{n}"));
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

async fn wait_until(timeout_ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}

async fn exchange_user_controls(nodes: &[&BootstrappedNode]) {
    for src in nodes {
        let ucs = src.local.all_user_controls().expect("ucs");
        for dst in nodes {
            for uc in &ucs {
                dst.local
                    .apply_user_control(uc.clone())
                    .await
                    .expect("apply uc");
            }
        }
    }
}

async fn share_domain(
    owner: &BootstrappedNode,
    peers: &[&BootstrappedNode],
    domain: AccessDomainId,
) {
    let dom = owner
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    for peer in peers {
        for dc in dom.control_records_topo() {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply dc");
            let cid = dc.control_id();
            if let Some(sec) = owner.local.domain_phase_secret(domain, cid).expect("sec") {
                peer.local
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("reg sec");
            }
        }
        peer.fabric.join_domain_topic(domain).await.expect("join");
    }
}

/// Test 1: Real `SqliteRawStore` (WAL + `PRAGMA synchronous=FULL` + exclusive writer lock) +
/// real `FileKeyPort` (`0o600`) durability across crash/restart, `RetentionPin` persistence,
/// and physical SQLite `blob_chunks` reclamation after monotonic TTL expiry.
#[tokio::test]
async fn real_sqlite_and_file_keyhost_crash_recovery_and_gc() {
    assert!(embedded_sys_apps_available());
    let dir = TempDirGuard::new("sqlite-crash");
    let db_dir = dir.path.join("db");
    let key_path = dir.path.join("keys").join("master.key");

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(301, 1_700_000_000_000));

    let alice_user = UserIdentity::from_seed([11; 32]);
    let alice_dev = DeviceIdentity::from_seed(alice_user.user_id(), [111; 32]);
    let alice_ep = EndpointId::from_bytes([11; 32]);

    // 1. First boot with real SqliteRawStore + real FileKeyPort.
    let key_port = Arc::new(FileKeyPort::open(&key_path).expect("open file key"));
    let first_key = key_port
        .load_or_create_master_key()
        .await
        .expect("create master key");
    let sqlite = Arc::new(SqliteRawStore::open(&db_dir).expect("open sqlite"));

    // Verify exclusive writer lock rejects a concurrent second writer on the same dir!
    assert!(
        SqliteRawStore::open(&db_dir).is_err(),
        "Second concurrent writer MUST be rejected by exclusive lock"
    );

    let node1 = boot_with_ports(
        alice_dev.clone(),
        StorageClass::AlwaysOn,
        BootstrapNet::Custom(hub.register_endpoint(alice_ep)),
        Arc::clone(&sqlite) as Arc<dyn RawStorePort>,
        Arc::clone(&key_port) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    )
    .await
    .expect("boot node1");
    assert_eq!(node1.local.boot_epoch().expect("ep"), 1);

    let uc = UserControlRecordV1::sign_genesis(
        &alice_user,
        UserControlOp::AuthorizeDevice {
            device: alice_dev.device_id(),
            hpke_pubkey: alice_dev.hpke_public_key(),
        },
    );
    node1.local.apply_user_control(uc).await.expect("auth dev");

    let domain = AccessDomainId::from_bytes([0x31; 32]);
    let space = node1
        .os
        .create_space_with_policy(
            domain,
            "/",
            node_substrate::BaseWritePolicy::DomainEditors,
            BTreeMap::new(),
            [0x51; 32],
        )
        .await
        .expect("create space");
    let ns1 = node1.os.namespace();
    let large_payload = vec![0x5Au8; 96 * 1024]; // > 64 KiB -> External(BlobRef) stored in SQLite `blob_chunks`!
    ns1.write(&FsPath::parse("/report.bin").expect("p"), &large_payload)
        .await
        .expect("write external file");

    // Also pin an opaque chunk in SQLite with 5_000ms monotonic TTL (simulating custodian pin).
    let pin_id = node_substrate::RecordId::from_bytes([0x88; 32]);
    let (_chunk_id, _receipt) = node1
        .local
        .put_pinned_opaque_chunk(
            bytes::Bytes::from_static(b"custodian-drop-blob"),
            pin_id,
            NonZeroU64::new(5_000).expect("nz"),
            Vec::new(),
        )
        .await
        .expect("put pinned chunk");

    let chunks_before_crash = sqlite.list_blob_chunk_ids().await.expect("chunks");
    assert!(
        chunks_before_crash.len() >= 2,
        "Expected External blob + pinned opaque chunk in SQLite"
    );

    // 2. Simulate abrupt restart: drop ALL handles to node1/sqlite/key_port, then reopen immediately!
    //    `shutdown().await` MUST synchronously await task unwind so ExclusiveDirLock releases with ZERO sleep/yield!
    node1.shutdown().await;
    drop(sqlite);
    drop(key_port);

    let key_port2 = Arc::new(FileKeyPort::open(&key_path).expect("reopen file key"));
    let reloaded_key = key_port2
        .load_or_create_master_key()
        .await
        .expect("reload master key");
    assert_eq!(
        *first_key, *reloaded_key,
        "FileKeyPort MUST return identical 32B master key after restart"
    );

    let sqlite2 = Arc::new(SqliteRawStore::open(&db_dir).expect("reopen sqlite"));
    let node2 = boot_with_ports(
        alice_dev,
        StorageClass::AlwaysOn,
        BootstrapNet::Custom(hub.register_endpoint(alice_ep)),
        Arc::clone(&sqlite2) as Arc<dyn RawStorePort>,
        Arc::clone(&key_port2) as Arc<dyn KeyPort>,
        Arc::clone(&env) as Arc<dyn EnvPort>,
    )
    .await
    .expect("reboot node2");
    assert_eq!(node2.local.boot_epoch().expect("ep2"), 2);

    // Verify file content survived SQLite crash/restart intact!
    node2
        .os
        .mount_space(domain, space.root_dir, FsPath::parse("/").expect("root"))
        .expect("mount");
    let ns2 = node2.os.namespace();
    let read_back = ns2
        .read(&FsPath::parse("/report.bin").expect("p"))
        .await
        .expect("read after restart");
    assert_eq!(read_back, large_payload);

    // Verify active RetentionPin survived restart & protects its SQLite chunk from GC!
    assert!(
        node2
            .local
            .is_retention_pin_active(pin_id)
            .expect("pin active")
    );
    let gc1 = node2
        .local
        .step_conservative_gc(1_000)
        .await
        .expect("gc before expiry");
    assert!(
        matches!(gc1, GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable.is_empty()),
        "Active RetentionPin must protect chunk in SQLite after restart, got {gc1:?}"
    );

    // Advance monotonic TTL past 5_000ms -> release expired pin & reclaim chunk from SQLite!
    env.advance_ms(6_000);
    assert!(
        !node2
            .local
            .is_retention_pin_active(pin_id)
            .expect("pin expired")
    );
    let released = node2
        .local
        .release_expired_retention_pins(&[pin_id], Vec::new())
        .await
        .expect("release pin");
    assert_eq!(released, 1);

    let gc2 = node2
        .local
        .step_conservative_gc(1_000)
        .await
        .expect("gc after expiry");
    assert!(
        matches!(gc2, GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable.len() == 1),
        "Expired pinned chunk MUST be reclaimed from SQLite blob_chunks, got {gc2:?}"
    );
    let chunks_after_gc = sqlite2.list_blob_chunk_ids().await.expect("chunks2");
    assert_eq!(chunks_after_gc.len(), chunks_before_crash.len() - 1);

    node2.shutdown().await;
}

/// Test 2: Real 3-node `IrohNetDriver` over real loopback QUIC + real `iroh-gossip`:
/// - `PeerLink` mutual Ed25519 handshake + `Sync` + `Fetch` (large compressed `External(BlobRef)`)
/// - Live `iroh-gossip` `Ephemeral` pubsub over real UDP sockets
/// - Real blind `Drop` (HPKE `ChildDomainInvite` + `DomainRecord`) over real QUIC streams,
///   with Bob recovering Alice's private secret file AFTER Alice completely shuts down!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_iroh_loopback_three_node_sync_gossip_and_blind_drop() {
    let dir = TempDirGuard::new("iroh-3node");

    let alice_user = UserIdentity::from_seed([21; 32]);
    let alice_dev = DeviceIdentity::from_seed(alice_user.user_id(), [211; 32]);
    let bob_user = UserIdentity::from_seed([22; 32]);
    let bob_dev = DeviceIdentity::from_seed(bob_user.user_id(), [212; 32]);
    let cust_user = UserIdentity::from_seed([23; 32]);
    let cust_dev = DeviceIdentity::from_seed(cust_user.user_id(), [213; 32]);

    let make_cfg = |name: &str, dev: DeviceIdentity, sc: StorageClass| NativeBootstrapConfig {
        data_dir: dir.path.join(name),
        key_mode: NativeKeyMode::ExplicitKeyFile {
            path: dir.path.join(name).join("master.key"),
        },
        device: dev,
        storage_class: sc,
        iroh: IrohDriverConfig {
            alpns: BTreeSet::from([AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn")]),
            secret_key_bytes: None,
            transport_mode: IrohTransportMode::DirectOnly { bind_addr: None },
            enable_lan_discovery: false,
        },
    };

    let alice = boot_native(make_cfg("alice", alice_dev.clone(), StorageClass::Durable))
        .await
        .expect("boot alice");
    let bob = boot_native(make_cfg("bob", bob_dev.clone(), StorageClass::Durable))
        .await
        .expect("boot bob");
    let custodian = boot_native(make_cfg(
        "custodian",
        cust_dev.clone(),
        StorageClass::AlwaysOn,
    ))
    .await
    .expect("boot custodian");

    // Verify configured max_mesh_frame_bytes matches the gossip headroom budget (64 KiB - 16 KiB = 48 KiB).
    let alice_iroh = alice.iroh.as_ref().expect("alice iroh");
    let bob_iroh = bob.iroh.as_ref().expect("bob iroh");
    let cust_iroh = custodian.iroh.as_ref().expect("cust iroh");
    assert_eq!(
        alice_iroh.max_mesh_frame_bytes(),
        GOSSIP_CONFIG_MAX_MESSAGE_SIZE - GOSSIP_ENVELOPE_OVERHEAD_BYTES
    );

    // Exchange real loopback EndpointAddrs via MemoryLookup (zero external relay required!).
    let addrs = [
        alice_iroh.local_addr(),
        bob_iroh.local_addr(),
        cust_iroh.local_addr(),
    ];
    for drv in [alice_iroh, bob_iroh, cust_iroh] {
        for addr in &addrs {
            drv.add_peer_addr(addr.clone());
        }
    }

    // Authorize each device and exchange UserControl chains.
    for (node, user, dev) in [
        (&alice, &alice_user, &alice_dev),
        (&bob, &bob_user, &bob_dev),
        (&custodian, &cust_user, &cust_dev),
    ] {
        let uc = UserControlRecordV1::sign_genesis(
            user,
            UserControlOp::AuthorizeDevice {
                device: dev.device_id(),
                hpke_pubkey: dev.hpke_public_key(),
            },
        );
        node.local.apply_user_control(uc).await.expect("auth self");
    }
    exchange_user_controls(&[&alice, &bob, &custodian]).await;

    let alice_ep = alice.fabric.endpoint_id();
    let bob_ep = bob.fabric.endpoint_id();
    let cust_ep = custodian.fabric.endpoint_id();

    // 1. Create parent Space domain {Alice, Bob, Custodian} and share across all 3 real nodes.
    let parent_domain = AccessDomainId::from_bytes([0x71; 32]);
    let parent_space = alice
        .os
        .create_space_with_policy(
            parent_domain,
            "/",
            node_substrate::BaseWritePolicy::DomainEditors,
            BTreeMap::from([
                (bob_user.user_id(), GrantableRole::Editor),
                (cust_user.user_id(), GrantableRole::Viewer),
            ]),
            [0x72; 32],
        )
        .await
        .expect("create parent space");
    alice
        .os
        .mount_space(
            parent_domain,
            parent_space.root_dir,
            FsPath::parse("/").expect("r"),
        )
        .expect("mount");
    bob.os
        .mount_space(
            parent_domain,
            parent_space.root_dir,
            FsPath::parse("/").expect("r"),
        )
        .expect("mount");
    share_domain(&alice, &[&bob, &custodian], parent_domain).await;

    // Register peers so real iroh-gossip mesh bootstraps!
    alice.fabric.add_peer(bob_ep);
    alice.fabric.add_peer(cust_ep);
    bob.fabric.add_peer(alice_ep);
    bob.fabric.add_peer(cust_ep);
    custodian.fabric.add_peer(alice_ep);
    custodian.fabric.add_peer(bob_ep);
    alice
        .fabric
        .join_domain_topic(parent_domain)
        .await
        .expect("a join");
    bob.fabric
        .join_domain_topic(parent_domain)
        .await
        .expect("b join");
    custodian
        .fabric
        .join_domain_topic(parent_domain)
        .await
        .expect("c join");

    // 2. Write a 96 KiB compressible file (> 64 KiB -> External(BlobRef) with Zstd chunk compression)
    //    on Alice and sync + fetch blobs over REAL QUIC `PeerLink` to Bob!
    let ns_alice = alice.os.namespace();
    let big_doc: Vec<u8> = b"SpaceKernel real QUIC iroh-driver streaming payload! "
        .iter()
        .copied()
        .cycle()
        .take(96 * 1024)
        .collect();
    ns_alice
        .write(&FsPath::parse("/shared-big.txt").expect("p"), &big_doc)
        .await
        .expect("write big file");

    bob.fabric
        .sync_with_peer(alice_ep, parent_domain)
        .await
        .expect("real QUIC sync_with_peer");
    let ns_bob = bob.os.namespace();
    let bob_big = ns_bob
        .read(&FsPath::parse("/shared-big.txt").expect("p"))
        .await
        .expect("bob read big file over real QUIC");
    assert_eq!(bob_big, big_doc);

    // 3. Verify live `iroh-gossip` E2EE Ephemeral message over real UDP mesh!
    let mut bob_events = bob.fabric.watch();
    let got_ephemeral = wait_until(4_000, || {
        // Retry ephemeral publish lightly while HyParView neighbor handshake completes on loopback
        let alice_fab = Arc::clone(&alice.fabric);
        let _ = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(alice_fab.publish_ephemeral(
                EphemeralPublishRequest {
                    domain: parent_domain,
                    channel: EphemeralChannel::new("presence").expect("ch"),
                    target: EphemeralTarget::Presence { object: None },
                    payload: EphemeralPayload::new(b"alice-online".to_vec()).expect("payload"),
                },
            ))
        });
        while let Ok(ev) = bob_events.try_recv() {
            if matches!(
                ev,
                FabricEvent::EphemeralReceived(msg)
                    if msg.domain == parent_domain && msg.payload.as_slice() == b"alice-online"
            ) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        got_ephemeral,
        "Bob must receive live E2EE Ephemeral message over real iroh-gossip mesh"
    );

    // 4. Real Blind `Drop` over real QUIC:
    //    Alice creates private child domain {Alice, Bob} (Custodian is BLIND!), uploads HPKE
    //    ChildDomainInvite + blind DomainRecords to Custodian over real QUIC, then Alice SHUTS DOWN!
    let child_domain = AccessDomainId::from_bytes([0x73; 32]);
    let child_handle = alice
        .os
        .create_child_domain(
            parent_domain,
            child_domain,
            "Real QUIC Private",
            "/priv",
            BTreeMap::from([(bob_user.user_id(), GrantableRole::Editor)]),
            [0x74; 32],
        )
        .await
        .expect("create private child");
    ns_alice
        .write(
            &FsPath::parse("/priv/secret.txt").expect("p"),
            b"real-quic-blind-drop-secret",
        )
        .await
        .expect("write secret");

    let child_state = alice
        .local
        .domain_state(child_domain)
        .expect("st")
        .expect("ex");
    let mut phase_secrets = BTreeMap::new();
    for dc in child_state.control_records_topo() {
        let cid = dc.control_id();
        if let Some(sec) = alice
            .local
            .domain_phase_secret(child_domain, cid)
            .expect("s")
        {
            phase_secrets.insert(cid, sec);
        }
    }
    let inv_dec = alice
        .fabric
        .send_user_drop_hpke(
            cust_ep,
            parent_domain,
            bob_user.user_id(),
            &UserDropPayloadV1::ChildDomainInvite {
                child_domain,
                parent_domain,
                domain_controls: child_state
                    .control_records_topo()
                    .into_iter()
                    .cloned()
                    .collect(),
                phase_secrets,
                root_object: Some(child_handle.root_dir),
            },
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("real QUIC send_user_drop_hpke");
    assert!(matches!(inv_dec, DropPutDecision::Accepted { .. }));

    let child_secret = alice
        .local
        .domain_phase_secret(child_domain, child_state.head())
        .expect("child sec")
        .expect("some");
    let child_keys = derive_domain_blind_mailbox(child_domain, &child_secret);
    let child_recs = alice
        .local
        .domain_records_async(child_domain)
        .await
        .expect("recs");
    for rec in &child_recs {
        let dec = alice
            .fabric
            .drop_put(
                cust_ep,
                &child_keys,
                DropEnvelopeV1::DomainRecord(rec.clone()),
                DropTtlMs::new(60_000).expect("ttl"),
            )
            .await
            .expect("real QUIC drop_put");
        assert!(matches!(dec, DropPutDecision::Accepted { .. }));
    }

    // Confirm Custodian is 100% blind to child_domain!
    assert!(
        custodian
            .local
            .domain_state(child_domain)
            .expect("d")
            .is_none()
    );

    // COMPLETELY SHUT DOWN ALICE!
    alice.shutdown().await;

    // Bob connects ONLY to Custodian over real QUIC `subscribe_drop` (first receiving the child
    // domain invite + secret via Bob's user inbox, then pulling the child domain records)!
    let parent_head = bob
        .local
        .domain_state(parent_domain)
        .expect("parent")
        .expect("some")
        .head();
    let parent_secret = bob
        .local
        .domain_phase_secret(parent_domain, parent_head)
        .expect("parent sec")
        .expect("some");
    let bob_user_keys =
        derive_user_blind_mailbox(parent_domain, &parent_secret, bob_user.user_id());
    let sub = bob
        .fabric
        .subscribe_drop(cust_ep, vec![bob_user_keys, child_keys])
        .await
        .expect("real QUIC subscribe_drop");

    let synced_from_drop = {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
        let mut ok = false;
        while tokio::time::Instant::now() < deadline {
            if bob
                .local
                .domain_records_async(child_domain)
                .await
                .map(|r| r.len() >= child_recs.len())
                .unwrap_or(false)
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        ok
    };
    assert!(
        synced_from_drop,
        "Bob must receive private child domain invite & records over real QUIC Drop after Alice shut down"
    );
    sub.abort();

    bob.os
        .mount_space(
            child_domain,
            child_handle.root_dir,
            FsPath::parse("/priv").expect("mp"),
        )
        .expect("mount");
    let secret_back = ns_bob
        .read(&FsPath::parse("/priv/secret.txt").expect("p"))
        .await
        .expect("bob read secret");
    assert_eq!(secret_back, b"real-quic-blind-drop-secret");

    bob.shutdown().await;
    custodian.shutdown().await;
}

#[tokio::test]
async fn two_phase_space_creation_commit_abort_and_startup_sweep_e2e() {
    use space_os::runtime_services::host;
    use space_os::runtime_services::model::{FsWritePolicy, HostSpaceFsTarget};

    node_bootstrap::ensure_platform_driver_registered();
    let dir = TempDirGuard::new("two-phase-space");
    let data_dir = dir.path.join("node").to_string_lossy().into_owned();
    let key_file = Some(dir.path.join("master.key").to_string_lossy().into_owned());
    let bind_addr = Some("127.0.0.1:0".to_owned());

    let nid = host::open_node(data_dir.clone(), key_file.clone(), bind_addr.clone(), true)
        .await
        .expect("open node");
    let init = host::create_node_identity(nid)
        .await
        .expect("create node identity");

    // 1. Newly created Personal Space is unmaterialized and hidden until userland commits it!
    assert!(
        host::list_spaces(nid).await.expect("list").is_empty(),
        "unmaterialized Personal Space MUST remain hidden from list_spaces before commit"
    );

    // 2. Stage a collaborative Space, populate it BEFORE commit, verify hidden -> visible after commit.
    let staged_ok = host::begin_create_space(nid, None)
        .await
        .expect("begin collaborative space");
    assert!(
        host::list_spaces(nid).await.expect("list").is_empty(),
        "staged collaborative Space MUST remain hidden before commit"
    );
    let staging_target = HostSpaceFsTarget::Staging {
        staging_id: staged_ok.staging_id.clone(),
    };
    host::host_space_fs_mkdir(
        nid,
        staging_target.clone(),
        "/data".to_owned(),
        Some(FsWritePolicy::DomainEditors),
    )
    .await
    .expect("mkdir /data");
    host::host_space_fs_mkdir(
        nid,
        staging_target.clone(),
        "/.meta".to_owned(),
        Some(FsWritePolicy::ManagersOnly),
    )
    .await
    .expect("mkdir /.meta");
    host::host_space_fs_mkdir(
        nid,
        staging_target.clone(),
        "/.meta/space".to_owned(),
        Some(FsWritePolicy::ManagersOnly),
    )
    .await
    .expect("mkdir /.meta/space");
    let info_bytes = br#"{"schema_version":1,"name":"Alpha Lab"}"#.to_vec();
    host::host_space_fs_write(
        nid,
        staging_target.clone(),
        "/.meta/space/info.json".to_owned(),
        info_bytes.clone(),
        Some(FsWritePolicy::ManagersOnly),
    )
    .await
    .expect("write info.json");

    let committed = host::commit_create_space(nid, staged_ok.staging_id)
        .await
        .expect("commit collaborative space");
    assert_eq!(committed.space_hex, staged_ok.space_hex);
    let visible = host::list_spaces(nid).await.expect("list after commit");
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].space_hex, committed.space_hex);

    let read_back = host::host_space_fs_read(
        nid,
        HostSpaceFsTarget::Space {
            space_hex: committed.space_hex.clone(),
        },
        "/.meta/space/info.json".to_owned(),
    )
    .await
    .expect("read committed info.json");
    assert_eq!(read_back, info_bytes);

    // 3. Explicit abort removes the staged Space immediately.
    let staged_abort = host::begin_create_space(nid, None)
        .await
        .expect("begin aborted space");
    host::abort_create_space(nid, staged_abort.staging_id.clone())
        .await
        .expect("abort space");
    assert!(
        host::commit_create_space(nid, staged_abort.staging_id)
            .await
            .is_err(),
        "committing an aborted staging handle must fail"
    );

    // 4. Simulate crash with an abandoned unmaterialized collaborative Space AND an unmaterialized Personal Space:
    //    On reopen, `sweep_unmaterialized_spaces` MUST forget the abandoned collaborative Space while
    //    PRESERVING Personal Space so single-device boot resume can initialize and commit it!
    let staged_crash = host::begin_create_space(nid, None)
        .await
        .expect("begin crash space");
    let _crashed_hex = staged_crash.space_hex.clone();
    host::close_node(nid).await.expect("close node");

    let nid2 = host::open_node(data_dir, key_file, bind_addr, true)
        .await
        .expect("reopen node");
    let after_reopen = host::list_spaces(nid2).await.expect("list after reopen");
    assert_eq!(
        after_reopen.len(),
        1,
        "only the committed collaborative Space should be visible after crash reopen"
    );
    assert_eq!(after_reopen[0].space_hex, committed.space_hex);

    // Boot resume of Personal Space MUST succeed cleanly after crash!
    let resumed_personal = host::begin_create_space(nid2, Some(init.personal_space_hex.clone()))
        .await
        .expect("resume personal space after crash");
    host::host_space_fs_mkdir(
        nid2,
        HostSpaceFsTarget::Staging {
            staging_id: resumed_personal.staging_id.clone(),
        },
        "/data".to_owned(),
        Some(FsWritePolicy::DomainEditors),
    )
    .await
    .expect("mkdir personal /data");
    let committed_personal = host::commit_create_space(nid2, resumed_personal.staging_id)
        .await
        .expect("commit personal space");
    assert!(committed_personal.is_personal);
    assert_eq!(committed_personal.space_hex, init.personal_space_hex);

    let final_spaces = host::list_spaces(nid2).await.expect("final list");
    assert_eq!(final_spaces.len(), 2);

    host::close_node(nid2).await.expect("close node 2");
}
