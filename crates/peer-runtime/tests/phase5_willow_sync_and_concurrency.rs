#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iroh::RelayMode;
use iroh::endpoint::presets;
use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
use peer_runtime::{
    BodySyncPolicy, DomainAreaSubscription, GcPolicy, OsEntropy, RuntimeConfig, RuntimeHandle,
};
use peer_transport::TransportEndpoint;
use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
use protocol_crypto::EntropySource;
use protocol_types::{
    EntryName, FileImportId, IdentityProfileId, OperationId, ProtocolProfileId, ResourceId,
    ResourceRef, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::{GrantAudience, Subject};

const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xe1; 32]);
const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xe2; 32]);

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("noosalt-rt-p5-{}-{tag}-{seq}", std::process::id()));
        if let Err(_err) = std::fs::remove_dir_all(&path) {}
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if let Err(_err) = std::fs::remove_dir_all(&self.path) {}
    }
}

fn rand_32(entropy: &mut OsEntropy) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    entropy.fill_256_bits(&mut bytes).unwrap();
    bytes
}

async fn bind_loopback_endpoint() -> (TransportEndpoint, Vec<SocketAddr>) {
    let builder = iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .unwrap();
    let endpoint = TransportEndpoint::bind(builder).await.unwrap();
    let addrs = endpoint.addr().ip_addrs().copied().collect();
    (endpoint, addrs)
}

async fn spawn_node(
    tag: &str,
    config_fn: impl FnOnce(&mut RuntimeConfig),
) -> (
    ScratchDir,
    Subject,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    let dir = ScratchDir::new(tag);
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let recovery_path = dir.path.join("recovery.card");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let mut rec_host = FileRecoveryMaterialHost::approve_target(&recovery_path).unwrap();
    let (endpoint, addrs) = bind_loopback_endpoint().await;
    let repo = SqliteRepository::discover(&db_path)
        .unwrap()
        .into_repository();
    let setup = RecoverySetupRequest {
        target: rec_host.target(),
        operation: OperationId::from_bytes(rand_32(&mut entropy)),
        profile: ID_PROFILE,
    };
    let host = Host::create_installation(
        repo,
        |store| FileObjectRepository::create(&obj_path, store),
        &mut key_host,
        &mut rec_host,
        setup,
        endpoint.id(),
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let subject = host.status().subject.unwrap();
    let mut config = RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE);
    config.poll_interval = Duration::from_millis(100);
    config_fn(&mut config);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (dir, subject, handle, addrs)
}

async fn invite_and_join(
    alice: &RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    alice_addrs: &[SocketAddr],
    bob: &RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    bob_subject: Subject,
    bob_addrs: &[SocketAddr],
    space: SpaceId,
    role: Role,
) {
    let inv = alice
        .create_space_invitation(
            space,
            role,
            true,
            GrantAudience::Targeted(bob_subject.user),
            None,
        )
        .unwrap();
    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.to_vec())
        .unwrap();
    bob.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.to_vec())], None)
        .await
        .unwrap();
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();
}

async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(pred(), "timed out waiting for condition");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_demand_body_sync_skips_eager_bodies_and_fetches_on_read() {
    let mut entropy = OsEntropy::open().unwrap();
    let (_d_a, _s_a, alice, a_addrs) = spawn_node("od-alice", |_| {}).await;
    let (_d_b, s_b, bob, b_addrs) = spawn_node("od-bob", |cfg| {
        cfg.body_sync_policy = BodySyncPolicy::OnDemand;
    })
    .await;

    let space = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space,
            EntryName::new("OnDemandSpace").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = space.root_ref();

    let mut targets = Vec::new();
    for idx in 0..8_u8 {
        let target = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(&mut entropy)),
        };
        let body = vec![idx.wrapping_add(1); 8192];
        alice
            .create_mounted_file(
                FileImportId::from_bytes(rand_32(&mut entropy)),
                OperationId::from_bytes(rand_32(&mut entropy)),
                root_ref,
                EntryName::new(&format!("doc-{idx}.bin")).unwrap(),
                target,
                &body,
            )
            .unwrap();
        targets.push((target, body));
    }

    invite_and_join(&alice, &a_addrs, &bob, s_b, &b_addrs, space, Role::Viewer).await;

    // Wait for all 8 directory entries and file metadata to converge on Bob.
    wait_until(Duration::from_secs(10), || {
        bob.list_directory(root_ref)
            .is_ok_and(|l| l.entries.len() == 8)
            && targets.iter().all(|(t, _)| {
                bob.list_file_history(*t)
                    .is_ok_and(|h| !h.versions.is_empty())
            })
    })
    .await;

    // Under OnDemand, ZERO file bodies should be downloaded locally yet.
    for (target, _) in &targets {
        assert!(
            bob.read_file(*target).is_err(),
            "expected body to remain un-fetched under BodySyncPolicy::OnDemand"
        );
    }

    // Async committed read transparently fetches ONLY targets[3] on demand.
    let read = bob.read_file_committed(targets[3].0).await.unwrap();
    assert_eq!(read.bytes, targets[3].1);

    // Other unrequested files still remain un-fetched locally.
    assert!(bob.read_file(targets[0].0).is_err());
    assert!(bob.read_file(targets[7].0).is_err());

    // Subsequent sync read of targets[3] succeeds locally from cache.
    assert_eq!(bob.read_file(targets[3].0).unwrap().bytes, targets[3].1);

    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn area_subtree_subscription_mirrors_only_subscribed_directory_and_supports_lazy_sibling_read()
 {
    let mut entropy = OsEntropy::open().unwrap();
    let (_d_a, _s_a, alice, a_addrs) = spawn_node("area-alice", |_| {}).await;
    let (_d_b, s_b, bob, b_addrs) = spawn_node("area-bob", |cfg| {
        cfg.body_sync_policy = BodySyncPolicy::OnDemand;
    })
    .await;

    let space = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space,
            EntryName::new("AreaSpace").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = space.root_ref();

    let area_a = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let area_b = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_directory(
            OperationId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("subscribed").unwrap(),
            area_a,
        )
        .unwrap();
    alice
        .create_mounted_directory(
            OperationId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("cold").unwrap(),
            area_b,
        )
        .unwrap();

    let file_a = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let file_b = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let body_a = vec![0xaa_u8; 4096];
    let body_b = vec![0xbb_u8; 4096];
    alice
        .create_mounted_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            area_a,
            EntryName::new("hot.bin").unwrap(),
            file_a,
            &body_a,
        )
        .unwrap();
    alice
        .create_mounted_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            area_b,
            EntryName::new("cold.bin").unwrap(),
            file_b,
            &body_b,
        )
        .unwrap();

    // Subscribe Bob ONLY to the `area_a` subtree before joining.
    bob.set_domain_area_subscription(
        domain,
        DomainAreaSubscription::Subtrees {
            directories: BTreeSet::from([area_a.resource]),
            files: BTreeSet::new(),
        },
    )
    .unwrap();

    invite_and_join(&alice, &a_addrs, &bob, s_b, &b_addrs, space, Role::Viewer).await;

    // Subscribed file_a body mirrors eagerly, while metadata of file_b converges without body.
    wait_until(Duration::from_secs(10), || {
        bob.read_file(file_a).is_ok_and(|r| r.bytes == body_a)
            && bob
                .list_file_history(file_b)
                .is_ok_and(|h| !h.versions.is_empty())
    })
    .await;

    // Cold sibling file_b was NOT eagerly downloaded.
    assert!(bob.read_file(file_b).is_err());

    // Reading cold sibling file_b via committed API transparently pulls it on demand.
    let read_b = bob.read_file_committed(file_b).await.unwrap();
    assert_eq!(read_b.bytes, body_b);

    // Explicit GC reclaims the unsubscribed file_b remote cache while preserving subscribed file_a!
    let report = bob.collect_garbage_committed().await.unwrap();
    assert!(
        report.reclaimed_objects >= 2,
        "expected unsubscribed remote body closure to be reclaimed, got {report:?}"
    );
    assert_eq!(bob.read_file(file_a).unwrap().bytes, body_a);
    assert!(bob.read_file(file_b).is_err());

    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_gc_reclaims_superseded_remote_bodies_and_preserves_local_originals() {
    let mut entropy = OsEntropy::open().unwrap();
    let (_d_a, _s_a, alice, a_addrs) = spawn_node("gc-alice", |_| {}).await;
    let (_d_b, s_b, bob, b_addrs) = spawn_node("gc-bob", |cfg| {
        cfg.gc_policy = GcPolicy {
            auto_collect_superseded: false,
            max_unprotected_bytes: None,
        };
    })
    .await;

    let space = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space,
            EntryName::new("GcSpace").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = space.root_ref();
    let shared_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let v1_body = vec![0x11_u8; 24 * 1024];
    let (v1, _, _) = alice
        .create_mounted_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("evolving.bin").unwrap(),
            shared_file,
            &v1_body,
        )
        .unwrap();

    invite_and_join(&alice, &a_addrs, &bob, s_b, &b_addrs, space, Role::Editor).await;

    // Wait for Bob to mirror v1.
    wait_until(Duration::from_secs(10), || {
        bob.read_file(shared_file)
            .is_ok_and(|r| r.version == v1.version && r.bytes == v1_body)
    })
    .await;

    // Bob also writes a local file (protected by LocalOriginal) which GC must NEVER evict.
    let local_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let local_v1_body = vec![0x55_u8; 16 * 1024];
    let (local_v1, _, _) = bob
        .create_mounted_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("local-orig.bin").unwrap(),
            local_file,
            &local_v1_body,
        )
        .unwrap();
    let local_v2_body = vec![0x66_u8; 16 * 1024];
    bob.save_file(
        FileImportId::from_bytes(rand_32(&mut entropy)),
        local_file,
        local_v1.version,
        &local_v2_body,
    )
    .unwrap();

    // Alice supersedes shared_file with v2 and v3; Bob syncs v2 then v3.
    let v2_body = vec![0x22_u8; 24 * 1024];
    let v2 = alice
        .save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            shared_file,
            v1.version,
            &v2_body,
        )
        .unwrap();
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();
    wait_until(Duration::from_secs(10), || {
        bob.read_file(shared_file)
            .is_ok_and(|r| r.version == v2.version && r.bytes == v2_body)
    })
    .await;

    let v3_body = vec![0x33_u8; 24 * 1024];
    let v3 = alice
        .save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            shared_file,
            v2.version,
            &v3_body,
        )
        .unwrap();
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();
    wait_until(Duration::from_secs(10), || {
        bob.read_file(shared_file)
            .is_ok_and(|r| r.version == v3.version && r.bytes == v3_body)
    })
    .await;

    // Run GC on Bob: superseded remote v1 and v2 bodies must be reclaimed!
    let report = bob.collect_garbage_committed().await.unwrap();
    assert!(
        report.reclaimed_objects >= 4,
        "expected superseded remote v1+v2 closures to be reclaimed, got {report:?}"
    );
    // Live tip v3 stays readable.
    assert_eq!(bob.read_file(shared_file).unwrap().bytes, v3_body);
    // Superseded local original v1 stays protected by ProtectionReason::LocalOriginal!
    assert_eq!(
        bob.read_file_version(local_file, local_v1.version)
            .unwrap()
            .bytes,
        local_v1_body
    );

    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_leased_reads_and_off_lock_sealing_work_in_parallel() {
    let mut entropy = OsEntropy::open().unwrap();
    let (_dir, _subj, node, _addrs) = spawn_node("conc-rw", |_| {}).await;
    let space = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = node
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space,
            EntryName::new("ConcurrentSpace").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = space.root_ref();

    let big_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let big_payload: Vec<u8> = (0_usize..(2 * 1024 * 1024))
        .map(|i| i.wrapping_mul(31).to_le_bytes()[0])
        .collect();
    let (v1, _, _) = node
        .create_mounted_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("big.bin").unwrap(),
            big_file,
            &big_payload,
        )
        .unwrap();

    // Launch 4 concurrent readers + 1 concurrent large-file writer (exercises off-lock seal + concurrent leased reads).
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let h = node.clone();
        let expected = big_payload.clone();
        tasks.push(tokio::spawn(async move {
            let res = h.read_file_committed(big_file).await.unwrap();
            assert_eq!(res.bytes, expected);
            let slice = h
                .read_file_range_committed(big_file, v1.version, 1024..(1024 + 65536))
                .await
                .unwrap();
            assert_eq!(slice, expected[1024..(1024 + 65536)]);
        }));
    }
    let writer_handle = node.clone();
    let write_target = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let write_import = FileImportId::from_bytes(rand_32(&mut entropy));
    let write_mount_op = OperationId::from_bytes(rand_32(&mut entropy));
    let write_payload = vec![0x7c_u8; 512 * 1024];
    let write_task = tokio::task::spawn_blocking(move || {
        writer_handle
            .create_mounted_file(
                write_import,
                write_mount_op,
                root_ref,
                EntryName::new("written-concurrently.bin").unwrap(),
                write_target,
                &write_payload,
            )
            .unwrap()
    });

    for t in tasks {
        t.await.unwrap();
    }
    let (written, _, _) = write_task.await.unwrap();
    assert_eq!(written.total_length, 512 * 1024);

    node.shutdown().await;
}
