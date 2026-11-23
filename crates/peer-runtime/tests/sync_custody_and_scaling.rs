#![cfg(not(target_arch = "wasm32"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iroh::RelayMode;
use iroh::endpoint::presets;
use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
use peer_runtime::{OsEntropy, RuntimeConfig, RuntimeHandle};
use peer_transport::TransportEndpoint;
use peer_workflows::{
    FileProtectionPhase, Host, HostLockState, KeyHostInteraction, LocalCustodySpec,
    RecoveryMaterialHost, RecoverySetupRequest, RecoveryTargetSpec,
};
use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
use protocol_crypto::EntropySource;
use protocol_types::recovery::{CustodyActor, CustodyDurability};
use protocol_types::{
    BackupId, EntryName, FileImportId, IdentityProfileId, OperationId, ProtocolProfileId,
    RecoveryTargetId, ResourceId, ResourceRef, SpaceId,
};
use replica_kernel::Subject;

const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd1; 32]);
const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc1; 32]);

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("noosalt-rt-s3-{}-{tag}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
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

async fn spawn_initialized_node(
    tag: &str,
    poll_interval: Duration,
) -> (
    ScratchDir,
    Subject,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
    FileStoreKeyHost,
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
    config.poll_interval = poll_interval;
    config.connect_timeout = Duration::from_millis(400);
    config.backoff_base = Duration::from_millis(120);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (dir, subject, handle, addrs, key_host)
}

async fn spawn_blank_node(
    tag: &str,
    poll_interval: Duration,
) -> (
    ScratchDir,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    let dir = ScratchDir::new(tag);
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let (endpoint, addrs) = bind_loopback_endpoint().await;
    let repo = SqliteRepository::discover(&db_path)
        .unwrap()
        .into_repository();
    let host = Host::create_blank_installation(
        repo,
        |store| FileObjectRepository::create(&obj_path, store),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let mut config = RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE);
    config.poll_interval = poll_interval;
    config.connect_timeout = Duration::from_millis(400);
    config.backoff_base = Duration::from_millis(120);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (dir, handle, addrs)
}

async fn poll_until<T>(label: &str, timeout: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = f() {
            return val;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for convergence: {label}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn pair_blank_node(
    approver: &RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    approver_addrs: Vec<SocketAddr>,
    enrollee: &RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
) -> Subject {
    let offer = approver.create_pairing_offer().unwrap();
    let ceremony = offer.ceremony;
    enrollee.join_pairing(offer, approver_addrs).await.unwrap();
    poll_until("approver verified pairing", Duration::from_secs(10), || {
        approver
            .list_approver_pairings()
            .ok()?
            .into_iter()
            .find(|p| p.ceremony == ceremony && p.verified)
    })
    .await;
    approver.approve_pairing(ceremony).unwrap();
    poll_until("enrollee enrolled", Duration::from_secs(10), || {
        enrollee.status().ok()?.subject
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_node_outbound_peer_custody_reaches_extra_replica_verified_over_quic() {
    let mut entropy = OsEntropy::open().unwrap();
    let (_d1, alice1_subj, alice1, alice1_addrs, _k1) =
        spawn_initialized_node("custody-a1", Duration::from_millis(50)).await;
    let (_d2, alice2, alice2_addrs) =
        spawn_blank_node("custody-a2", Duration::from_millis(50)).await;

    let alice2_subj = pair_blank_node(&alice1, alice1_addrs, &alice2).await;
    alice1
        .register_peer_addr(alice2.endpoint_id(), alice2_addrs)
        .unwrap();

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    alice1
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("Vault").unwrap(),
        )
        .unwrap();
    let file_ref = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let receipt = alice1
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            file_ref,
            b"protected ciphertext payload across two devices",
        )
        .unwrap();
    alice1
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("secret.txt").unwrap(),
            file_ref,
        )
        .unwrap();

    let destination = RecoveryTargetId::from_bytes(rand_32(&mut entropy));
    let backup = BackupId::from_bytes(rand_32(&mut entropy));

    alice2
        .approve_local_custody(
            destination,
            LocalCustodySpec {
                owner: alice1_subj.user,
                actor: CustodyActor::PeerDevice(alice2_subj),
                durability: CustodyDurability::IndependentDurable,
            },
        )
        .unwrap();
    alice1
        .approve_recovery_target(
            destination,
            RecoveryTargetSpec {
                actor: CustodyActor::PeerDevice(alice2_subj),
                durability: CustodyDurability::IndependentDurable,
            },
        )
        .unwrap();
    alice1
        .protect_file_version(file_ref, receipt.version, backup)
        .unwrap();

    let verified = poll_until(
        "outbound custody reaches ExtraReplicaVerified",
        Duration::from_secs(10),
        || {
            let status = alice1
                .file_protection_status(file_ref, receipt.version)
                .ok()?;
            (status.phase == FileProtectionPhase::ExtraReplicaVerified
                && alice1.pending_custody_tasks().ok()?.is_empty())
            .then_some(status)
        },
    )
    .await;
    assert_eq!(verified.phase, FileProtectionPhase::ExtraReplicaVerified);

    alice2.shutdown().await;
    alice1.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_and_unlock_evict_pooled_connections_and_resume_immediately() {
    let mut entropy = OsEntropy::open().unwrap();
    // Long poll interval on alice1 proves unlock() wakes sync directly instead of relying on polling.
    let (_d1, alice1_subj, alice1, alice1_addrs, key1) =
        spawn_initialized_node("lock-a1", Duration::from_secs(30)).await;
    let (_d2, alice2, alice2_addrs) = spawn_blank_node("lock-a2", Duration::from_millis(50)).await;

    let _alice2_subj = pair_blank_node(&alice1, alice1_addrs, &alice2).await;
    alice1
        .register_peer_addr(alice2.endpoint_id(), alice2_addrs)
        .unwrap();

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    alice1
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("Shared").unwrap(),
        )
        .unwrap();
    let f1 = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice1
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            f1,
            b"initial",
        )
        .unwrap();
    alice1
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("f1.txt").unwrap(),
            f1,
        )
        .unwrap();

    poll_until("alice2 synced f1", Duration::from_secs(10), || {
        alice2.read_file(f1).ok().filter(|r| r.bytes == b"initial")
    })
    .await;

    // Have alice2 write an entry and let alice1 pull it so alice1 holds a pooled connection.
    let f_pre = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice2
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            f_pre,
            b"pooled",
        )
        .unwrap();
    alice2
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("f_pre.txt").unwrap(),
            f_pre,
        )
        .unwrap();
    alice1.sync_now().unwrap();
    poll_until("alice1 synced f_pre", Duration::from_secs(4), || {
        alice1
            .read_file(f_pre)
            .ok()
            .filter(|r| r.bytes == b"pooled")
    })
    .await;

    assert_eq!(alice1.lock().unwrap(), HostLockState::Locked);

    let f2 = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice2
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            f2,
            b"written while peer locked",
        )
        .unwrap();
    alice2
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("f2.txt").unwrap(),
            f2,
        )
        .unwrap();

    let (_key1, unlocked_subj) = alice1
        .unlock(alice1_subj, key1, KeyHostInteraction::UserInitiated)
        .await
        .unwrap_or_else(|(_, err)| panic!("unlock failed: {err:?}"));
    assert_eq!(unlocked_subj, alice1_subj);

    // Must resume well inside alice1's 30s poll_interval with zero manual sync_now().
    let read = poll_until("alice1 synced f2 on unlock", Duration::from_secs(4), || {
        alice1.read_file(f2).ok()
    })
    .await;
    assert_eq!(read.bytes, b"written while peer locked");

    alice2.shutdown().await;
    alice1.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_peer_backoff_does_not_starve_online_peer_and_write_wakes_idle() {
    let mut entropy = OsEntropy::open().unwrap();
    let (_d1, _alice1_subj, alice1, alice1_addrs, _k1) =
        spawn_initialized_node("scale-a1", Duration::from_millis(200)).await;
    let (_d2, alice2, alice2_addrs) =
        spawn_blank_node("scale-a2", Duration::from_millis(200)).await;
    let (_d3, alice3, alice3_addrs) =
        spawn_blank_node("scale-a3", Duration::from_millis(200)).await;

    let _ = pair_blank_node(&alice1, alice1_addrs.clone(), &alice2).await;
    let _ = pair_blank_node(&alice1, alice1_addrs, &alice3).await;
    alice1
        .register_peer_addr(alice2.endpoint_id(), alice2_addrs)
        .unwrap();
    alice1
        .register_peer_addr(alice3.endpoint_id(), alice3_addrs)
        .unwrap();

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    alice1
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("Cluster").unwrap(),
        )
        .unwrap();
    let seed_ref = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice1
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            seed_ref,
            b"seed",
        )
        .unwrap();
    alice1
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("seed.txt").unwrap(),
            seed_ref,
        )
        .unwrap();

    poll_until("alice2 converged seed", Duration::from_secs(10), || {
        alice2.read_file(seed_ref).ok()
    })
    .await;
    poll_until("alice3 converged seed", Duration::from_secs(10), || {
        alice3.read_file(seed_ref).ok()
    })
    .await;

    // Take alice3 offline and let alice2 settle into idle backoff while alice3 backs off on failures.
    alice3.shutdown().await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Local write must wake idle-backed-off alice2 immediately despite offline alice3.
    let wake_ref = ResourceRef {
        domain: space_id.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice1
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            wake_ref,
            b"immediate local write wake",
        )
        .unwrap();
    alice1
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("wake.txt").unwrap(),
            wake_ref,
        )
        .unwrap();

    let read = poll_until(
        "online alice2 wakes immediately despite idle backoff and offline alice3",
        Duration::from_secs(2),
        || alice2.read_file(wake_ref).ok(),
    )
    .await;
    assert_eq!(read.bytes, b"immediate local write wake");

    alice2.shutdown().await;
    alice1.shutdown().await;
}
