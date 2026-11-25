#![cfg(not(target_arch = "wasm32"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iroh::RelayMode;
use iroh::endpoint::presets;
use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
use peer_runtime::{
    BlindDeliveryMode, BodySyncPolicy, ConversationParentAccess, FileImportOrigin, ObserveScope,
    OsEntropy, ProductEvent, ResourceDeliveryStatus, RuntimeConfig, RuntimeCursor, RuntimeError,
    RuntimeHandle,
};
use peer_workflows::{
    FileProtectionPhase, Host, KeyHostInteraction, LocalCustodySpec, OutboxPhase, ProductError,
    RecoveryMaterialHost, RecoverySetupRequest, RecoveryTargetSpec,
};
use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
use protocol_crypto::EntropySource;
use protocol_types::blind_mailbox::{
    BlindNamespaceV1, BlindPayloadV1, MAX_BLIND_ENVELOPE_PAYLOAD_BYTES,
    SYS_TOPIC_DOMAIN_DELTA_CAPSULE, StorageClass,
};
use protocol_types::codec::WireValue;
use protocol_types::conversation::{
    ConversationKind, ConversationReceiptKindV1, SealedConversationInviteV1,
};
use protocol_types::recovery::{CustodyActor, CustodyDurability};
use protocol_types::{
    AccessDomainId, BackupId, EntryName, FileImportId, GroupId, IdentityProfileId, LogEventRoot,
    MAX_INLINE_LOG_SEGMENT_BYTES, OperationId, ProtocolProfileId, RecoveryTargetId, ResourceId,
    ResourceRef, ResourceWritePolicy, SpaceId, StorageEpoch, UserId,
};
use replica_kernel::authority::Role;
use replica_kernel::{GrantAudience, RuleError, Subject};

const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xf1; 32]);
const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xf2; 32]);

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "noosalt-conv-mc-{}-{tag}-{seq}",
            std::process::id()
        ));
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

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

async fn bind_loopback_with_secret(
    secret: iroh::SecretKey,
    port: u16,
) -> (peer_transport::TransportEndpoint, Vec<SocketAddr>) {
    let builder = iroh::Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, port))
        .unwrap();
    let endpoint = peer_transport::TransportEndpoint::bind(builder)
        .await
        .unwrap();
    let addrs = endpoint.addr().ip_addrs().copied().collect();
    (endpoint, addrs)
}

async fn spawn_initialized_with_config(
    dir: &ScratchDir,
    secret: iroh::SecretKey,
    configure: impl FnOnce(&mut RuntimeConfig),
) -> (
    Subject,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let recovery_path = dir.path.join("recovery.card");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let mut rec_host = FileRecoveryMaterialHost::approve_target(&recovery_path).unwrap();
    let (endpoint, addrs) = bind_loopback_with_secret(secret, 0).await;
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
    config.event_log_capacity = 256;
    config.poll_interval = Duration::from_millis(50);
    config.connect_timeout = Duration::from_millis(2500);
    config.invitation_entrypoint_timeout = Duration::from_millis(400);
    config.invitation_retry_base = Duration::from_millis(120);
    config.backoff_base = Duration::from_millis(120);
    config.blind_mailbox.storage_dir = Some(dir.path.join("blind_mailbox"));
    configure(&mut config);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (subject, handle, addrs)
}

async fn spawn_initialized_with_secret(
    dir: &ScratchDir,
    secret: iroh::SecretKey,
) -> (
    Subject,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    spawn_initialized_with_config(dir, secret, |_| {}).await
}

async fn spawn_initialized_with_mailbox(
    dir: &ScratchDir,
    secret: iroh::SecretKey,
    mailbox_dir: Option<PathBuf>,
) -> (
    Subject,
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    spawn_initialized_with_config(dir, secret, |config| {
        config.blind_mailbox.storage_dir = mailbox_dir;
    })
    .await
}

async fn spawn_blank_node(
    tag: &str,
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
    let secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let (endpoint, addrs) = bind_loopback_with_secret(secret, 0).await;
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
    config.poll_interval = Duration::from_millis(50);
    config.connect_timeout = Duration::from_millis(500);
    config.backoff_base = Duration::from_millis(120);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (dir, handle, addrs)
}

async fn reopen_unlocked_with_config(
    dir: &ScratchDir,
    subject: Subject,
    secret: iroh::SecretKey,
    configure: impl FnOnce(&mut RuntimeConfig),
) -> (
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let (endpoint, addrs) = bind_loopback_with_secret(secret, 0).await;
    let repo = SqliteRepository::discover(&db_path)
        .unwrap()
        .into_repository();
    let host = Host::open_existing(
        repo,
        |_| FileObjectRepository::open(&obj_path),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let mut config = RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE);
    config.event_log_capacity = 256;
    config.poll_interval = Duration::from_millis(50);
    config.connect_timeout = Duration::from_millis(2500);
    config.invitation_entrypoint_timeout = Duration::from_millis(400);
    config.invitation_retry_base = Duration::from_millis(120);
    config.backoff_base = Duration::from_millis(120);
    config.blind_mailbox.storage_dir = Some(dir.path.join("blind_mailbox"));
    configure(&mut config);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    let _ = handle
        .unlock(subject, key_host, KeyHostInteraction::UserInitiated)
        .await
        .unwrap_or_else(|(_, e)| panic!("unlock failed: {e:?}"));
    (handle, addrs)
}

async fn reopen_unlocked(
    dir: &ScratchDir,
    subject: Subject,
    secret: iroh::SecretKey,
) -> (
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    reopen_unlocked_with_config(dir, subject, secret, |_| {}).await
}

fn open_unlocked_host(
    dir: &ScratchDir,
    subject: Subject,
) -> Host<SqliteInstallationRepository, FileObjectRepository> {
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let repo = SqliteRepository::discover(&db_path)
        .unwrap()
        .into_repository();
    let mut host = Host::open_existing(
        repo,
        |_| FileObjectRepository::open(&obj_path),
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    host.unlock(
        subject,
        &mut key_host,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    host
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
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

async fn poll_until_async<T, F, Fut>(label: &str, timeout: Duration, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = f().await {
            return val;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for convergence: {label}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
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

fn dir_contains_bytes(root: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if dir_contains_bytes(&path, needle) {
                return true;
            }
        } else if let Ok(data) = std::fs::read(&path)
            && data.windows(needle.len()).any(|w| w == needle)
        {
            return true;
        }
    }
    false
}

fn count_bin_files(root: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut total = 0_usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            total += count_bin_files(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("bin") {
            total += 1;
        }
    }
    total
}

struct ThreeMemberSpace {
    charlie_dir: ScratchDir,
    alice_dir: ScratchDir,
    bob_dir: ScratchDir,
    charlie_secret: iroh::SecretKey,
    alice_secret: iroh::SecretKey,
    bob_secret: iroh::SecretKey,
    charlie_subj: Subject,
    charlie: RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    charlie_addrs: Vec<SocketAddr>,
    alice_subj: Subject,
    alice: RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    alice_addrs: Vec<SocketAddr>,
    bob_subj: Subject,
    bob: RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    _bob_addrs: Vec<SocketAddr>,
    parent_space: SpaceId,
}

async fn setup_three_member_space(
    entropy: &mut OsEntropy,
    charlie_mb_dir: Option<PathBuf>,
) -> ThreeMemberSpace {
    let charlie_dir = ScratchDir::new("mb-charlie");
    let alice_dir = ScratchDir::new("mb-alice");
    let bob_dir = ScratchDir::new("mb-bob");

    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(entropy));
    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(entropy));

    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_mailbox(&charlie_dir, charlie_secret.clone(), charlie_mb_dir).await;
    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_mailbox(&alice_dir, alice_secret.clone(), None).await;
    let (bob_subj, bob, bob_addrs) =
        spawn_initialized_with_mailbox(&bob_dir, bob_secret.clone(), None).await;

    let parent_space = SpaceId::from_bytes(rand_32(entropy));
    charlie
        .create_space(
            OperationId::from_bytes(rand_32(entropy)),
            parent_space,
            EntryName::new("BlindTeam").unwrap(),
        )
        .unwrap();

    let inv_alice = charlie
        .create_space_invitation(
            parent_space,
            Role::Editor,
            true,
            GrantAudience::Targeted(alice_subj.user),
            None,
        )
        .unwrap();
    let inv_bob = charlie
        .create_space_invitation(
            parent_space,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();

    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();

    alice
        .claim_invitation(
            inv_alice,
            vec![(charlie.endpoint_id(), charlie_addrs.clone())],
            None,
        )
        .await
        .unwrap();
    bob.claim_invitation(
        inv_bob,
        vec![(charlie.endpoint_id(), charlie_addrs.clone())],
        None,
    )
    .await
    .unwrap();

    charlie.sync_now().unwrap();
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();

    poll_until("3 members converge", Duration::from_secs(12), || {
        let a = alice
            .domain_summary(parent_space.default_domain())
            .ok()
            .is_some_and(|d| d.members.len() == 3);
        let b = bob
            .domain_summary(parent_space.default_domain())
            .ok()
            .is_some_and(|d| d.members.len() == 3);
        let c = charlie
            .domain_summary(parent_space.default_domain())
            .ok()
            .is_some_and(|d| d.members.len() == 3);
        let a_root = alice.list_directory(parent_space.root_ref()).is_ok();
        let b_root = bob.list_directory(parent_space.root_ref()).is_ok();
        let c_root = charlie.list_directory(parent_space.root_ref()).is_ok();
        (a && b && c && a_root && b_root && c_root).then_some(())
    })
    .await;

    // Ensure Alice <-> Bob and Alice <-> Charlie mutual PeerLink / device identities are synced.
    let readiness_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let ab = alice
            .send_member_channel_message(
                parent_space.default_domain(),
                vec![bob_subj.user, charlie_subj.user],
                "com.noosalt.test-probe".to_owned(),
                "ready".to_owned(),
                Vec::new(),
            )
            .await
            .unwrap_or(0);
        if ab == 2 {
            break;
        }
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let _ = charlie.sync_now();
        assert!(
            Instant::now() < readiness_deadline,
            "timed out waiting for mutual device identity convergence"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    ThreeMemberSpace {
        charlie_dir,
        alice_dir,
        bob_dir,
        charlie_secret,
        alice_secret,
        bob_secret,
        charlie_subj,
        charlie,
        charlie_addrs,
        alice_subj,
        alice,
        alice_addrs,
        bob_subj,
        bob,
        _bob_addrs: bob_addrs,
        parent_space,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_conversations_custody_offline_member_channel_and_revocation_e2e() {
    let mut entropy = OsEntropy::open().unwrap();
    let charlie_dir = ScratchDir::new("charlie");
    let alice_dir = ScratchDir::new("alice");
    let bob_dir = ScratchDir::new("bob");

    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_secret(&charlie_dir, charlie_secret).await;
    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret).await;
    let (bob_subj, bob, bob_addrs) =
        spawn_initialized_with_secret(&bob_dir, bob_secret.clone()).await;

    let parent_space = SpaceId::from_bytes(rand_32(&mut entropy));
    charlie
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            EntryName::new("TeamSpace").unwrap(),
        )
        .unwrap();

    let inv_alice = charlie
        .create_space_invitation(
            parent_space,
            Role::Editor,
            true,
            GrantAudience::Targeted(alice_subj.user),
            None,
        )
        .unwrap();
    let inv_bob = charlie
        .create_space_invitation(
            parent_space,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();

    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();

    alice
        .claim_invitation(
            inv_alice,
            vec![(charlie.endpoint_id(), charlie_addrs.clone())],
            None,
        )
        .await
        .unwrap();
    bob.claim_invitation(
        inv_bob,
        vec![(charlie.endpoint_id(), charlie_addrs.clone())],
        None,
    )
    .await
    .unwrap();

    charlie.sync_now().unwrap();
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();

    poll_until(
        "all 3 members converge on parent_space",
        Duration::from_secs(12),
        || {
            let a_ok = alice
                .domain_summary(parent_space.default_domain())
                .ok()
                .is_some_and(|d| d.members.len() == 3);
            let b_ok = bob
                .domain_summary(parent_space.default_domain())
                .ok()
                .is_some_and(|d| d.members.len() == 3);
            let c_ok = charlie
                .domain_summary(parent_space.default_domain())
                .ok()
                .is_some_and(|d| d.members.len() == 3);
            let a_root = alice.list_directory(parent_space.root_ref()).is_ok();
            let b_root = bob.list_directory(parent_space.root_ref()).is_ok();
            (a_ok && b_ok && c_ok && a_root && b_root).then_some(())
        },
    )
    .await;

    bob.shutdown().await;

    let dm_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let dm_root = ResourceId::from_bytes(rand_32(&mut entropy));
    let dm_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let dm_atts = ResourceId::from_bytes(rand_32(&mut entropy));
    let alice_ep_addrs: Vec<String> = alice_addrs.iter().map(ToString::to_string).collect();

    let (dm_link, dm_sealed) = alice
        .create_private_conversation_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::Dm,
            None,
            vec![bob_subj.user],
            dm_domain,
            dm_root,
            dm_msgs,
            dm_atts,
            vec![(alice.endpoint_id(), alice_ep_addrs.clone())],
        )
        .await
        .unwrap();

    let chat_dir = ResourceRef {
        domain: parent_space.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let invites_dir = ResourceRef {
        domain: parent_space.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_directory_with_policy(
            OperationId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space.root_ref(),
            EntryName::new(".chat").unwrap(),
            chat_dir,
            Some(ResourceWritePolicy::DomainEditors),
        )
        .unwrap();
    alice
        .create_mounted_directory_with_policy(
            OperationId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            chat_dir,
            EntryName::new("invites").unwrap(),
            invites_dir,
            Some(ResourceWritePolicy::DomainEditors),
        )
        .unwrap();

    let invite_hex: String = dm_sealed
        .invite_id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let dm_invite_ref = ResourceRef {
        domain: parent_space.default_domain(),
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            invites_dir,
            EntryName::new(&format!("{invite_hex}.nscinv")).unwrap(),
            dm_invite_ref,
            Some(ResourceWritePolicy::AuthorOnly),
            &dm_sealed.to_canonical_bytes(),
        )
        .unwrap();

    let dm_plaintext = b"secret-alice-bob-dm-payload-991";
    let att_plaintext = b"secret-attachment-bytes-772-cipher-verify";
    let dm_msgs_ref = ResourceRef {
        domain: dm_domain,
        resource: dm_msgs,
    };
    let dm_atts_ref = ResourceRef {
        domain: dm_domain,
        resource: dm_atts,
    };

    let dm_att_ref = ResourceRef {
        domain: dm_domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            dm_atts_ref,
            EntryName::new("att-01.bin").unwrap(),
            dm_att_ref,
            Some(ResourceWritePolicy::AuthorOnly),
            att_plaintext,
        )
        .unwrap();

    let dm_seg_fact = alice
        .append_log_segment(
            dm_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x11; 32]),
            dm_plaintext,
            &[],
        )
        .unwrap();
    assert_eq!(alice.list_log_segments(dm_msgs_ref).unwrap().len(), 1);
    assert_eq!(
        alice
            .resource_delivery_status_committed(dm_att_ref)
            .await
            .unwrap(),
        ResourceDeliveryStatus::Pending
    );
    assert_eq!(alice.list_spaces().unwrap().len(), 1);

    let (_custody_dir, alice_custody, custody_addrs) = spawn_blank_node("alice-custody").await;
    let custody_subj = pair_blank_node(&alice, alice_addrs.clone(), &alice_custody).await;
    alice
        .register_peer_addr(alice_custody.endpoint_id(), custody_addrs)
        .unwrap();

    let dest = RecoveryTargetId::from_bytes(rand_32(&mut entropy));
    let backup = BackupId::from_bytes(rand_32(&mut entropy));
    alice_custody
        .approve_local_custody(
            dest,
            LocalCustodySpec {
                owner: alice_subj.user,
                actor: CustodyActor::PeerDevice(custody_subj),
                durability: CustodyDurability::IndependentDurable,
            },
        )
        .unwrap();
    alice
        .approve_recovery_target(
            dest,
            RecoveryTargetSpec {
                actor: CustodyActor::PeerDevice(custody_subj),
                durability: CustodyDurability::IndependentDurable,
            },
        )
        .unwrap();
    let att_hist = alice.list_file_history(dm_att_ref).unwrap();
    let att_version = att_hist.current.unwrap();
    alice
        .protect_file_version(dm_att_ref, att_version, backup)
        .unwrap();

    poll_until(
        "custody replica verified for DM attachment",
        Duration::from_secs(12),
        || {
            let st = alice.file_protection_status(dm_att_ref, att_version).ok()?;
            (st.phase == FileProtectionPhase::ExtraReplicaVerified
                && alice.pending_custody_tasks().ok()?.is_empty())
            .then_some(())
        },
    )
    .await;

    assert_eq!(
        alice
            .resource_delivery_status_committed(dm_att_ref)
            .await
            .unwrap(),
        ResourceDeliveryStatus::CustodianStored
    );

    charlie.sync_now().unwrap();
    poll_until(
        "charlie syncs sealed invite in parent_space",
        Duration::from_secs(10),
        || charlie.read_file(dm_invite_ref).ok(),
    )
    .await;
    let charlie_invite_bytes = charlie.read_file(dm_invite_ref).unwrap().bytes;
    let charlie_sealed =
        SealedConversationInviteV1::from_canonical_bytes(&charlie_invite_bytes).unwrap();
    assert_eq!(
        charlie
            .try_accept_sealed_conversation_invite_committed(
                parent_space,
                alice_subj,
                charlie_sealed,
            )
            .await
            .unwrap(),
        None
    );
    assert!(charlie.list_log_segments(dm_msgs_ref).is_err());
    assert!(charlie.read_file(dm_att_ref).is_err());
    assert!(!dir_contains_bytes(&charlie_dir.path, dm_plaintext));
    assert!(!dir_contains_bytes(&charlie_dir.path, att_plaintext));

    let (bob2, bob2_addrs) = reopen_unlocked(&bob_dir, bob_subj, bob_secret).await;
    bob2.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob2.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(bob2.endpoint_id(), bob2_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob2.endpoint_id(), bob2_addrs.clone())
        .unwrap();
    bob2.sync_now().unwrap();

    poll_until(
        "bob2 syncs sealed DM invite in parent Space",
        Duration::from_secs(12),
        || bob2.read_file(dm_invite_ref).ok(),
    )
    .await;
    let bob_sealed = SealedConversationInviteV1::from_canonical_bytes(
        &bob2.read_file(dm_invite_ref).unwrap().bytes,
    )
    .unwrap();
    let bob_dm_link = bob2
        .try_accept_sealed_conversation_invite_committed(parent_space, alice_subj, bob_sealed)
        .await
        .unwrap()
        .expect("bob must unwrap sealed DM invite");
    assert_eq!(bob_dm_link.conversation_domain, dm_link.conversation_domain);
    assert_eq!(bob_dm_link.messages_log, dm_msgs);

    poll_until(
        "bob2 auto-syncs DM AppendLog & attachment",
        Duration::from_secs(15),
        || {
            let segs = bob2.list_log_segments(dm_msgs_ref).ok()?;
            if segs.len() != 1 {
                return None;
            }
            let att = bob2.read_file(dm_att_ref).ok()?;
            Some((segs, att))
        },
    )
    .await;
    assert_eq!(
        bob2.read_log_segment_bytes(dm_msgs_ref, dm_seg_fact)
            .unwrap(),
        dm_plaintext
    );
    assert_eq!(bob2.read_file(dm_att_ref).unwrap().bytes, att_plaintext);

    poll_until_async(
        "alice sees Delivered for DM attachment",
        Duration::from_secs(12),
        || {
            let alice = &alice;
            async move {
                let ok = alice
                    .resource_delivery_status_committed(dm_att_ref)
                    .await
                    .ok()
                    == Some(ResourceDeliveryStatus::Delivered);
                ok.then_some(())
            }
        },
    )
    .await;

    let bob_cursor_before_mc = bob2.latest_committed_cursor().await.unwrap();
    let mc_payload = br#"{"typing":true}"#.to_vec();
    let sent = alice
        .send_member_channel_message(
            parent_space.default_domain(),
            vec![bob_subj.user],
            "com.noosalt.chat".to_owned(),
            "typing".to_owned(),
            mc_payload.clone(),
        )
        .await
        .unwrap();
    assert_eq!(sent, 1);

    let mc_deadline = Instant::now() + Duration::from_secs(10);
    let mut cursor = bob_cursor_before_mc;
    let received_event = loop {
        let batch = bob2
            .observe(ObserveScope::Space(parent_space), cursor)
            .unwrap();
        match batch {
            peer_runtime::ObservationBatch::Lagged { resumed_at, .. } => cursor = resumed_at,
            peer_runtime::ObservationBatch::Events {
                events,
                next_cursor,
            } => {
                cursor = next_cursor;
                if let Some(ev) = events.into_iter().find_map(|se| {
                    matches!(se.event, ProductEvent::MemberChannelMessageReceived { .. })
                        .then_some(se.event)
                }) {
                    break ev;
                }
            }
        }
        assert!(
            Instant::now() < mc_deadline,
            "timed out waiting for MemberChannelMessageReceived on Bob"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };
    assert_eq!(
        received_event,
        ProductEvent::MemberChannelMessageReceived {
            parent_domain: parent_space.default_domain(),
            app_id: "com.noosalt.chat".to_owned(),
            channel: "typing".to_owned(),
            sender_subject: alice_subj,
            payload: mc_payload,
        }
    );

    let group_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let group_root = ResourceId::from_bytes(rand_32(&mut entropy));
    let group_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let group_atts = ResourceId::from_bytes(rand_32(&mut entropy));
    let (group_link, group_sealed) = alice
        .create_private_conversation_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::PrivateGroup,
            Some("Project Core".to_owned()),
            vec![bob_subj.user, charlie_subj.user],
            group_domain,
            group_root,
            group_msgs,
            group_atts,
            vec![(alice.endpoint_id(), alice_ep_addrs)],
        )
        .await
        .unwrap();
    assert_ne!(group_link.conversation_domain, dm_link.conversation_domain);

    let group_msgs_ref = ResourceRef {
        domain: group_domain,
        resource: group_msgs,
    };
    let group_msg_bytes = b"private-group-append-log-for-three";
    let group_seg_fact = alice
        .append_log_segment(
            group_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x22; 32]),
            group_msg_bytes,
            &[],
        )
        .unwrap();

    let charlie_group_link = charlie
        .try_accept_sealed_conversation_invite_committed(parent_space, alice_subj, group_sealed)
        .await
        .unwrap()
        .expect("charlie must unwrap new PrivateGroup invite");
    assert_eq!(charlie_group_link.conversation_domain, group_domain);
    charlie.sync_now().unwrap();
    poll_until(
        "charlie receives new PrivateGroup AppendLog segment",
        Duration::from_secs(12),
        || {
            charlie
                .read_log_segment_bytes(group_msgs_ref, group_seg_fact)
                .ok()
        },
    )
    .await;
    assert_eq!(
        charlie
            .read_log_segment_bytes(group_msgs_ref, group_seg_fact)
            .unwrap(),
        group_msg_bytes
    );
    assert!(charlie.read_file(dm_att_ref).is_err());
    assert!(!dir_contains_bytes(&charlie_dir.path, dm_plaintext));

    charlie
        .set_domain_member_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space.default_domain(),
            bob_subj.user,
            None,
        )
        .await
        .unwrap();

    alice.sync_now().unwrap();
    poll_until(
        "alice sees Bob removed from parent_space",
        Duration::from_secs(12),
        || {
            let members = alice
                .domain_summary(parent_space.default_domain())
                .ok()?
                .members;
            (!members.contains_key(&bob_subj.user)).then_some(())
        },
    )
    .await;

    let err = alice
        .send_member_channel_message(
            parent_space.default_domain(),
            vec![bob_subj.user],
            "com.noosalt.chat".to_owned(),
            "typing".to_owned(),
            b"blocked".to_vec(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Rule(RuleError::NotAuthorized)
                | RuntimeError::Product(ProductError::Rule(RuleError::NotAuthorized))
        ),
        "expected NotAuthorized sending MemberChannel to removed user, got {err:?}"
    );

    assert_eq!(
        alice
            .check_conversation_parent_access_committed(dm_link.conversation_domain)
            .await
            .unwrap(),
        ConversationParentAccess::ParticipantsRemovedFromParent {
            removed: vec![bob_subj.user]
        }
    );
    let auto_rev_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let dm_members = alice
            .conversation_members_committed(dm_link.conversation_domain)
            .await
            .unwrap();
        let group_members = alice
            .conversation_members_committed(group_link.conversation_domain)
            .await
            .unwrap();
        if !dm_members.contains(&bob_subj.user) && !group_members.contains(&bob_subj.user) {
            break;
        }
        assert!(
            Instant::now() < auto_rev_deadline,
            "timed out waiting for automatic parent-Space revocation on Alice's DM and PrivateGroup"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        alice
            .revoke_removed_parent_members_committed(dm_link.conversation_domain)
            .await
            .unwrap(),
        Vec::<UserId>::new()
    );
    assert_eq!(
        alice
            .revoke_removed_parent_members_committed(group_link.conversation_domain)
            .await
            .unwrap(),
        Vec::<UserId>::new()
    );

    assert_eq!(
        bob2.read_log_segment_bytes(dm_msgs_ref, dm_seg_fact)
            .unwrap(),
        dm_plaintext
    );

    alice_custody.shutdown().await;
    bob2.shutdown().await;
    alice.shutdown().await;
    charlie.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blind_mailbox_online_direct_delivery_leaves_zero_custodian_trace() {
    let mut entropy = OsEntropy::open().unwrap();
    let charlie_dir = ScratchDir::new("direct-charlie-mb");
    let charlie_mb_dir = charlie_dir.path.join("mailbox");
    let ThreeMemberSpace {
        charlie_dir: _charlie_dir,
        alice_dir: _alice_dir,
        bob_dir: _bob_dir,
        charlie,
        alice_subj,
        alice,
        alice_addrs,
        bob_subj,
        bob,
        parent_space,
        ..
    } = setup_three_member_space(&mut entropy, Some(charlie_mb_dir.clone())).await;

    let alice_ep_addrs: Vec<String> = alice_addrs.iter().map(ToString::to_string).collect();
    let dm_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let dm_root = ResourceId::from_bytes(rand_32(&mut entropy));
    let dm_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let dm_atts = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite_payload) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::Dm,
            None,
            vec![bob_subj.user],
            dm_domain,
            dm_root,
            dm_msgs,
            dm_atts,
            vec![(alice.endpoint_id(), alice_ep_addrs)],
        )
        .await
        .unwrap();

    let invite_res = alice
        .send_private_conversation_invite_reliable(invite_payload, vec![bob_subj.user])
        .await
        .unwrap();
    assert_eq!(invite_res.delivered_direct, 1);
    assert_eq!(invite_res.stored_custodians, 0);

    let dm_msgs_ref = ResourceRef {
        domain: dm_domain,
        resource: dm_msgs,
    };
    let fact_id = alice
        .append_log_segment_committed(
            dm_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x33; 32]),
            b"hello online bob via append log".to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();
    let msg_res = alice
        .push_append_log_capsule(
            parent_space.default_domain(),
            dm_msgs_ref,
            vec![fact_id],
            vec![bob_subj.user],
        )
        .await
        .unwrap();
    assert_eq!(msg_res.delivered_direct, 1);
    assert_eq!(msg_res.stored_custodians, 0);

    let (read_res, broadcast) = bob
        .send_conversation_receipt_reliable(
            parent_space.default_domain(),
            dm_domain,
            ConversationReceiptKindV1::Read,
            "direct-msg-1".to_owned(),
            42_000,
        )
        .await
        .unwrap();
    assert_eq!(read_res.delivered_direct, 1);
    assert_eq!(read_res.stored_custodians, 0);
    assert!(broadcast);
    let alice_receipts_after_read = alice
        .list_conversation_receipts_committed(dm_domain)
        .await
        .unwrap();
    assert!(
        alice_receipts_after_read
            .read
            .get(&bob_subj.user)
            .is_some_and(
                |w| w.up_to_message_id == "direct-msg-1" && w.up_to_created_at_ms == 42_000
            )
    );

    let app_payload = b"direct-app-reliable-state".to_vec();
    let app_res = alice
        .publish_blind_message(
            parent_space.default_domain(),
            vec![bob_subj.user],
            BlindNamespaceV1::App("com.example.sync".to_owned()),
            "state".to_owned(),
            app_payload.clone(),
            BlindDeliveryMode::Reliable,
        )
        .await
        .unwrap();
    assert_eq!(app_res.delivered_direct, 1);
    assert_eq!(app_res.stored_custodians, 0);

    assert!(
        bob.conversation_link_committed(dm_domain)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        bob.read_log_segment_bytes_committed(dm_msgs_ref, fact_id)
            .await
            .unwrap(),
        b"hello online bob via append log"
    );

    let batch = bob
        .observe(ObserveScope::Space(parent_space), RuntimeCursor(0))
        .unwrap();
    let events = match batch {
        peer_runtime::ObservationBatch::Events { events, .. } => events,
        peer_runtime::ObservationBatch::Lagged { .. } => panic!("unexpected lag"),
    };
    assert!(events.iter().any(|se| {
        se.event
            == ProductEvent::MemberChannelMessageReceived {
                parent_domain: parent_space.default_domain(),
                app_id: "com.example.sync".to_owned(),
                channel: "state".to_owned(),
                sender_subject: alice_subj,
                payload: app_payload.clone(),
            }
    }));

    let stats = charlie.blind_mailbox_stats().await;
    assert_eq!(stats.envelope_count, 0);
    assert_eq!(stats.used_bytes, 0);
    assert_eq!(count_bin_files(&charlie_mb_dir), 0);

    bob.shutdown().await;
    alice.shutdown().await;
    charlie.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blind_mailbox_delivers_write_resource_grant_while_grantee_and_issuer_offline() {
    let mut entropy = OsEntropy::open().unwrap();
    let charlie_dir = ScratchDir::new("wg-charlie");
    let alice_dir = ScratchDir::new("wg-alice");
    let bob_dir = ScratchDir::new("wg-bob");

    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (_charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_secret(&charlie_dir, charlie_secret).await;
    let (_alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret).await;
    let (bob_subj, bob, bob_addrs) =
        spawn_initialized_with_secret(&bob_dir, bob_secret.clone()).await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let domain = space_id.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("GrantSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();

    let inv_bob = alice
        .create_domain_invitation(
            domain,
            Role::Viewer,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let inv_charlie = alice
        .create_domain_invitation(
            domain,
            Role::Editor,
            true,
            GrantAudience::Targeted(_charlie_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(
        inv_bob,
        vec![(alice.endpoint_id(), alice_addrs.clone())],
        None,
    )
    .await
    .unwrap();
    charlie
        .claim_invitation(inv_charlie, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    let restricted_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("restricted.txt").unwrap(),
            restricted_ref,
            Some(ResourceWritePolicy::AuthorOnly),
            b"alice-initial",
        )
        .unwrap();

    let bob_tip = poll_until(
        "bob and charlie converge on restricted.txt",
        Duration::from_secs(15),
        || {
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            let b_sum = bob.domain_summary(domain).ok()?;
            let c_sum = charlie.domain_summary(domain).ok()?;
            if !b_sum.crypto_ready || !c_sum.crypto_ready {
                return None;
            }
            let _ = alice
                .domain_summary(domain)
                .ok()
                .filter(|s| s.members.contains_key(&bob_subj.user))?;
            let tip = *bob.list_file_tips(restricted_ref).ok()?.first()?;
            let _ = bob.read_file(restricted_ref).ok()?;
            Some(tip)
        },
    )
    .await;

    assert!(
        bob.save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            restricted_ref,
            bob_tip,
            b"blocked-before-grant",
        )
        .is_err()
    );

    bob.shutdown().await;

    let grant_id = protocol_types::InvitationId::from_bytes(rand_32(&mut entropy));
    let grant = alice
        .issue_write_resource_grant(
            domain,
            restricted_ref.resource,
            bob_subj.user,
            grant_id,
            PROTO_PROFILE,
            None,
        )
        .unwrap();
    let delivery = alice
        .deliver_write_resource_grant_reliable(grant)
        .await
        .unwrap();
    assert_eq!(delivery.delivered_direct, 0);
    assert!(delivery.stored_custodians >= 1);

    alice.shutdown().await;

    let (bob2, _bob2_addrs) = reopen_unlocked(&bob_dir, bob_subj, bob_secret).await;
    bob2.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let _ = bob2.sync_now();
        let _ = bob2.pull_blind_mailbox_now().await;
        let has_grant = bob2
            .list_write_resource_grants(domain, 0)
            .map(|grants| grants.into_iter().any(|g| g.grant_id == grant_id))
            .unwrap_or(false);
        if has_grant {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for bob2 to receive offline WriteResource grant from custodian charlie"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    bob2.save_file(
        FileImportId::from_bytes(rand_32(&mut entropy)),
        restricted_ref,
        bob_tip,
        b"bob-after-offline-grant",
    )
    .unwrap();
    assert_eq!(
        bob2.read_file(restricted_ref).unwrap().bytes,
        b"bob-after-offline-grant"
    );

    bob2.shutdown().await;
    charlie.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blind_mailbox_relays_domain_management_proposal_while_host_offline() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("prop-alice");
    let bob_dir = ScratchDir::new("prop-bob");
    let charlie_dir = ScratchDir::new("prop-charlie");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret.clone()).await;
    let (bob_subj, bob, bob_addrs) = spawn_initialized_with_secret(&bob_dir, bob_secret).await;
    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_secret(&charlie_dir, charlie_secret).await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let domain = space_id.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("ProposalSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();

    let inv_bob = alice
        .create_domain_invitation(
            domain,
            Role::Manager {
                editors: true,
                viewers: true,
            },
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let inv_charlie = alice
        .create_domain_invitation(
            domain,
            Role::Editor,
            true,
            GrantAudience::Targeted(charlie_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(
        inv_bob,
        vec![(alice.endpoint_id(), alice_addrs.clone())],
        None,
    )
    .await
    .unwrap();
    charlie
        .claim_invitation(inv_charlie, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until(
        "all three converged before host shutdown",
        Duration::from_secs(15),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            let a = alice.domain_summary(domain).ok()?;
            let b = bob.domain_summary(domain).ok()?;
            let c = charlie.domain_summary(domain).ok()?;
            (a.crypto_ready
                && b.crypto_ready
                && c.crypto_ready
                && a.members.len() == 3
                && b.members.len() == 3
                && c.members.len() == 3
                && b.members.get(&bob_subj.user)
                    == Some(&Role::Manager {
                        editors: true,
                        viewers: true,
                    })
                && b.members.contains_key(&charlie_subj.user)
                && c.members.contains_key(&charlie_subj.user))
            .then_some(())
        },
    )
    .await;

    alice.shutdown().await;

    let group_1 = GroupId::from_bytes(rand_32(&mut entropy));
    let op_id = OperationId::from_bytes(rand_32(&mut entropy));
    bob.set_domain_group_member(op_id, domain, group_1, charlie_subj.user, true)
        .unwrap();

    let relayed = bob.relay_pending_outbox_via_blind_mailbox().await.unwrap();
    assert_eq!(relayed, 1);

    bob.shutdown().await;

    let (alice2, _alice2_addrs) = reopen_unlocked(&alice_dir, alice_subj, alice_secret).await;
    alice2
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs)
        .unwrap();

    let proposal_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let alice2_groups = loop {
        let _ = alice2.pull_blind_mailbox_now().await;
        if let Ok(groups) = alice2.domain_groups(domain)
            && groups
                .get(&group_1)
                .is_some_and(|m| m.contains(&charlie_subj.user))
        {
            break groups;
        }
        assert!(
            tokio::time::Instant::now() < proposal_deadline,
            "timed out waiting for alice2 to pull and commit management proposal"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(alice2_groups[&group_1].contains(&charlie_subj.user));

    alice2.shutdown().await;
    charlie.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parent_space_removal_auto_rotates_private_group_and_blocks_bootstrap_downgrade() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("autorev-alice");
    let bob_dir = ScratchDir::new("autorev-bob");
    let charlie_dir = ScratchDir::new("autorev-charlie");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret).await;
    let (bob_subj, bob, bob_addrs) = spawn_initialized_with_secret(&bob_dir, bob_secret).await;
    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_secret(&charlie_dir, charlie_secret).await;

    let parent_space = SpaceId::from_bytes(rand_32(&mut entropy));
    let parent_domain = parent_space.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            EntryName::new("AutoRevokeSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();

    let inv_bob = alice
        .create_space_invitation(
            parent_space,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let inv_charlie = alice
        .create_space_invitation(
            parent_space,
            Role::Editor,
            true,
            GrantAudience::Targeted(charlie_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(
        inv_bob,
        vec![(alice.endpoint_id(), alice_addrs.clone())],
        None,
    )
    .await
    .unwrap();
    charlie
        .claim_invitation(inv_charlie, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until(
        "all 3 members in parent space",
        Duration::from_secs(15),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            let a = alice.domain_summary(parent_domain).ok()?;
            let b = bob.domain_summary(parent_domain).ok()?;
            let c = charlie.domain_summary(parent_domain).ok()?;
            (a.members.len() == 3 && b.members.len() == 3 && c.members.len() == 3).then_some(())
        },
    )
    .await;

    let group_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let group_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::PrivateGroup,
            Some("Core Team".to_owned()),
            vec![bob_subj.user, charlie_subj.user],
            group_domain,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            group_msgs,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            vec![],
        )
        .await
        .unwrap();
    alice
        .send_private_conversation_invite_reliable(invite, vec![bob_subj.user, charlie_subj.user])
        .await
        .unwrap();

    poll_until(
        "bob and charlie converge group_domain",
        Duration::from_secs(15),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            let b = bob.domain_summary(group_domain).ok()?;
            let c = charlie.domain_summary(group_domain).ok()?;
            (b.crypto_ready && c.crypto_ready && b.members.len() == 3 && c.members.len() == 3)
                .then_some(())
        },
    )
    .await;

    alice
        .set_domain_member_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_domain,
            charlie_subj.user,
            None,
        )
        .await
        .unwrap();

    let alice_members = alice
        .conversation_members_committed(group_domain)
        .await
        .unwrap();
    assert!(!alice_members.contains(&charlie_subj.user));
    assert!(alice_members.contains(&alice_subj.user));
    assert!(alice_members.contains(&bob_subj.user));
    assert_eq!(
        alice
            .check_conversation_parent_access_committed(group_domain)
            .await
            .unwrap(),
        ConversationParentAccess::Allowed
    );

    poll_until(
        "bob converges rotated group_domain without charlie",
        Duration::from_secs(15),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let b_parent = bob.domain_summary(parent_domain).ok()?;
            let b_group = bob.domain_summary(group_domain).ok()?;
            (!b_parent.members.contains_key(&charlie_subj.user)
                && !b_group.members.contains_key(&charlie_subj.user)
                && b_group.members.len() == 2)
                .then_some(())
        },
    )
    .await;

    let group_msgs_ref = ResourceRef {
        domain: group_domain,
        resource: group_msgs,
    };
    let post_secret = b"post-revocation-secret-for-bob-only";
    let post_fact = alice
        .append_log_segment_committed(
            group_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x44; 32]),
            post_secret.to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();
    let send_res = alice
        .push_append_log_capsule(parent_domain, group_msgs_ref, vec![post_fact], Vec::new())
        .await
        .unwrap();
    assert!(send_res.delivered_direct >= 1 || send_res.stored_custodians >= 1);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let _ = bob.pull_blind_mailbox_now().await;
        if let Ok(bytes) = bob
            .read_log_segment_bytes_committed(group_msgs_ref, post_fact)
            .await
        {
            assert_eq!(bytes, post_secret);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "bob missed post-revocation AppendLog capsule"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let _ = charlie.pull_blind_mailbox_now().await;
    assert!(
        charlie
            .read_log_segment_bytes_committed(group_msgs_ref, post_fact)
            .await
            .is_err()
    );

    alice.shutdown().await;
    bob.shutdown().await;
    charlie.shutdown().await;

    let mut alice_host = open_unlocked_host(&alice_dir, alice_subj);
    let mut charlie_host = open_unlocked_host(&charlie_dir, charlie_subj);
    let (_, _, alice_epoch) = alice_host
        .current_conversation_bucket_key(group_domain)
        .unwrap();
    assert!(
        alice_epoch > 1,
        "rotated group bucket key must advance beyond bootstrap epoch 1, got {alice_epoch}"
    );
    let capsule = alice_host
        .build_domain_delta_capsule(
            parent_domain,
            group_domain,
            &[post_fact],
            MAX_BLIND_ENVELOPE_PAYLOAD_BYTES,
        )
        .unwrap();
    let payload = BlindPayloadV1::Inline {
        namespace: BlindNamespaceV1::System,
        topic: SYS_TOPIC_DOMAIN_DELTA_CAPSULE.to_owned(),
        data: capsule.to_canonical_bytes(),
    };
    let (rotated_env, _) = alice_host
        .seal_group_blind_envelope_for_conversation(
            parent_domain,
            group_domain,
            payload,
            now_unix_ms(),
            3_600_000,
            &mut entropy,
        )
        .unwrap();
    assert!(
        charlie_host
            .open_and_verify_blind_envelope(&rotated_env)
            .unwrap()
            .is_none(),
        "removed member Charlie must not open post-rotation bucket envelope"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_partial_direct_delivery_retains_outbox_until_offline_member_converges() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("partial-alice");
    let bob_dir = ScratchDir::new("partial-bob");
    let charlie_dir = ScratchDir::new("partial-charlie");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (_alice_subj, alice, alice_addrs) =
        spawn_initialized_with_mailbox(&alice_dir, alice_secret, None).await;
    // Bob is Ephemeral so ZERO durable custodians exist once Charlie goes offline.
    let (bob_subj, bob, bob_addrs) =
        spawn_initialized_with_mailbox(&bob_dir, bob_secret, None).await;
    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_mailbox(&charlie_dir, charlie_secret.clone(), None).await;

    let parent_space = SpaceId::from_bytes(rand_32(&mut entropy));
    let parent_domain = parent_space.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            EntryName::new("PartialGroupSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();

    for (user, node) in [(bob_subj.user, &bob), (charlie_subj.user, &charlie)] {
        let inv = alice
            .create_space_invitation(
                parent_space,
                Role::Editor,
                true,
                GrantAudience::Targeted(user),
                None,
            )
            .unwrap();
        node.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
            .await
            .unwrap();
    }

    poll_until("3-member space converged", Duration::from_secs(15), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let _ = charlie.sync_now();
        let ok = [&alice, &bob, &charlie].iter().all(|n| {
            n.domain_summary(parent_domain)
                .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
        });
        ok.then_some(())
    })
    .await;

    let group_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let group_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::PrivateGroup,
            Some("Trio".to_owned()),
            vec![bob_subj.user, charlie_subj.user],
            group_domain,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            group_msgs,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            vec![],
        )
        .await
        .unwrap();
    alice
        .send_private_conversation_invite_reliable(invite, vec![bob_subj.user, charlie_subj.user])
        .await
        .unwrap();
    poll_until("trio received invite", Duration::from_secs(15), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let _ = charlie.sync_now();
        let b = bob.domain_summary(group_domain).ok()?;
        let c = charlie.domain_summary(group_domain).ok()?;
        (b.members.len() == 3 && c.members.len() == 3).then_some(())
    })
    .await;

    charlie.shutdown().await;

    let group_msgs_ref = ResourceRef {
        domain: group_domain,
        resource: group_msgs,
    };
    let fact_id = alice
        .append_log_segment_committed(
            group_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x55; 32]),
            b"bob gets direct, charlie waits in outbox".to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();
    let send_res = alice
        .push_append_log_capsule(parent_domain, group_msgs_ref, vec![fact_id], Vec::new())
        .await
        .unwrap();
    assert_eq!(send_res.delivered_direct, 1);
    assert_eq!(send_res.stored_custodians, 0);
    assert!(
        alice
            .has_pending_blind_outbox_committed(group_domain)
            .await
            .unwrap(),
        "partial direct delivery with uncovered offline group member must retain outbox entry"
    );

    assert_eq!(
        bob.read_log_segment_bytes_committed(group_msgs_ref, fact_id)
            .await
            .unwrap(),
        b"bob gets direct, charlie waits in outbox"
    );

    let (charlie2, charlie2_addrs) =
        reopen_unlocked_with_config(&charlie_dir, charlie_subj, charlie_secret, |cfg| {
            cfg.blind_mailbox.storage_dir = None;
        })
        .await;
    alice
        .register_peer_addr(charlie2.endpoint_id(), charlie2_addrs)
        .unwrap();
    charlie2
        .register_peer_addr(alice.endpoint_id(), alice_addrs)
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let _ = alice.sync_now();
        let _ = charlie2.sync_now();
        let pending = alice
            .has_pending_blind_outbox_committed(group_domain)
            .await
            .unwrap();
        let got = charlie2
            .read_log_segment_bytes_committed(group_msgs_ref, fact_id)
            .await
            .ok();
        if got.as_deref() == Some(b"bob gets direct, charlie waits in outbox") && !pending {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for charlie2 to receive retained group outbox capsule"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    charlie2.shutdown().await;
    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_group_multi_rotation_decrypts_intermediate_epoch_envelope() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("mrot-alice");
    let bob_dir = ScratchDir::new("mrot-bob");
    let charlie_dir = ScratchDir::new("mrot-charlie");
    let dave_dir = ScratchDir::new("mrot-dave");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let dave_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (_alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret).await;
    let (bob_subj, bob, bob_addrs) =
        spawn_initialized_with_secret(&bob_dir, bob_secret.clone()).await;
    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_secret(&charlie_dir, charlie_secret).await;
    let (dave_subj, dave, dave_addrs) = spawn_initialized_with_secret(&dave_dir, dave_secret).await;

    let parent_space = SpaceId::from_bytes(rand_32(&mut entropy));
    let parent_domain = parent_space.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            EntryName::new("MultiRotSpace").unwrap(),
        )
        .unwrap();

    let peers = [
        (&alice, alice_addrs.clone()),
        (&bob, bob_addrs.clone()),
        (&charlie, charlie_addrs.clone()),
        (&dave, dave_addrs.clone()),
    ];
    for (i, (node, _)) in peers.iter().enumerate() {
        for (j, (other, other_addrs)) in peers.iter().enumerate() {
            if i != j {
                node.register_peer_addr(other.endpoint_id(), other_addrs.clone())
                    .unwrap();
            }
        }
    }

    for (user, node) in [
        (bob_subj.user, &bob),
        (charlie_subj.user, &charlie),
        (dave_subj.user, &dave),
    ] {
        let inv = alice
            .create_space_invitation(
                parent_space,
                Role::Editor,
                true,
                GrantAudience::Targeted(user),
                None,
            )
            .unwrap();
        node.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
            .await
            .unwrap();
    }

    poll_until("4-member space converged", Duration::from_secs(20), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let _ = charlie.sync_now();
        let _ = dave.sync_now();
        let ok = [&alice, &bob, &charlie, &dave].iter().all(|n| {
            n.domain_summary(parent_domain)
                .is_ok_and(|s| s.crypto_ready && s.members.len() == 4)
        });
        ok.then_some(())
    })
    .await;

    let group_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let group_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::PrivateGroup,
            Some("Multi-Epoch Group".to_owned()),
            vec![bob_subj.user, charlie_subj.user, dave_subj.user],
            group_domain,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            group_msgs,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            vec![],
        )
        .await
        .unwrap();
    alice
        .send_private_conversation_invite_reliable(
            invite,
            vec![bob_subj.user, charlie_subj.user, dave_subj.user],
        )
        .await
        .unwrap();
    poll_until("bob converged epoch 1", Duration::from_secs(15), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let b = bob.domain_summary(group_domain).ok()?;
        (b.crypto_ready && b.members.len() == 4).then_some(())
    })
    .await;

    bob.shutdown().await;

    let group_msgs_ref = ResourceRef {
        domain: group_domain,
        resource: group_msgs,
    };

    alice
        .set_domain_member_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            group_domain,
            dave_subj.user,
            None,
        )
        .await
        .unwrap();
    let fact_ep2 = alice
        .append_log_segment_committed(
            group_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x62; 32]),
            b"sealed under intermediate epoch 2".to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();
    let msg_ep2 = alice
        .push_append_log_capsule(parent_domain, group_msgs_ref, vec![fact_ep2], Vec::new())
        .await
        .unwrap();
    assert!(msg_ep2.stored_custodians >= 1);

    alice
        .set_domain_member_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            group_domain,
            charlie_subj.user,
            None,
        )
        .await
        .unwrap();
    let fact_ep3 = alice
        .append_log_segment_committed(
            group_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x63; 32]),
            b"sealed under latest epoch 3".to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();
    let msg_ep3 = alice
        .push_append_log_capsule(parent_domain, group_msgs_ref, vec![fact_ep3], Vec::new())
        .await
        .unwrap();
    assert!(msg_ep3.stored_custodians >= 1);

    let (bob2, bob2_addrs) = reopen_unlocked(&bob_dir, bob_subj, bob_secret).await;
    bob2.register_peer_addr(alice.endpoint_id(), alice_addrs)
        .unwrap();
    bob2.register_peer_addr(charlie.endpoint_id(), charlie_addrs)
        .unwrap();
    bob2.register_peer_addr(dave.endpoint_id(), dave_addrs)
        .unwrap();
    alice
        .register_peer_addr(bob2.endpoint_id(), bob2_addrs)
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let _ = alice.sync_now();
        let _ = bob2.sync_now();
        let _ = bob2.pull_blind_mailbox_now().await;
        let b2 = bob2
            .read_log_segment_bytes_committed(group_msgs_ref, fact_ep2)
            .await
            .ok();
        let b3 = bob2
            .read_log_segment_bytes_committed(group_msgs_ref, fact_ep3)
            .await
            .ok();
        if b2.as_deref() == Some(b"sealed under intermediate epoch 2")
            && b3.as_deref() == Some(b"sealed under latest epoch 3")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "bob2 failed to decrypt both intermediate epoch-2 and latest epoch-3 AppendLog capsules"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    assert!(
        dave.read_log_segment_bytes_committed(group_msgs_ref, fact_ep2)
            .await
            .is_err()
    );
    assert!(
        dave.read_log_segment_bytes_committed(group_msgs_ref, fact_ep3)
            .await
            .is_err()
    );

    let handles = [bob2, dave, charlie, alice];
    for handle in &handles {
        handle.begin_shutdown();
    }
    futures_util::future::join_all(handles.into_iter().map(|handle| async move {
        handle.shutdown().await;
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blind_outbox_persists_dm_invite_and_capsule_across_restart_in_two_person_space() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("outbox-alice");
    let bob_dir = ScratchDir::new("outbox-bob");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_mailbox(&alice_dir, alice_secret.clone(), None).await;
    let (bob_subj, bob, bob_addrs) =
        spawn_initialized_with_mailbox(&bob_dir, bob_secret.clone(), None).await;

    let parent_space = SpaceId::from_bytes(rand_32(&mut entropy));
    let parent_domain = parent_space.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            EntryName::new("TwoPartyOutboxSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();

    let inv_bob = alice
        .create_space_invitation(
            parent_space,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(inv_bob, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until("2-person space converged", Duration::from_secs(15), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let a = alice.domain_summary(parent_domain).ok()?;
        let b = bob.domain_summary(parent_domain).ok()?;
        (a.crypto_ready && b.crypto_ready && a.members.len() == 2 && b.members.len() == 2)
            .then_some(())
    })
    .await;

    bob.shutdown().await;

    let dm_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let dm_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::Dm,
            None,
            vec![bob_subj.user],
            dm_domain,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            dm_msgs,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            vec![],
        )
        .await
        .unwrap();
    let inv_res = alice
        .send_private_conversation_invite_reliable(invite, vec![bob_subj.user])
        .await
        .unwrap();
    assert_eq!(inv_res.delivered_direct, 0);
    assert_eq!(inv_res.stored_custodians, 0);
    assert!(
        alice
            .has_pending_blind_invite_committed(dm_domain)
            .await
            .unwrap()
    );

    let dm_msgs_ref = ResourceRef {
        domain: dm_domain,
        resource: dm_msgs,
    };
    let ext_bytes: Vec<u8> = (0_usize..(MAX_INLINE_LOG_SEGMENT_BYTES + 4096))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let fact_id = alice
        .append_log_segment_committed(
            dm_msgs_ref,
            StorageEpoch::new(1),
            3,
            LogEventRoot::from_bytes([0x77; 32]),
            ext_bytes.clone(),
            Vec::new(),
        )
        .await
        .unwrap();
    let cap_res = alice
        .push_append_log_capsule(parent_domain, dm_msgs_ref, vec![fact_id], Vec::new())
        .await
        .unwrap();
    assert_eq!(cap_res.delivered_direct, 0);
    assert_eq!(cap_res.stored_custodians, 0);
    assert!(
        alice
            .has_pending_blind_outbox_committed(dm_domain)
            .await
            .unwrap()
    );

    alice.shutdown().await;
    let (alice2, alice2_addrs) = reopen_unlocked(&alice_dir, alice_subj, alice_secret).await;
    assert!(
        alice2
            .has_pending_blind_invite_committed(dm_domain)
            .await
            .unwrap(),
        "pending blind invite must survive Alice restart"
    );
    assert!(
        alice2
            .has_pending_blind_outbox_committed(dm_domain)
            .await
            .unwrap(),
        "pending capsule outbox must survive Alice restart"
    );

    let (bob2, bob2_addrs) = reopen_unlocked(&bob_dir, bob_subj, bob_secret).await;
    alice2
        .register_peer_addr(bob2.endpoint_id(), bob2_addrs)
        .unwrap();
    bob2.register_peer_addr(alice2.endpoint_id(), alice2_addrs)
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let _ = alice2.sync_now();
        let _ = bob2.sync_now();
        let bob_has_link = bob2
            .conversation_link_committed(dm_domain)
            .await
            .unwrap()
            .is_some();
        let alice_invite_done = !alice2
            .has_pending_blind_invite_committed(dm_domain)
            .await
            .unwrap();
        let alice_cap_done = !alice2
            .has_pending_blind_outbox_committed(dm_domain)
            .await
            .unwrap();
        let got_bytes = bob2
            .read_log_segment_bytes_committed(dm_msgs_ref, fact_id)
            .await
            .ok();
        if bob_has_link
            && alice_invite_done
            && alice_cap_done
            && got_bytes.as_deref() == Some(ext_bytes.as_slice())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for blind outbox auto-flush after restart"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    bob2.shutdown().await;
    alice2.shutdown().await;
}

/// Defect 1: In a 3-member Space with a 3-member PrivateGroup (ZERO external outsiders),
/// an online non-ephemeral group member (`Bob`) acts as durable custodian when `Charlie`
/// is offline — zero deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defect1_three_member_group_offline_custody_succeeds() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("d1-alice");
    let bob_dir = ScratchDir::new("d1-bob");
    let charlie_dir = ScratchDir::new("d1-charlie");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (_alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret).await;
    let (bob_subj, bob, bob_addrs) = spawn_initialized_with_secret(&bob_dir, bob_secret).await;
    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_secret(&charlie_dir, charlie_secret.clone()).await;

    assert_eq!(
        bob.blind_mailbox_stats().await.storage_class,
        StorageClass::Durable
    );

    let parent_space = SpaceId::from_bytes(rand_32(&mut entropy));
    let parent_domain = parent_space.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            EntryName::new("ThreeMemberGroupSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();

    for (user, peer) in [(bob_subj.user, &bob), (charlie_subj.user, &charlie)] {
        let inv = alice
            .create_space_invitation(
                parent_space,
                Role::Editor,
                true,
                GrantAudience::Targeted(user),
                None,
            )
            .unwrap();
        peer.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
            .await
            .unwrap();
    }

    poll_until(
        "3 members converge on parent",
        Duration::from_secs(15),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            let ok = [&alice, &bob, &charlie].iter().all(|n| {
                n.domain_summary(parent_domain)
                    .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
            });
            ok.then_some(())
        },
    )
    .await;

    let group_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let group_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::PrivateGroup,
            Some("NoOutsiderTrio".to_owned()),
            vec![bob_subj.user, charlie_subj.user],
            group_domain,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            group_msgs,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            vec![],
        )
        .await
        .unwrap();
    alice
        .send_private_conversation_invite_reliable(invite, vec![bob_subj.user, charlie_subj.user])
        .await
        .unwrap();

    poll_until("all 3 in group_domain", Duration::from_secs(15), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let _ = charlie.sync_now();
        [&bob, &charlie]
            .iter()
            .all(|n| {
                n.domain_summary(group_domain)
                    .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
            })
            .then_some(())
    })
    .await;

    // Charlie goes offline; zero external outsiders exist!
    charlie.shutdown().await;

    let group_msgs_ref = ResourceRef {
        domain: group_domain,
        resource: group_msgs,
    };
    let secret_payload = b"three-member-group-custody-on-bob";
    let seg_fact = alice
        .append_log_segment_committed(
            group_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0xd1; 32]),
            secret_payload.to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();
    let pub_res = alice
        .push_append_log_capsule(parent_domain, group_msgs_ref, vec![seg_fact], Vec::new())
        .await
        .unwrap();
    assert_eq!(pub_res.delivered_direct, 1);
    assert!(
        pub_res.stored_custodians >= 1,
        "durable in-group member Bob must serve as custodian for offline Charlie"
    );
    assert!(bob.blind_mailbox_stats().await.envelope_count >= 1);

    // Alice shuts down before Charlie returns online.
    alice.shutdown().await;

    let (charlie2, _c2_addrs) = reopen_unlocked(&charlie_dir, charlie_subj, charlie_secret).await;
    charlie2
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let _ = charlie2.sync_now();
        let _ = charlie2.pull_blind_mailbox_now().await;
        if let Ok(bytes) = charlie2
            .read_log_segment_bytes_committed(group_msgs_ref, seg_fact)
            .await
        {
            assert_eq!(bytes, secret_payload);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "charlie2 failed to pull and read 3-member group segment from Bob"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    charlie2.shutdown().await;
    bob.shutdown().await;
}

/// Defect 2: Groups > 16 members (`18` members = Alice + 17 Ephemeral peers) deliver
/// capsules/messages cleanly over OverlayMesh / bounded direct fanout without stalling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defect2_large_group_gt16_ephemeral_peers_delivers_cleanly() {
    const EXTRA_MEMBERS: usize = 17;
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("d2-alice");
    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let (_alice_subj, alice, alice_addrs) =
        spawn_initialized_with_config(&alice_dir, alice_secret, |cfg| {
            cfg.blind_mailbox.storage_dir = None;
            cfg.poll_interval = Duration::from_millis(80);
        })
        .await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let domain = space_id.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("LargeSpace18").unwrap(),
        )
        .unwrap();

    let mut member_dirs = Vec::with_capacity(EXTRA_MEMBERS);
    let mut members = Vec::with_capacity(EXTRA_MEMBERS);
    for idx in 0..EXTRA_MEMBERS {
        let dir = ScratchDir::new(&format!("d2-p{idx}"));
        let secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
        let (subj, handle, addrs) = spawn_initialized_with_config(&dir, secret, |cfg| {
            cfg.blind_mailbox.storage_dir = None;
            cfg.poll_interval = Duration::from_millis(80);
        })
        .await;
        alice
            .register_peer_addr(handle.endpoint_id(), addrs)
            .unwrap();
        handle
            .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
            .unwrap();
        let inv = alice
            .create_space_invitation(
                space_id,
                Role::Editor,
                true,
                GrantAudience::Targeted(subj.user),
                None,
            )
            .unwrap();
        handle
            .claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
            .await
            .unwrap();
        member_dirs.push(dir);
        members.push((subj, handle));
    }

    poll_until(
        "all 18 members converge on Space",
        Duration::from_secs(30),
        || {
            let _ = alice.sync_now();
            for (_, h) in &members {
                let _ = h.sync_now();
            }
            let alice_ok = alice
                .domain_summary(domain)
                .is_ok_and(|s| s.members.len() == EXTRA_MEMBERS + 1);
            let all_ok = members.iter().all(|(_, h)| {
                h.domain_summary(domain)
                    .is_ok_and(|s| s.crypto_ready && s.members.len() == EXTRA_MEMBERS + 1)
            });
            (alice_ok && all_ok).then_some(())
        },
    )
    .await;

    let log_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_append_log(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id.root_ref(),
            EntryName::new("broadcast.log").unwrap(),
            log_ref.resource,
            ResourceWritePolicy::DomainEditors,
        )
        .unwrap();
    let payload = b"gt16-overlay-mesh-and-bounded-direct-delivery";
    let seg_fact = alice
        .append_log_segment_committed(
            log_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0xd2; 32]),
            payload.to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();

    let pub_res = alice
        .push_append_log_capsule(domain, log_ref, vec![seg_fact], Vec::new())
        .await
        .unwrap();
    assert_eq!(pub_res.delivered_direct, EXTRA_MEMBERS);
    assert_eq!(pub_res.stored_custodians, 0);

    for (idx, (_, handle)) in members.iter().enumerate() {
        let got = poll_until_async(
            &format!("member {idx} receives AppendLog segment"),
            Duration::from_secs(10),
            || async move {
                handle
                    .read_log_segment_bytes_committed(log_ref, seg_fact)
                    .await
                    .ok()
            },
        )
        .await;
        assert_eq!(got, payload);
    }

    let mut all_handles: Vec<_> = members.into_iter().map(|(_, handle)| handle).collect();
    all_handles.push(alice);
    for handle in &all_handles {
        handle.begin_shutdown();
    }
    futures_util::future::join_all(all_handles.into_iter().map(|handle| async move {
        handle.shutdown().await;
    }))
    .await;
}

/// Defect 3: `DepotHint` wakes an online peer under a long `poll_interval` (300s)
/// within seconds without manual pull or sync calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defect3_depot_hint_wakes_online_peer_under_long_poll_interval() {
    let mut entropy = OsEntropy::open().unwrap();
    let charlie_dir = ScratchDir::new("d3-charlie");
    let charlie_mb_dir = charlie_dir.path.join("mailbox");
    let ThreeMemberSpace {
        charlie_dir: _cdir,
        alice_dir,
        bob_dir,
        alice_secret,
        bob_secret,
        charlie,
        charlie_addrs,
        alice_subj,
        alice,
        bob_subj,
        bob,
        parent_space,
        ..
    } = setup_three_member_space(&mut entropy, Some(charlie_mb_dir)).await;

    let parent_domain = parent_space.default_domain();
    let group_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let group_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::PrivateGroup,
            Some("HintWakeGroup".to_owned()),
            vec![bob_subj.user],
            group_domain,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            group_msgs,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            vec![],
        )
        .await
        .unwrap();
    alice
        .send_private_conversation_invite_reliable(invite, vec![bob_subj.user])
        .await
        .unwrap();
    poll_until(
        "bob converged group_domain",
        Duration::from_secs(12),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            bob.domain_summary(group_domain)
                .ok()
                .filter(|s| s.crypto_ready)
                .map(|_| ())
        },
    )
    .await;

    // Restart Bob with poll_interval = 300s connected ONLY to Charlie, and reopen Alice
    // connected ONLY to Charlie so Alice cannot direct-push to Bob and must store on Charlie.
    bob.shutdown().await;
    alice.shutdown().await;

    let (bob2, bob2_addrs) = reopen_unlocked_with_config(&bob_dir, bob_subj, bob_secret, |cfg| {
        cfg.poll_interval = Duration::from_secs(300);
        cfg.blind_mailbox.storage_dir = None;
    })
    .await;
    bob2.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob2.endpoint_id(), bob2_addrs)
        .unwrap();
    bob2.sync_now().unwrap();
    charlie.sync_now().unwrap();

    // Give Gossip DomainNeighborUp + PeerCaps exchange a brief moment between Bob2 and Charlie.
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (alice2, alice2_addrs) =
        reopen_unlocked_with_config(&alice_dir, alice_subj, alice_secret, |cfg| {
            cfg.blind_mailbox.storage_dir = None;
        })
        .await;
    alice2
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs)
        .unwrap();
    charlie
        .register_peer_addr(alice2.endpoint_id(), alice2_addrs)
        .unwrap();

    let group_msgs_ref = ResourceRef {
        domain: group_domain,
        resource: group_msgs,
    };
    let hint_payload = b"woken-by-depot-hint-under-300s-poll";
    let seg_fact = alice2
        .append_log_segment_committed(
            group_msgs_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0xd3; 32]),
            hint_payload.to_vec(),
            Vec::new(),
        )
        .await
        .unwrap();
    let res = alice2
        .push_append_log_capsule(parent_domain, group_msgs_ref, vec![seg_fact], Vec::new())
        .await
        .unwrap();
    assert_eq!(res.delivered_direct, 0);
    assert_eq!(res.stored_custodians, 1);

    // Notice: ZERO calls to bob2.pull_blind_mailbox_now() or bob2.sync_now()!
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(bytes) = bob2.read_log_segment_bytes(group_msgs_ref, seg_fact) {
            assert_eq!(bytes, hint_payload);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "bob2 with 300s poll_interval did not wake on DepotHint within 5s"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    bob2.shutdown().await;
    alice2.shutdown().await;
    charlie.shutdown().await;
}

/// Defect 4: `Ephemeral` peers are excluded from HRW custody selection in favor of `Durable`
/// peers via `PeerCaps` while still accepting `DeliverDirect`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defect4_ephemeral_peer_excluded_from_hrw_custody_in_favor_of_durable() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("d4-int-alice");
    let bob_dir = ScratchDir::new("d4-int-bob");
    let charlie_dir = ScratchDir::new("d4-int-charlie");
    let dave_dir = ScratchDir::new("d4-int-dave");

    let (_alice_subj, alice, alice_addrs) = spawn_initialized_with_mailbox(
        &alice_dir,
        iroh::SecretKey::from_bytes(&rand_32(&mut entropy)),
        None,
    )
    .await;
    let (bob_subj, bob, bob_addrs) = spawn_initialized_with_mailbox(
        &bob_dir,
        iroh::SecretKey::from_bytes(&rand_32(&mut entropy)),
        None,
    )
    .await;
    let charlie_mb_dir = charlie_dir.path.join("mailbox");
    let (charlie_subj, charlie, charlie_addrs) = spawn_initialized_with_mailbox(
        &charlie_dir,
        iroh::SecretKey::from_bytes(&rand_32(&mut entropy)),
        Some(charlie_mb_dir),
    )
    .await;
    let (dave_subj, dave, dave_addrs) = spawn_initialized_with_mailbox(
        &dave_dir,
        iroh::SecretKey::from_bytes(&rand_32(&mut entropy)),
        None,
    )
    .await;

    assert_eq!(
        bob.blind_mailbox_stats().await.storage_class,
        StorageClass::Ephemeral
    );
    assert_eq!(
        charlie.blind_mailbox_stats().await.storage_class,
        StorageClass::Durable
    );

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let domain = space_id.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("HrwCapsSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs)
        .unwrap();
    alice
        .register_peer_addr(dave.endpoint_id(), dave_addrs)
        .unwrap();

    for (user, peer) in [
        (bob_subj.user, &bob),
        (charlie_subj.user, &charlie),
        (dave_subj.user, &dave),
    ] {
        peer.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
            .unwrap();
        let inv = alice
            .create_space_invitation(
                space_id,
                Role::Editor,
                true,
                GrantAudience::Targeted(user),
                None,
            )
            .unwrap();
        peer.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
            .await
            .unwrap();
    }

    poll_until(
        "4 members converge + PeerCaps exchanged",
        Duration::from_secs(15),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            let _ = dave.sync_now();
            [&alice, &bob, &charlie, &dave]
                .iter()
                .all(|n| {
                    n.domain_summary(domain)
                        .is_ok_and(|s| s.crypto_ready && s.members.len() == 4)
                })
                .then_some(())
        },
    )
    .await;

    dave.shutdown().await;

    let res = alice
        .publish_blind_message(
            domain,
            vec![dave_subj.user],
            BlindNamespaceV1::App("com.noosalt.hrw".to_owned()),
            "offline-custody".to_owned(),
            b"store-only-on-durable".to_vec(),
            BlindDeliveryMode::Reliable,
        )
        .await
        .unwrap();
    assert_eq!(res.delivered_direct, 0);
    assert_eq!(res.stored_custodians, 1);
    assert_eq!(bob.blind_mailbox_stats().await.envelope_count, 0);
    assert_eq!(charlie.blind_mailbox_stats().await.envelope_count, 1);

    // Online ephemeral Bob still accepts DeliverDirect!
    let direct = alice
        .publish_blind_message(
            domain,
            vec![bob_subj.user],
            BlindNamespaceV1::App("com.noosalt.hrw".to_owned()),
            "online-direct".to_owned(),
            b"direct-to-ephemeral-bob".to_vec(),
            BlindDeliveryMode::Reliable,
        )
        .await
        .unwrap();
    assert_eq!(direct.delivered_direct, 1);
    assert_eq!(direct.stored_custodians, 0);

    charlie.shutdown().await;
    bob.shutdown().await;
    alice.shutdown().await;
}

/// Defect 5: Persisted `(boot_epoch, last_seq)` cursor and TTL dedup survive restarts,
/// while `boot_epoch` bumps and eviction gaps trigger L3 RBSR catch-up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defect5_persisted_cursor_ttl_dedup_boot_epoch_and_eviction_gap() {
    let mut entropy = OsEntropy::open().unwrap();
    let charlie_dir = ScratchDir::new("d5-charlie");
    let charlie_mb_dir = charlie_dir.path.join("mailbox");
    let ThreeMemberSpace {
        charlie_dir,
        alice_dir: _adir,
        bob_dir,
        charlie_secret,
        bob_secret,
        charlie_subj,
        charlie,
        charlie_addrs,
        alice_subj: _,
        alice,
        bob_subj,
        bob,
        parent_space,
        ..
    } = setup_three_member_space(&mut entropy, Some(charlie_mb_dir.clone())).await;

    let domain = parent_space.default_domain();
    bob.shutdown().await;

    let dedup_res = alice
        .publish_blind_message(
            domain,
            vec![bob_subj.user],
            BlindNamespaceV1::App("com.noosalt.dedup".to_owned()),
            "once".to_owned(),
            b"deliver-only-once".to_vec(),
            BlindDeliveryMode::Reliable,
        )
        .await
        .unwrap();
    assert_eq!(dedup_res.stored_custodians, 1);

    let (bob2, _) = reopen_unlocked_with_config(&bob_dir, bob_subj, bob_secret.clone(), |cfg| {
        cfg.blind_mailbox.storage_dir = None;
    })
    .await;
    bob2.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    assert!(bob2.pull_blind_mailbox_now().await.unwrap() >= 1);
    bob2.shutdown().await;

    // Restart Bob -> pull again -> Charlie still holds the envelope, yet Bob's persisted
    // cursor + TTL dedup applies 0 and emits no duplicate.
    let (bob3, _) = reopen_unlocked_with_config(&bob_dir, bob_subj, bob_secret.clone(), |cfg| {
        cfg.blind_mailbox.storage_dir = None;
        cfg.poll_interval = Duration::from_secs(300);
    })
    .await;
    let c1 = bob3.latest_committed_cursor().await.unwrap();
    bob3.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    assert_eq!(bob3.pull_blind_mailbox_now().await.unwrap(), 0);
    let batch = bob3.observe(ObserveScope::Space(parent_space), c1).unwrap();
    let peer_runtime::ObservationBatch::Events { events, .. } = batch else {
        panic!("expected events batch");
    };
    assert!(
        !events
            .iter()
            .any(|e| matches!(e.event, ProductEvent::MemberChannelMessageReceived { .. }))
    );

    // Part B1: Boot epoch bump on custodian restart triggers L3 RBSR catch-up!
    bob3.shutdown().await;
    let post_bump_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space.root_ref(),
            EntryName::new("after_boot_bump.txt").unwrap(),
            post_bump_file,
            Some(ResourceWritePolicy::AuthorOnly),
            b"caught-up-on-boot-epoch-bump",
        )
        .unwrap();
    poll_until(
        "charlie syncs post_bump_file",
        Duration::from_secs(12),
        || {
            let _ = alice.sync_now();
            let _ = charlie.sync_now();
            charlie.read_file(post_bump_file).ok()
        },
    )
    .await;
    alice.shutdown().await;

    charlie.shutdown().await;
    let (charlie2, charlie2_addrs) =
        reopen_unlocked_with_config(&charlie_dir, charlie_subj, charlie_secret, |cfg| {
            cfg.blind_mailbox.storage_dir = Some(charlie_mb_dir.clone());
        })
        .await;
    assert_eq!(charlie2.blind_mailbox_stats().await.boot_epoch, 2);

    let (bob4, bob4_addrs) = reopen_unlocked_with_config(&bob_dir, bob_subj, bob_secret, |cfg| {
        cfg.blind_mailbox.storage_dir = None;
        cfg.poll_interval = Duration::from_secs(300);
    })
    .await;
    bob4.register_peer_addr(charlie2.endpoint_id(), charlie2_addrs)
        .unwrap();
    charlie2
        .register_peer_addr(bob4.endpoint_id(), bob4_addrs)
        .unwrap();

    // Pull sees boot_epoch 2 != 1 -> reset_cursor_on_gap_and_trigger_rbsr -> converges file
    // even with poll_interval = 300s!
    let _ = bob4.pull_blind_mailbox_now().await.unwrap();
    poll_until(
        "bob4 catches up post_bump_file after boot_epoch change",
        Duration::from_secs(12),
        || bob4.read_file(post_bump_file).ok(),
    )
    .await;
    assert_eq!(
        bob4.read_file(post_bump_file).unwrap().bytes,
        b"caught-up-on-boot-epoch-bump"
    );
    bob4.shutdown().await;
    charlie2.shutdown().await;

    // Part B2: Eviction gap (`earliest_available_seq > after_seq + 1`) triggers L3 RBSR catch-up!
    let ev_alice_dir = ScratchDir::new("d5-ev-alice");
    let ev_bob_dir = ScratchDir::new("d5-ev-bob");
    let ev_charlie_dir = ScratchDir::new("d5-ev-charlie");
    let (_a_s, ev_alice, ev_a_addrs) = spawn_initialized_with_mailbox(
        &ev_alice_dir,
        iroh::SecretKey::from_bytes(&rand_32(&mut entropy)),
        None,
    )
    .await;
    let ev_bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let (ev_bob_subj, ev_bob, ev_b_addrs) =
        spawn_initialized_with_mailbox(&ev_bob_dir, ev_bob_secret.clone(), None).await;
    let ev_c_mb = ev_charlie_dir.path.join("mb");
    let (ev_c_subj, ev_charlie, ev_c_addrs) = spawn_initialized_with_config(
        &ev_charlie_dir,
        iroh::SecretKey::from_bytes(&rand_32(&mut entropy)),
        |cfg| {
            cfg.blind_mailbox.storage_dir = Some(ev_c_mb);
            cfg.blind_mailbox.quota_bytes = Some(3_500);
        },
    )
    .await;

    let ev_space = SpaceId::from_bytes(rand_32(&mut entropy));
    let ev_domain = ev_space.default_domain();
    ev_alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            ev_space,
            EntryName::new("EvictSpace").unwrap(),
        )
        .unwrap();
    ev_alice
        .register_peer_addr(ev_bob.endpoint_id(), ev_b_addrs)
        .unwrap();
    ev_alice
        .register_peer_addr(ev_charlie.endpoint_id(), ev_c_addrs.clone())
        .unwrap();
    ev_bob
        .register_peer_addr(ev_alice.endpoint_id(), ev_a_addrs.clone())
        .unwrap();
    ev_charlie
        .register_peer_addr(ev_alice.endpoint_id(), ev_a_addrs.clone())
        .unwrap();
    for (u, p) in [(ev_bob_subj.user, &ev_bob), (ev_c_subj.user, &ev_charlie)] {
        let inv = ev_alice
            .create_space_invitation(
                ev_space,
                Role::Editor,
                true,
                GrantAudience::Targeted(u),
                None,
            )
            .unwrap();
        p.claim_invitation(
            inv,
            vec![(ev_alice.endpoint_id(), ev_a_addrs.clone())],
            None,
        )
        .await
        .unwrap();
    }
    poll_until("eviction space converges", Duration::from_secs(12), || {
        let _ = ev_alice.sync_now();
        let _ = ev_bob.sync_now();
        let _ = ev_charlie.sync_now();
        [&ev_alice, &ev_bob, &ev_charlie]
            .iter()
            .all(|n| {
                n.domain_summary(ev_domain)
                    .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
            })
            .then_some(())
    })
    .await;

    ev_bob.shutdown().await;

    let ev_file = ResourceRef {
        domain: ev_domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    ev_alice
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            ev_space.root_ref(),
            EntryName::new("eviction_catchup.txt").unwrap(),
            ev_file,
            Some(ResourceWritePolicy::AuthorOnly),
            b"caught-up-on-eviction-gap",
        )
        .unwrap();
    poll_until("ev_charlie syncs ev_file", Duration::from_secs(12), || {
        let _ = ev_alice.sync_now();
        let _ = ev_charlie.sync_now();
        ev_charlie.read_file(ev_file).ok()
    })
    .await;

    for i in 0_u8..4 {
        let r = ev_alice
            .publish_blind_message(
                ev_domain,
                vec![ev_bob_subj.user],
                BlindNamespaceV1::App("com.noosalt.evict".to_owned()),
                format!("msg-{i}"),
                vec![i; 32],
                BlindDeliveryMode::Reliable,
            )
            .await
            .unwrap();
        assert_eq!(r.stored_custodians, 1);
    }
    assert!(ev_charlie.blind_mailbox_stats().await.envelope_count < 4);
    ev_alice.shutdown().await;

    let (ev_bob2, ev_b2_addrs) =
        reopen_unlocked_with_config(&ev_bob_dir, ev_bob_subj, ev_bob_secret, |cfg| {
            cfg.blind_mailbox.storage_dir = None;
            cfg.poll_interval = Duration::from_secs(300);
        })
        .await;
    ev_bob2
        .register_peer_addr(ev_charlie.endpoint_id(), ev_c_addrs)
        .unwrap();
    ev_charlie
        .register_peer_addr(ev_bob2.endpoint_id(), ev_b2_addrs)
        .unwrap();

    let pulled = ev_bob2.pull_blind_mailbox_now().await.unwrap();
    assert!(pulled >= 1);
    poll_until(
        "ev_bob2 catches up ev_file after eviction gap",
        Duration::from_secs(12),
        || ev_bob2.read_file(ev_file).ok(),
    )
    .await;
    assert_eq!(
        ev_bob2.read_file(ev_file).unwrap().bytes,
        b"caught-up-on-eviction-gap"
    );

    ev_bob2.shutdown().await;
    ev_charlie.shutdown().await;
}

/// Defect 6: Offline host rejects expired grant proposal OR returns StaleDomain when control
/// head moved, sending signed `SYS_TOPIC_MANAGEMENT_DECISION` so initiator outbox converges
/// cleanly to `OutboxPhase::Rejected` and `OutboxPhase::NeedsResync`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defect6_offline_management_proposal_rejected_and_stale_converge_outbox() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("d6-alice");
    let bob_dir = ScratchDir::new("d6-bob");
    let charlie_dir = ScratchDir::new("d6-charlie");
    let dave_dir = ScratchDir::new("d6-dave");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let charlie_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let dave_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret.clone()).await;
    let (bob_subj, bob, bob_addrs) =
        spawn_initialized_with_secret(&bob_dir, bob_secret.clone()).await;
    let (charlie_subj, charlie, charlie_addrs) =
        spawn_initialized_with_secret(&charlie_dir, charlie_secret).await;
    let (dave_subj, dave, _dave_addrs) =
        spawn_initialized_with_secret(&dave_dir, dave_secret).await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let domain = space_id.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("DecisionSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();
    alice
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    bob.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    charlie
        .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
        .unwrap();

    let inv_bob = alice
        .create_domain_invitation(
            domain,
            Role::Manager {
                editors: true,
                viewers: true,
            },
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let inv_charlie = alice
        .create_domain_invitation(
            domain,
            Role::Editor,
            true,
            GrantAudience::Targeted(charlie_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(
        inv_bob,
        vec![(alice.endpoint_id(), alice_addrs.clone())],
        None,
    )
    .await
    .unwrap();
    charlie
        .claim_invitation(inv_charlie, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until("3 members converge", Duration::from_secs(15), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        let _ = charlie.sync_now();
        let ok = [&alice, &bob, &charlie].iter().all(|n| {
            n.domain_summary(domain)
                .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
        });
        ok.then_some(())
    })
    .await;

    // Path A: Rejected decision -> OutboxPhase::Rejected
    let exp = now_unix_secs().saturating_add(2);
    let inv_dave = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Targeted(dave_subj.user),
            Some(exp),
        )
        .unwrap();
    let reject_op = OperationId::for_grant_admission(inv_dave.grant.grant_id, dave_subj.user);

    let before_relayed_a = charlie.blind_mailbox_stats().await.envelope_count;
    alice.shutdown().await;

    let _claim = dave
        .claim_invitation(inv_dave, vec![(bob.endpoint_id(), bob_addrs)], None)
        .await
        .unwrap();
    dave.shutdown().await;

    let relayed_a = bob.relay_pending_outbox_via_blind_mailbox().await.unwrap();
    let after_relayed_a = charlie.blind_mailbox_stats().await.envelope_count;
    assert!(relayed_a >= 1 || after_relayed_a > before_relayed_a);
    assert_eq!(
        bob.outbox_status(reject_op).unwrap().phase,
        OutboxPhase::Prepared
    );
    bob.shutdown().await;

    // Wait past invitation expiration so Host rejects `DomainGrantAdmission` cleanly.
    tokio::time::sleep(Duration::from_secs(4)).await;

    let (alice2, _a2_addrs) = reopen_unlocked(&alice_dir, alice_subj, alice_secret.clone()).await;
    alice2
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    poll_until_async(
        "alice2 processes rejected proposal",
        Duration::from_secs(25),
        || {
            let (alice2, charlie) = (&alice2, &charlie);
            async move {
                let _ = alice2.pull_blind_mailbox_now().await;
                let _ = alice2.flush_blind_outbox_now().await;
                (charlie.blind_mailbox_stats().await.envelope_count >= 2).then_some(())
            }
        },
    )
    .await;
    alice2.shutdown().await;

    let (bob2, _b2_addrs) = reopen_unlocked(&bob_dir, bob_subj, bob_secret.clone()).await;
    bob2.register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    let bob2_cursor_before = bob2.latest_committed_cursor().await.unwrap();
    poll_until_async(
        "bob2 outbox converges to Rejected",
        Duration::from_secs(25),
        || {
            let bob2 = &bob2;
            async move {
                let _ = bob2.pull_blind_mailbox_now().await;
                matches!(
                    bob2.outbox_status(reject_op).ok()?.phase,
                    OutboxPhase::Rejected(_)
                )
                .then_some(())
            }
        },
    )
    .await;
    let peer_runtime::ObservationBatch::Events { events, .. } =
        bob2.observe(ObserveScope::All, bob2_cursor_before).unwrap()
    else {
        panic!("expected non-lagged event batch");
    };
    assert!(events.iter().any(|se| matches!(
        &se.event,
        ProductEvent::OutboxUpdated {
            operation,
            phase: OutboxPhase::Rejected(_),
        } if *operation == reject_op
    )));

    // Path B: StaleDomain decision -> OutboxPhase::NeedsResync
    let stale_op = OperationId::from_bytes(rand_32(&mut entropy));
    let group_bob = GroupId::from_bytes(rand_32(&mut entropy));
    let before_relayed_count = charlie.blind_mailbox_stats().await.envelope_count;
    bob2.set_domain_group_member(stale_op, domain, group_bob, charlie_subj.user, true)
        .unwrap();
    let relayed_b = bob2.relay_pending_outbox_via_blind_mailbox().await.unwrap();
    let after_relayed_count = charlie.blind_mailbox_stats().await.envelope_count;
    assert!(relayed_b >= 1 || after_relayed_count > before_relayed_count);
    bob2.shutdown().await;

    // Alice advances domain control head H0 -> H1 locally BEFORE pulling bob2's stale proposal.
    let (alice3, _a3_addrs) = reopen_unlocked(&alice_dir, alice_subj, alice_secret).await;
    alice3
        .set_domain_group_member(
            OperationId::from_bytes(rand_32(&mut entropy)),
            domain,
            GroupId::from_bytes(rand_32(&mut entropy)),
            charlie_subj.user,
            true,
        )
        .unwrap();
    alice3
        .register_peer_addr(charlie.endpoint_id(), charlie_addrs.clone())
        .unwrap();
    let before_count = charlie.blind_mailbox_stats().await.envelope_count;
    poll_until_async(
        "alice3 flushes StaleDomain decision",
        Duration::from_secs(25),
        || {
            let (alice3, charlie) = (&alice3, &charlie);
            async move {
                let _ = alice3.pull_blind_mailbox_now().await;
                let _ = alice3.flush_blind_outbox_now().await;
                (charlie.blind_mailbox_stats().await.envelope_count > before_count).then_some(())
            }
        },
    )
    .await;
    alice3.shutdown().await;

    let (bob3, _) = reopen_unlocked(&bob_dir, bob_subj, bob_secret).await;
    bob3.register_peer_addr(charlie.endpoint_id(), charlie_addrs)
        .unwrap();
    poll_until_async(
        "bob3 outbox converges to NeedsResync",
        Duration::from_secs(25),
        || {
            let bob3 = &bob3;
            async move {
                let _ = bob3.pull_blind_mailbox_now().await;
                (bob3.outbox_status(stale_op).ok()?.phase == OutboxPhase::NeedsResync).then_some(())
            }
        },
    )
    .await;

    bob3.shutdown().await;
    charlie.shutdown().await;
}

/// A1 Part 2 E2E: Author appends inline, external-in-capsule, and >4MiB OnDemand AppendLog
/// segments -> pushes `DomainDeltaCapsule` both Direct & via `BlindDepot` -> receiver ingests via
/// `Kernel::accept` and reads identical segment bytes across all three modes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_log_domain_delta_capsule_direct_blind_depot_and_large_segment_on_demand() {
    let mut entropy = OsEntropy::open().unwrap();
    let charlie_dir = ScratchDir::new("a1-charlie");
    let charlie_mb_dir = charlie_dir.path.join("mailbox");
    let ThreeMemberSpace {
        charlie_dir: _cdir,
        alice_dir: _adir,
        bob_dir,
        bob_secret,
        charlie,
        charlie_addrs,
        alice,
        alice_addrs,
        bob_subj,
        bob,
        parent_space,
        ..
    } = setup_three_member_space(&mut entropy, Some(charlie_mb_dir)).await;

    let parent_domain = parent_space.default_domain();
    let group_domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
    let group_msgs = ResourceId::from_bytes(rand_32(&mut entropy));
    let (_link, invite) = alice
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32(&mut entropy)),
            parent_space,
            ConversationKind::PrivateGroup,
            Some("A1LogGroup".to_owned()),
            vec![bob_subj.user],
            group_domain,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            group_msgs,
            ResourceId::from_bytes(rand_32(&mut entropy)),
            vec![],
        )
        .await
        .unwrap();
    alice
        .send_private_conversation_invite_reliable(invite, vec![bob_subj.user])
        .await
        .unwrap();
    poll_until(
        "bob converged group_domain",
        Duration::from_secs(12),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            bob.domain_summary(group_domain)
                .ok()
                .filter(|s| s.crypto_ready)
                .map(|_| ())
        },
    )
    .await;

    let log_ref = ResourceRef {
        domain: group_domain,
        resource: group_msgs,
    };

    // 1. Inline segment pushed Direct while Bob is online.
    let inline_bytes = b"a1-part2-inline-segment-direct".to_vec();
    let inline_fact = alice
        .append_log_segment_committed(
            log_ref,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0xa1; 32]),
            inline_bytes.clone(),
            Vec::new(),
        )
        .await
        .unwrap();
    let direct_res = alice
        .push_append_log_capsule(parent_domain, log_ref, vec![inline_fact], Vec::new())
        .await
        .unwrap();
    assert_eq!(direct_res.delivered_direct, 1);
    assert_eq!(
        bob.read_log_segment_bytes_committed(log_ref, inline_fact)
            .await
            .unwrap(),
        inline_bytes
    );

    // 2. External (>64 KiB, <=4 MiB) segment pushed via BlindDepot while Bob is offline
    //    (and then Alice is offline) — Bob reads identical bytes purely from custodian capsule.
    bob.shutdown().await;
    let splitmix_bytes = |len: usize, mut seed: u64| -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&z.to_le_bytes()[..take]);
        }
        out
    };
    let ext_bytes = splitmix_bytes(MAX_INLINE_LOG_SEGMENT_BYTES + 12 * 1024, 0x6131_6578_7431);
    let ext_fact = alice
        .append_log_segment_committed(
            log_ref,
            StorageEpoch::new(1),
            2,
            LogEventRoot::from_bytes([0xa2; 32]),
            ext_bytes.clone(),
            Vec::new(),
        )
        .await
        .unwrap();
    let depot_res = alice
        .push_append_log_capsule(parent_domain, log_ref, vec![ext_fact], Vec::new())
        .await
        .unwrap();
    assert_eq!(depot_res.delivered_direct, 0);
    assert_eq!(depot_res.stored_custodians, 1);

    // Shut down Alice while Bob pulls ext_bytes cleanly from Charlie's BlindDepot alone?
    // Wait: keep Alice stopped for step 2, then bring Alice back or keep Alice online only after step 2.
    alice.set_body_sync_policy(BodySyncPolicy::Eager).unwrap();

    let (bob2, bob2_addrs) = reopen_unlocked_with_config(&bob_dir, bob_subj, bob_secret, |cfg| {
        cfg.body_sync_policy = BodySyncPolicy::OnDemand;
        cfg.blind_mailbox.storage_dir = None;
    })
    .await;
    bob2.register_peer_addr(charlie.endpoint_id(), charlie_addrs)
        .unwrap();
    // Disconnect from Alice during BlindDepot-only external capsule read.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let _ = bob2.pull_blind_mailbox_now().await;
        if bob2
            .list_log_segments_committed(log_ref)
            .await
            .is_ok_and(|segs| segs.iter().any(|s| s.fact_id == ext_fact))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for convergence: bob2 pulls external capsule from charlie"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(
        bob2.read_log_segment_bytes_committed(log_ref, ext_fact)
            .await
            .unwrap(),
        ext_bytes
    );

    // 3. Large segment (>4 MiB capsule budget): cipher objects stay out-of-band;
    //    DomainDeltaCapsule delivers FactRecord to Bob2; read_log_segment_bytes_committed
    //    fetches body chunks via OnDemand fallback from Alice!
    alice
        .register_peer_addr(bob2.endpoint_id(), bob2_addrs)
        .unwrap();
    bob2.register_peer_addr(alice.endpoint_id(), alice_addrs)
        .unwrap();

    let huge_bytes = splitmix_bytes(
        MAX_BLIND_ENVELOPE_PAYLOAD_BYTES + 64 * 1024,
        0x6131_6875_6765,
    );
    let huge_fact = alice
        .append_log_segment_committed(
            log_ref,
            StorageEpoch::new(2),
            5,
            LogEventRoot::from_bytes([0xa3; 32]),
            huge_bytes.clone(),
            Vec::new(),
        )
        .await
        .unwrap();
    let huge_res = alice
        .push_append_log_capsule(parent_domain, log_ref, vec![huge_fact], Vec::new())
        .await
        .unwrap();
    assert_eq!(huge_res.delivered_direct, 1);

    let segs = bob2.list_log_segments_committed(log_ref).await.unwrap();
    assert!(
        segs.iter()
            .any(|s| s.fact_id == huge_fact && !s.body_available)
    );
    // Out-of-band >4 MiB AppendLog cipher objects are omitted from DomainDeltaCapsule;
    // local sync-only read fails, and committed read preserves MissingFileObject error
    // because Wave 1 open_replica_file_intake supports ResourceKind::File only.
    assert!(bob2.read_log_segment_bytes(log_ref, huge_fact).is_err());
    assert!(
        bob2.read_log_segment_bytes_committed(log_ref, huge_fact)
            .await
            .is_err()
    );

    bob2.shutdown().await;
    alice.shutdown().await;
    charlie.shutdown().await;
}

/// L4 Streaming File Import + 0-byte commit + abort + `read_file_range_on_demand` E2E.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streaming_file_import_multi_chunk_zero_byte_abort_and_ondemand_range_read() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("l4-alice");
    let bob_dir = ScratchDir::new("l4-bob");

    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (_alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret).await;
    let (bob_subj, bob, bob_addrs) = spawn_initialized_with_config(&bob_dir, bob_secret, |cfg| {
        cfg.body_sync_policy = BodySyncPolicy::OnDemand;
        cfg.blind_mailbox.storage_dir = None;
    })
    .await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let domain = space_id.default_domain();
    alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("StreamingSpace").unwrap(),
        )
        .unwrap();

    alice
        .register_peer_addr(bob.endpoint_id(), bob_addrs)
        .unwrap();
    bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
        .unwrap();
    let inv_bob = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    bob.claim_invitation(inv_bob, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until("2 members converge", Duration::from_secs(12), || {
        let _ = alice.sync_now();
        let _ = bob.sync_now();
        (alice
            .domain_summary(domain)
            .is_ok_and(|s| s.members.len() == 2)
            && bob
                .domain_summary(domain)
                .is_ok_and(|s| s.crypto_ready && s.members.len() == 2))
        .then_some(())
    })
    .await;

    // 1. Multi-chunk streaming import (~300 KiB across 3 chunks).
    let file_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let expected: Vec<u8> = (0_usize..300_000)
        .map(|i| u8::try_from((i * 11 + 5) % 251).unwrap())
        .collect();
    let import_id = FileImportId::from_bytes(rand_32(&mut entropy));
    alice
        .begin_streaming_file_import_committed(
            import_id,
            file_ref,
            FileImportOrigin::Whole { base: None },
        )
        .await
        .unwrap();
    alice
        .feed_streaming_file_chunk_committed(import_id, 0, &expected[0..100_000])
        .await
        .unwrap();
    alice
        .feed_streaming_file_chunk_committed(import_id, 100_000, &expected[100_000..220_000])
        .await
        .unwrap();
    alice
        .feed_streaming_file_chunk_committed(import_id, 220_000, &expected[220_000..300_000])
        .await
        .unwrap();
    let receipt = alice
        .commit_streaming_file_import_committed(import_id, None)
        .await
        .unwrap();
    assert_eq!(
        alice.read_file_committed(file_ref).await.unwrap().bytes,
        expected
    );

    // 2. 0-byte streaming import commit (zero feeds).
    let zero_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let zero_import = FileImportId::from_bytes(rand_32(&mut entropy));
    alice
        .begin_streaming_file_import_committed(
            zero_import,
            zero_ref,
            FileImportOrigin::Whole { base: None },
        )
        .await
        .unwrap();
    let _zero_receipt = alice
        .commit_streaming_file_import_committed(zero_import, None)
        .await
        .unwrap();
    assert!(
        alice
            .read_file_committed(zero_ref)
            .await
            .unwrap()
            .bytes
            .is_empty()
    );

    // 3. Aborted streaming import blocks subsequent feed & commit.
    let abort_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let abort_import = FileImportId::from_bytes(rand_32(&mut entropy));
    alice
        .begin_streaming_file_import_committed(
            abort_import,
            abort_ref,
            FileImportOrigin::Whole { base: None },
        )
        .await
        .unwrap();
    alice
        .feed_streaming_file_chunk_committed(abort_import, 0, b"partial-before-abort")
        .await
        .unwrap();
    alice
        .abort_streaming_file_import_committed(abort_import)
        .await
        .unwrap();
    assert!(
        alice
            .feed_streaming_file_chunk_committed(abort_import, 20, b"after-abort")
            .await
            .is_err()
    );
    assert!(
        alice
            .commit_streaming_file_import_committed(abort_import, None)
            .await
            .is_err()
    );

    // 4. Bob (BodySyncPolicy::OnDemand) syncs file_ref metadata only, then fetches exact
    //    range on demand via read_file_range_on_demand.
    poll_until(
        "bob syncs file_ref tip metadata",
        Duration::from_secs(12),
        || {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let tips = bob.list_file_tips(file_ref).ok()?;
            tips.contains(&receipt.version).then_some(())
        },
    )
    .await;
    assert!(bob.read_file(file_ref).is_err());
    let range_slice = bob
        .read_file_range_on_demand(file_ref, receipt.version, 100_000, 32_768)
        .await
        .unwrap();
    assert_eq!(range_slice, &expected[100_000..132_768]);

    bob.shutdown().await;
    alice.shutdown().await;
}
