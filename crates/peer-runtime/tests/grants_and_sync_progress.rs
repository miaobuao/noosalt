#![cfg(not(target_arch = "wasm32"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iroh::RelayMode;
use iroh::endpoint::presets;
use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
use peer_runtime::{ObserveScope, OsEntropy, ProductEvent, RuntimeConfig, RuntimeHandle};
use peer_transport::TransportEndpoint;
use peer_workflows::{
    ClaimerInvitationPhase, Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest,
};
use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
use protocol_crypto::EntropySource;
use protocol_types::{
    EntryName, FileImportId, IdentityProfileId, OperationId, ProtocolProfileId, ResourceId,
    ResourceRef, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::{GrantAudience, Subject};

const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd2; 32]);
const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc2; 32]);

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "noosalt-grants-e2e-{}-{tag}-{seq}",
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

async fn bind_loopback_with_secret(
    secret: iroh::SecretKey,
    port: u16,
) -> (TransportEndpoint, Vec<SocketAddr>) {
    let builder = iroh::Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, port))
        .unwrap();
    let endpoint = TransportEndpoint::bind(builder).await.unwrap();
    let addrs = endpoint.addr().ip_addrs().copied().collect();
    (endpoint, addrs)
}

async fn spawn_initialized_with_secret(
    dir: &ScratchDir,
    secret: iroh::SecretKey,
    port: u16,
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
    let (endpoint, addrs) = bind_loopback_with_secret(secret, port).await;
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
    config.poll_interval = Duration::from_millis(60);
    config.connect_timeout = Duration::from_millis(1200);
    config.invitation_entrypoint_timeout = Duration::from_millis(1200);
    config.invitation_retry_base = Duration::from_millis(120);
    config.backoff_base = Duration::from_millis(120);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (subject, handle, addrs)
}

async fn reopen_unlocked(
    dir: &ScratchDir,
    subject: Subject,
    secret: iroh::SecretKey,
    port: u16,
) -> (
    RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    Vec<SocketAddr>,
) {
    let db_path = dir.path.join("store.sqlite");
    let obj_path = dir.path.join("objects");
    let key_path = dir.path.join("store.key");
    let mut entropy = OsEntropy::open().unwrap();
    let mut key_host = FileStoreKeyHost::approve_target(&key_path).unwrap();
    let (endpoint, addrs) = bind_loopback_with_secret(secret, port).await;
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
    config.poll_interval = Duration::from_millis(60);
    config.connect_timeout = Duration::from_millis(1200);
    config.invitation_entrypoint_timeout = Duration::from_millis(1200);
    config.invitation_retry_base = Duration::from_millis(120);
    config.backoff_base = Duration::from_millis(120);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    let _ = handle
        .unlock(subject, key_host, KeyHostInteraction::UserInitiated)
        .await
        .unwrap_or_else(|(_, e)| panic!("unlock failed: {e:?}"));
    (handle, addrs)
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
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_manager_inviter_online_owner_redeems_signed_grant() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("alice-deleg");
    let bob_dir = ScratchDir::new("bob-deleg");
    let carol_dir = ScratchDir::new("carol-deleg");
    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let carol_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (_alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret, 0).await;
    let (bob_subj, bob, bob_addrs) = spawn_initialized_with_secret(&bob_dir, bob_secret, 0).await;
    let (_carol_subj, carol, _carol_addrs) =
        spawn_initialized_with_secret(&carol_dir, carol_secret, 0).await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("Team").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = ResourceRef {
        domain,
        resource: summary.root_directory,
    };

    let seed_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            seed_ref,
            b"initial team seed",
        )
        .unwrap();
    alice
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("seed.txt").unwrap(),
            seed_ref,
        )
        .unwrap();

    // Admit Bob as Manager.
    let inv_bob = alice
        .create_space_invitation(
            space_id,
            Role::Manager {
                editors: true,
                viewers: true,
            },
            true,
            GrantAudience::Targeted(bob_subj.user),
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

    poll_until(
        "bob becomes Manager in Team",
        Duration::from_secs(10),
        || {
            let dom = bob.domain_summary(domain).ok()?;
            matches!(dom.members.get(&bob_subj.user), Some(Role::Manager { .. })).then_some(())
        },
    )
    .await;

    // Bob issues an Open grant (max_uses = 2) and collects fallback Owner/Manager entrypoints.
    let open_inv = bob
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Open { max_uses: Some(2) },
            None,
        )
        .unwrap();
    let fallback_eps = bob.domain_host_and_manager_entrypoints(domain, 8).unwrap();
    assert!(
        fallback_eps
            .iter()
            .any(|(ep, addrs)| *ep == alice.endpoint_id() && !addrs.is_empty()),
        "Owner management host must be included in fallback entrypoints"
    );
    let mut bundle_eps = vec![(
        bob.endpoint_id(),
        bob_addrs
            .into_iter()
            .map(iroh::TransportAddr::Ip)
            .collect::<Vec<_>>(),
    )];
    bundle_eps.extend(fallback_eps);

    // Bob goes completely offline BEFORE Carol claims!
    bob.shutdown().await;

    let carol_claim = carol
        .claim_invitation_transport(open_inv, bundle_eps, Some("Team".into()))
        .await
        .unwrap();
    assert_eq!(carol_claim.phase, ClaimerInvitationPhase::Admitted);

    poll_until(
        "carol converges Team and reads seed.txt",
        Duration::from_secs(10),
        || {
            let spaces = carol.list_spaces().ok()?;
            spaces.into_iter().find(|s| s.space == space_id)?;
            let content = carol.read_file(seed_ref).ok()?;
            (content.bytes == b"initial team seed").then_some(())
        },
    )
    .await;

    // Carol can also write files readable by Alice.
    let carol_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    carol
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            carol_ref,
            b"from carol",
        )
        .unwrap();
    carol
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("carol.txt").unwrap(),
            carol_ref,
        )
        .unwrap();

    poll_until("alice reads carol.txt", Duration::from_secs(10), || {
        let content = alice.read_file(carol_ref).ok()?;
        (content.bytes == b"from carol").then_some(())
    })
    .await;

    carol.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_offline_claim_persists_imported_across_restart_and_auto_completes() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("alice-off");
    let bob_dir = ScratchDir::new("bob-off");
    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret.clone(), 0).await;
    let alice_ep = alice.endpoint_id();

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("OfflineTeam").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = ResourceRef {
        domain,
        resource: summary.root_directory,
    };

    let file_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            file_ref,
            b"persisted payload",
        )
        .unwrap();
    alice
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("welcome.txt").unwrap(),
            file_ref,
        )
        .unwrap();

    let open_inv = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Open { max_uses: None },
            None,
        )
        .unwrap();
    let inv_id = open_inv.invitation_id();

    // Shut down Alice BEFORE Bob claims.
    alice.shutdown().await;

    let (bob_subj, bob, _bob_addrs) =
        spawn_initialized_with_secret(&bob_dir, bob_secret.clone(), 0).await;
    let claim = bob
        .claim_invitation(
            open_inv,
            vec![(alice_ep, alice_addrs.clone())],
            Some("OfflineTeam".into()),
        )
        .await
        .unwrap();
    assert_eq!(claim.phase, ClaimerInvitationPhase::Imported);
    assert_eq!(claim.hint_space_name.as_deref(), Some("OfflineTeam"));
    let pending = bob.list_pending_invitations().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status.invitation, inv_id);
    assert_eq!(pending[0].status.phase, ClaimerInvitationPhase::Imported);

    // Full app restart on Bob while still offline.
    bob.shutdown().await;
    let (bob2, _bob2_addrs) = reopen_unlocked(&bob_dir, bob_subj, bob_secret, 0).await;
    let persisted = bob2.list_pending_invitations_committed().await.unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].status.invitation, inv_id);
    assert_eq!(persisted[0].status.phase, ClaimerInvitationPhase::Imported);
    assert_eq!(
        persisted[0].status.hint_space_name.as_deref(),
        Some("OfflineTeam")
    );
    assert!(bob2.list_spaces_committed().await.unwrap().is_empty());

    let cursor_before_online = bob2.latest_cursor();

    // Now bring Alice back online and inform Bob's loop of her reachable loopback address.
    let (alice2, alice2_addrs) = reopen_unlocked(&alice_dir, alice_subj, alice_secret, 0).await;
    bob2.register_peer_addr(alice_ep, alice2_addrs).unwrap();

    // Without calling claim_invitation again, Step 1b auto-claims and converges OfflineTeam!
    poll_until(
        "bob2 auto-claims and converges OfflineTeam",
        Duration::from_secs(12),
        || {
            bob2.list_spaces()
                .ok()?
                .into_iter()
                .find(|s| s.space == space_id)?;
            let content = bob2.read_file(file_ref).ok()?;
            (content.bytes == b"persisted payload").then_some(())
        },
    )
    .await;

    let batch = bob2
        .observe(ObserveScope::Domain(domain), cursor_before_online)
        .unwrap();
    let has_progress_evt = match batch {
        peer_runtime::ObservationBatch::Events { events, .. } => events.iter().any(
            |ev| matches!(ev.event, ProductEvent::DomainSyncProgress { domain: d } if d == domain),
        ),
        peer_runtime::ObservationBatch::Lagged { .. } => false,
    };
    assert!(
        has_progress_evt,
        "syncing domain should emit DomainSyncProgress events"
    );

    poll_until(
        "sync progress clears after completion",
        Duration::from_secs(3),
        || {
            bob2.domain_sync_progress()
                .ok()
                .filter(|v| v.iter().all(|p| p.domain != domain))
                .map(|_| ())
        },
    )
    .await;

    let pending_after = bob2.list_pending_invitations().unwrap();
    assert_eq!(
        pending_after[0].status.phase,
        ClaimerInvitationPhase::Admitted
    );

    bob2.shutdown().await;
    alice2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_pending_invitation_stops_retries_and_revoke_blocks_claim() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("alice-cancel");
    let bob_dir = ScratchDir::new("bob-cancel");
    let carol_dir = ScratchDir::new("carol-rev");
    let alice_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let carol_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));

    let (alice_subj, alice, alice_addrs) =
        spawn_initialized_with_secret(&alice_dir, alice_secret.clone(), 0).await;
    let alice_ep = alice.endpoint_id();

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("CancelOrRevoke").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;

    let inv_for_bob = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Open { max_uses: None },
            None,
        )
        .unwrap();
    let inv_to_revoke = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Open { max_uses: None },
            None,
        )
        .unwrap();
    let revoked_id = inv_to_revoke.invitation_id();
    alice.revoke_domain_grant(domain, revoked_id).unwrap();
    let grants = alice.list_domain_grants(domain).unwrap();
    assert!(
        grants
            .iter()
            .find(|g| g.grant_id == revoked_id)
            .is_some_and(|g| g.revoked)
    );

    alice.shutdown().await;

    let (_bob_subj, bob, _) = spawn_initialized_with_secret(&bob_dir, bob_secret, 0).await;
    let inv_for_bob_id = inv_for_bob.invitation_id();
    let bob_claim = bob
        .claim_invitation(
            inv_for_bob,
            vec![(alice_ep, alice_addrs.clone())],
            Some("CancelOrRevoke".into()),
        )
        .await
        .unwrap();
    assert_eq!(bob_claim.phase, ClaimerInvitationPhase::Imported);

    bob.cancel_pending_invitation(inv_for_bob_id).unwrap();
    assert!(bob.list_pending_invitations().unwrap().is_empty());

    // Reopen Alice; Carol tests revoked grant, while Bob must remain un-admitted.
    let (alice2, alice2_addrs) = reopen_unlocked(&alice_dir, alice_subj, alice_secret, 0).await;
    bob.register_peer_addr(alice_ep, alice2_addrs.clone())
        .unwrap();
    let (_carol_subj, carol, _) = spawn_initialized_with_secret(&carol_dir, carol_secret, 0).await;
    let carol_claim = carol
        .claim_invitation(inv_to_revoke, vec![(alice_ep, alice2_addrs)], None)
        .await
        .unwrap();
    assert_eq!(carol_claim.phase, ClaimerInvitationPhase::Rejected);

    // Verify Bob remains un-admitted across several retry intervals after cancel.
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(bob.list_spaces().unwrap().is_empty());
    assert!(carol.list_spaces().unwrap().is_empty());

    carol.shutdown().await;
    bob.shutdown().await;
    alice2.shutdown().await;
}
