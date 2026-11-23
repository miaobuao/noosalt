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
    ClaimerInvitationPhase, Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest,
};
use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
use protocol_crypto::EntropySource;
use protocol_types::{
    EntryName, FileImportId, IdentityProfileId, IntentNonce, OperationId, ProtocolProfileId,
    ResourceId, ResourceRef, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::{GrantAudience, Subject};

const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xe5; 32]);
const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xd6; 32]);

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "noosalt-gossip-e2e-{}-{tag}-{seq}",
            std::process::id()
        ));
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

fn smaller_resource_id(bound: ResourceId, step: u8) -> ResourceId {
    let mut bytes = *bound.as_bytes();
    for i in (0..32).rev() {
        if bytes[i] >= step {
            bytes[i] = bytes[i].saturating_sub(step);
            if i == 0 && bytes[0] == 0 {
                continue;
            }
            return ResourceId::from_bytes(bytes);
        }
    }
    // Fallback with leading zero byte if bound itself is tiny (2^-248 probability).
    bytes[0] = 0;
    bytes[31] = bytes[31].wrapping_sub(step);
    ResourceId::from_bytes(bytes)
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

async fn spawn_node_with_poll(
    tag: &str,
    poll_interval: Duration,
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
    config.event_log_capacity = 256;
    config.poll_interval = poll_interval;
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (dir, subject, handle, addrs)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gossip_propagates_file_edits_without_polling() {
    let long_poll = Duration::from_secs(600);
    let mut entropy = OsEntropy::open().unwrap();
    let (_d_a, _alice_subj, alice, alice_addrs) =
        spawn_node_with_poll("gossip-alice", long_poll).await;
    let (_d_b, bob_subj, bob, _bob_addrs) = spawn_node_with_poll("gossip-bob", long_poll).await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("Collab").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = ResourceRef {
        domain,
        resource: summary.root_directory,
    };

    let inv = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let claim = bob
        .claim_invitation(
            inv,
            vec![(alice.endpoint_id(), alice_addrs)],
            Some("Collab".into()),
        )
        .await
        .unwrap();
    assert_eq!(claim.phase, ClaimerInvitationPhase::Admitted);

    poll_until(
        "bob initial space convergence",
        Duration::from_secs(10),
        || {
            bob.list_spaces()
                .ok()?
                .into_iter()
                .find(|s| s.space == space_id)
        },
    )
    .await;

    // 1. Alice writes hello.txt without calling sync_now() on either side; poll_interval is 600s.
    let file_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let receipt_v1 = alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            file_ref,
            b"v1 from alice",
        )
        .unwrap();
    alice
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("hello.txt").unwrap(),
            file_ref,
        )
        .unwrap();

    poll_until("bob receives v1 via gossip", Duration::from_secs(5), || {
        let content = bob.read_file(file_ref).ok()?;
        (content.bytes == b"v1 from alice").then_some(())
    })
    .await;

    // 2. Bob edits hello.txt without calling sync_now() on either side; poll_interval is 600s.
    bob.save_file(
        FileImportId::from_bytes(rand_32(&mut entropy)),
        file_ref,
        receipt_v1.version,
        b"v2 from bob",
    )
    .unwrap();

    poll_until(
        "alice receives v2 via gossip",
        Duration::from_secs(5),
        || {
            let content = alice.read_file(file_ref).ok()?;
            (content.bytes == b"v2 from bob").then_some(())
        },
    )
    .await;

    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gossip_isolates_revoked_member_after_phase_rotation() {
    let long_poll = Duration::from_secs(600);
    let mut entropy = OsEntropy::open().unwrap();
    let (_d_a, _alice_subj, alice, alice_addrs) =
        spawn_node_with_poll("rev-alice", long_poll).await;
    let (_d_b, bob_subj, bob, _bob_addrs) = spawn_node_with_poll("rev-bob", long_poll).await;
    let (_d_c, carol_subj, carol, _carol_addrs) =
        spawn_node_with_poll("rev-carol", long_poll).await;

    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("RotationSpace").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = ResourceRef {
        domain,
        resource: summary.root_directory,
    };

    let inv_bob = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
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
    let inv_carol = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Targeted(carol_subj.user),
            None,
        )
        .unwrap();
    carol
        .claim_invitation(inv_carol, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until("all 3 members active", Duration::from_secs(10), || {
        let a = alice.domain_summary(domain).ok()?;
        let b = bob.domain_summary(domain).ok()?;
        let c = carol.domain_summary(domain).ok()?;
        (a.members.len() == 3 && b.members.len() == 3 && c.members.len() == 3).then_some(())
    })
    .await;

    // Confirm phase-1 gossip delivers writes to both Bob and Carol with 600s polling.
    let pre_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            pre_file,
            b"shared before revoke",
        )
        .unwrap();
    alice
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("pre.txt").unwrap(),
            pre_file,
        )
        .unwrap();

    poll_until(
        "bob & carol receive pre.txt via gossip",
        Duration::from_secs(5),
        || {
            let b = bob.read_file(pre_file).ok()?;
            let c = carol.read_file(pre_file).ok()?;
            (b.bytes == b"shared before revoke" && c.bytes == b"shared before revoke").then_some(())
        },
    )
    .await;

    // Alice revokes Bob (rotates PhaseSecret & leaves old gossip topic after waking survivors).
    alice
        .with_host(|host, ent| {
            let rot_op = OperationId::from_bytes(rand_32(ent));
            let ch_nonce = IntentNonce::from_bytes(rand_32(ent));
            let rot_nonce = IntentNonce::from_bytes(rand_32(ent));
            Ok(host.set_domain_member(
                rot_op,
                domain,
                PROTO_PROFILE,
                bob_subj.user,
                None,
                ch_nonce,
                rot_nonce,
                ent,
            )?)
        })
        .unwrap();

    // Alice immediately writes a confidential file on the new phase without manual sync_now().
    let post_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            post_file,
            b"secret after revocation",
        )
        .unwrap();
    alice
        .add_directory_entry(
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("post.txt").unwrap(),
            post_file,
        )
        .unwrap();

    poll_until(
        "carol rotates to phase 2 and reads post.txt without manual poll",
        Duration::from_secs(6),
        || {
            let dom = carol.domain_summary(domain).ok()?;
            if dom.members.contains_key(&bob_subj.user) {
                return None;
            }
            let content = carol.read_file(post_file).ok()?;
            (content.bytes == b"secret after revocation").then_some(())
        },
    )
    .await;

    // Even if Bob explicitly tries to sync, Bob stays isolated from post_file.
    if let Err(_err) = bob.sync_now() {}
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(bob.read_file(post_file).is_err());

    carol.shutdown().await;
    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invitation_surfaces_space_root_and_handles_pending_management_host() {
    let long_poll = Duration::from_secs(600);
    let mut entropy = OsEntropy::open().unwrap();
    let (_d_a, _alice_subj, alice, alice_addrs) =
        spawn_node_with_poll("inv-alice", long_poll).await;
    let (_d_b, bob_subj, bob, bob_addrs) = spawn_node_with_poll("inv-bob", long_poll).await;
    let (_d_c, carol_subj, carol, _carol_addrs) =
        spawn_node_with_poll("inv-carol", long_poll).await;

    // Part A: Populate Space with files whose ResourceIds sort strictly before space.root_directory().
    let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let summary = alice
        .create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_id,
            EntryName::new("TieredSpace").unwrap(),
        )
        .unwrap();
    let domain = summary.default_domain;
    let root_ref = ResourceRef {
        domain,
        resource: summary.root_directory,
    };

    let payload = vec![0x5a_u8; 8 * 1024];
    for i in 1..=5_u8 {
        let res_id = if i <= 4 {
            smaller_resource_id(summary.root_directory, i)
        } else {
            ResourceId::from_bytes(rand_32(&mut entropy))
        };
        let f_ref = ResourceRef {
            domain,
            resource: res_id,
        };
        alice
            .create_file(
                FileImportId::from_bytes(rand_32(&mut entropy)),
                f_ref,
                &payload,
            )
            .unwrap();
        alice
            .add_directory_entry(
                OperationId::from_bytes(rand_32(&mut entropy)),
                root_ref,
                EntryName::new(&format!("pre-{i}.bin")).unwrap(),
                f_ref,
            )
            .unwrap();
    }

    let inv_bob = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let bob_claim = bob
        .claim_invitation(inv_bob, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();
    assert_eq!(bob_claim.phase, ClaimerInvitationPhase::Admitted);

    poll_until(
        "bob surfaces TieredSpace cleanly",
        Duration::from_secs(8),
        || {
            bob.list_spaces().ok()?.into_iter().find(|s| {
                s.space == space_id && s.names.iter().any(|n| n.name.as_str() == "TieredSpace")
            })
        },
    )
    .await;

    // Part B: Promote Bob to Manager (Owner Alice remains Management Host), Bob invites Carol.
    alice
        .with_host(|host, ent| {
            let rot_op = OperationId::from_bytes(rand_32(ent));
            let ch_nonce = IntentNonce::from_bytes(rand_32(ent));
            let rot_nonce = IntentNonce::from_bytes(rand_32(ent));
            Ok(host.set_domain_member(
                rot_op,
                domain,
                PROTO_PROFILE,
                bob_subj.user,
                Some(Role::Manager {
                    editors: true,
                    viewers: true,
                }),
                ch_nonce,
                rot_nonce,
                ent,
            )?)
        })
        .unwrap();

    poll_until("bob promoted to Manager", Duration::from_secs(6), || {
        let dom = bob.domain_summary(domain).ok()?;
        matches!(dom.members.get(&bob_subj.user), Some(Role::Manager { .. })).then_some(())
    })
    .await;

    let inv_carol = bob
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Targeted(carol_subj.user),
            None,
        )
        .unwrap();
    let carol_claim = carol
        .claim_invitation(inv_carol, vec![(bob.endpoint_id(), bob_addrs)], None)
        .await
        .unwrap();
    assert!(matches!(
        carol_claim.phase,
        ClaimerInvitationPhase::PendingManagementHost
    ));

    // Do NOT call carol.sync_now(); fast-poll cap + Bob's ManagementRequest converge Carol automatically.
    poll_until(
        "carol PendingManagementHost converges TieredSpace automatically",
        Duration::from_secs(10),
        || {
            carol
                .list_spaces()
                .ok()?
                .into_iter()
                .find(|s| s.space == space_id)
        },
    )
    .await;

    carol.shutdown().await;
    bob.shutdown().await;
    alice.shutdown().await;
}
