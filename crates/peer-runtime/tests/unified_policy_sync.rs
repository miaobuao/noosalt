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
use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
use protocol_crypto::EntropySource;
use protocol_types::replication::PublicReadAnchorV1;
use protocol_types::{
    DomainVisibility, EntryName, FileImportId, GroupId, IdentityProfileId, InvitationId,
    OperationId, ProtocolProfileId, ResourceId, ResourceRef, ResourceWritePolicy, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::{GrantAudience, Subject};

const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xe2; 32]);
const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xf2; 32]);

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "noosalt-unified-e2e-{}-{tag}-{seq}",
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

async fn bind_loopback() -> (TransportEndpoint, Vec<SocketAddr>) {
    let mut entropy = OsEntropy::open().unwrap();
    let secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
    let builder = iroh::Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .unwrap();
    let endpoint = TransportEndpoint::bind(builder).await.unwrap();
    let addrs = endpoint.addr().ip_addrs().copied().collect();
    (endpoint, addrs)
}

async fn spawn_node(
    dir: &ScratchDir,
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
    let (endpoint, addrs) = bind_loopback().await;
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
    config.poll_interval = Duration::from_millis(80);
    let handle = RuntimeHandle::spawn(host, endpoint, config).unwrap();
    (subject, handle, addrs)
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
async fn live_public_read_anonymous_pull_over_quic_without_peer_persistence() {
    let mut entropy = OsEntropy::open().unwrap();
    let pub_dir = ScratchDir::new("publisher");
    let reader_dir = ScratchDir::new("reader");

    let (_pub_subj, publisher, _pub_addrs) = spawn_node(&pub_dir).await;
    let (_read_subj, reader, _) = spawn_node(&reader_dir).await;

    let pub_space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let pub_space = publisher
        .create_space_with_visibility(
            OperationId::from_bytes(rand_32(&mut entropy)),
            pub_space_id,
            EntryName::new("Open Docs").unwrap(),
            DomainVisibility::PublicRead,
        )
        .unwrap();
    assert_eq!(pub_space.visibility, DomainVisibility::PublicRead);
    let pub_domain = pub_space.default_domain;
    let pub_root = ResourceRef {
        domain: pub_domain,
        resource: pub_space.root_directory,
    };
    let pub_subdir = ResourceRef {
        domain: pub_domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    publisher
        .create_mounted_directory(
            OperationId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            pub_root,
            EntryName::new("guides").unwrap(),
            pub_subdir,
        )
        .unwrap();
    let pub_file = ResourceRef {
        domain: pub_domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    publisher
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            pub_subdir,
            EntryName::new("hello.txt").unwrap(),
            pub_file,
            Some(ResourceWritePolicy::AuthorOnly),
            b"public release payload",
        )
        .unwrap();

    // Also create a PrivateEncrypted space on publisher to verify fail-closed rejection.
    let priv_space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let priv_space = publisher
        .create_space_with_visibility(
            OperationId::from_bytes(rand_32(&mut entropy)),
            priv_space_id,
            EntryName::new("Secret Docs").unwrap(),
            DomainVisibility::PrivateEncrypted,
        )
        .unwrap();
    let priv_file = ResourceRef {
        domain: priv_space.default_domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    publisher
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            priv_space.space.root_ref(),
            EntryName::new("secret.txt").unwrap(),
            priv_file,
            None,
            b"top secret payload",
        )
        .unwrap();

    let anchor = publisher.public_read_anchor(pub_domain).unwrap();
    let pulled = reader
        .pull_public_read_domain(publisher.endpoint_addr(), anchor)
        .await
        .unwrap();
    assert_eq!(pulled.visibility, DomainVisibility::PublicRead);
    assert_eq!(pulled.role, None);

    let reader_spaces = reader.list_spaces().unwrap();
    assert_eq!(reader_spaces.len(), 1);
    assert_eq!(reader_spaces[0].space, pub_space_id);
    assert_eq!(reader_spaces[0].role, None);

    let root_listing = reader.list_directory(pub_root).unwrap();
    assert_eq!(root_listing.entries.len(), 1);
    let sub_listing = reader.list_directory(pub_subdir).unwrap();
    assert_eq!(sub_listing.entries.len(), 1);
    assert_eq!(
        reader.read_file(pub_file).unwrap().bytes,
        b"public release payload"
    );

    // Publisher never persisted anonymous reader identity in domain authority or known anchors.
    let members = publisher
        .domain_members_committed(pub_domain)
        .await
        .unwrap();
    assert_eq!(members.1.len(), 1);

    // Attempting anonymous pull on a PrivateEncrypted domain fails closed.
    let priv_genesis = publisher
        .with_host(|h, _| {
            Ok(h.host()
                .session()?
                .kernel()?
                .authority(priv_space.default_domain)?
                .domain_index_binding()
                .genesis)
        })
        .unwrap();
    let guessed_anchor = PublicReadAnchorV1 {
        domain: priv_space.default_domain,
        domain_genesis: priv_genesis,
        space: Some(priv_space_id),
        publisher: publisher.endpoint_id(),
        profile: PROTO_PROFILE,
    };
    assert!(
        reader
            .pull_public_read_domain(publisher.endpoint_addr(), guessed_anchor)
            .await
            .is_err()
    );
    assert!(reader.read_file(priv_file).is_err());

    reader.shutdown().await;
    publisher.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_group_barrier_and_write_grant_sync_without_phase_rotation() {
    let mut entropy = OsEntropy::open().unwrap();
    let alice_dir = ScratchDir::new("alice-sync");
    let bob_dir = ScratchDir::new("bob-sync");
    let carol_dir = ScratchDir::new("carol-sync");

    let (_alice_subj, alice, alice_addrs) = spawn_node(&alice_dir).await;
    let (bob_subj, bob, _) = spawn_node(&bob_dir).await;
    let (carol_subj, carol, _) = spawn_node(&carol_dir).await;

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

    let inv_bob = alice
        .create_space_invitation(
            space_id,
            Role::Editor,
            true,
            GrantAudience::Targeted(bob_subj.user),
            None,
        )
        .unwrap();
    let inv_carol = alice
        .create_space_invitation(
            space_id,
            Role::Viewer,
            true,
            GrantAudience::Targeted(carol_subj.user),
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
    carol
        .claim_invitation(inv_carol, vec![(alice.endpoint_id(), alice_addrs)], None)
        .await
        .unwrap();

    poll_until("bob & carol admitted", Duration::from_secs(12), || {
        let b = bob.domain_summary(domain).ok()?;
        let c = carol.domain_summary(domain).ok()?;
        (b.crypto_ready && c.crypto_ready).then_some(())
    })
    .await;

    let group_1 = GroupId::from_bytes(rand_32(&mut entropy));
    alice
        .set_domain_group_member(
            OperationId::from_bytes(rand_32(&mut entropy)),
            domain,
            group_1,
            bob_subj.user,
            true,
        )
        .unwrap();

    let group_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    let grant_file = ResourceRef {
        domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    alice
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("group.txt").unwrap(),
            group_file,
            Some(ResourceWritePolicy::Group(group_1)),
            b"group-init",
        )
        .unwrap();
    alice
        .create_mounted_file_with_policy(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            root_ref,
            EntryName::new("grant.txt").unwrap(),
            grant_file,
            Some(ResourceWritePolicy::AuthorOnly),
            b"grant-init",
        )
        .unwrap();

    let (bob_tip_g, carol_tip_a) = poll_until(
        "group membership and both files sync to peers",
        Duration::from_secs(12),
        || {
            let groups = bob.domain_groups(domain).ok()?;
            if !groups
                .get(&group_1)
                .is_some_and(|m| m.contains(&bob_subj.user))
            {
                return None;
            }
            let bt = bob.list_file_tips(group_file).ok()?.first().copied()?;
            let ct = carol.list_file_tips(grant_file).ok()?.first().copied()?;
            bob.read_file(group_file).ok()?;
            carol.read_file(grant_file).ok()?;
            Some((bt, ct))
        },
    )
    .await;

    // Bob edits group_file via GROUP_1 membership.
    let bob_v2 = bob
        .save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            group_file,
            bob_tip_g,
            b"bob-in-group",
        )
        .unwrap();

    // Carol cannot edit grant_file without an off-chain WriteResource grant.
    assert!(
        carol
            .save_file(
                FileImportId::from_bytes(rand_32(&mut entropy)),
                grant_file,
                carol_tip_a,
                b"unauthorized",
            )
            .is_err()
    );

    // Alice issues off-chain WriteResource grant to Carol; Carol imports and saves.
    let grant_id = InvitationId::from_bytes(rand_32(&mut entropy));
    let write_grant = alice
        .issue_write_resource_grant(
            domain,
            grant_file.resource,
            carol_subj.user,
            grant_id,
            PROTO_PROFILE,
            None,
        )
        .unwrap();
    let imported = carol.import_write_resource_grant(write_grant).unwrap();
    assert_eq!(imported.grant_id, grant_id);
    assert_eq!(
        carol.list_write_resource_grants(domain, 0).unwrap().len(),
        1
    );

    let carol_v2 = carol
        .save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            grant_file,
            carol_tip_a,
            b"carol-delegated-write",
        )
        .unwrap();

    poll_until("alice receives peer edits", Duration::from_secs(12), || {
        let g = alice.read_file(group_file).ok()?;
        let a = alice.read_file(grant_file).ok()?;
        (g.bytes == b"bob-in-group" && a.bytes == b"carol-delegated-write").then_some(())
    })
    .await;

    let phase_before = alice.domain_summary(domain).unwrap().phase;

    // Revoke Bob's group membership and Carol's delegated write grant WITHOUT rotating phase.
    alice
        .set_domain_group_member(
            OperationId::from_bytes(rand_32(&mut entropy)),
            domain,
            group_1,
            bob_subj.user,
            false,
        )
        .unwrap();
    alice
        .revoke_write_resource_grant(
            OperationId::from_bytes(rand_32(&mut entropy)),
            domain,
            grant_id,
        )
        .unwrap();

    poll_until(
        "group and grant revocations converge without phase bump",
        Duration::from_secs(12),
        || {
            let bg = bob.domain_groups(domain).ok()?;
            let cr = carol.domain_revoked_write_grants(domain).ok()?;
            (!bg.get(&group_1).is_some_and(|m| m.contains(&bob_subj.user))
                && cr.contains(&grant_id))
            .then_some(())
        },
    )
    .await;

    assert_eq!(alice.domain_summary(domain).unwrap().phase, phase_before);

    // Subsequent edits by Bob on group_file and Carol on grant_file fail.
    assert!(
        bob.save_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            group_file,
            bob_v2.version,
            b"bob-after-removal",
        )
        .is_err()
    );
    assert!(
        carol
            .save_file(
                FileImportId::from_bytes(rand_32(&mut entropy)),
                grant_file,
                carol_v2.version,
                b"carol-after-revoke",
            )
            .is_err()
    );

    carol.shutdown().await;
    bob.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_read_pull_rejects_forged_fact_before_following_unverified_parents() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use peer_transport::{TransportConnection, TransportProtocol};
    use protocol_types::cipher::{CipherProfile, ObjectNonce};
    use protocol_types::fact::{
        EncryptedFactMetadataV1, FactCipherHeaderV1, FactContextV1, SignedFactEnvelopeV1,
    };
    use protocol_types::replication::PublicReadRequest;
    use protocol_types::{CanonicalSet, DeviceRef, Ed25519Signature, FactId, ResourceKind};
    use replica_kernel::replication::PublicReadResponse;

    let mut entropy = OsEntropy::open().unwrap();
    let pub_dir = ScratchDir::new("rogue-pub-origin");
    let reader_dir = ScratchDir::new("rogue-pub-reader");

    let (pub_subj, publisher, _) = spawn_node(&pub_dir).await;
    let (_read_subj, reader, _) = spawn_node(&reader_dir).await;

    let pub_space_id = SpaceId::from_bytes(rand_32(&mut entropy));
    let pub_space = publisher
        .create_space_with_visibility(
            OperationId::from_bytes(rand_32(&mut entropy)),
            pub_space_id,
            EntryName::new("Public Target").unwrap(),
            DomainVisibility::PublicRead,
        )
        .unwrap();
    let pub_domain = pub_space.default_domain;
    let pub_file = ResourceRef {
        domain: pub_domain,
        resource: ResourceId::from_bytes(rand_32(&mut entropy)),
    };
    publisher
        .create_mounted_file(
            FileImportId::from_bytes(rand_32(&mut entropy)),
            OperationId::from_bytes(rand_32(&mut entropy)),
            pub_space.space.root_ref(),
            EntryName::new("doc.txt").unwrap(),
            pub_file,
            b"authentic content",
        )
        .unwrap();

    let (pub_head_ctrl, pub_user_head) = publisher
        .with_host(|h, _| {
            let k = h.host().session()?.kernel()?;
            let head = k.authority(pub_domain)?.qualified_control()?;
            let uhead = *k
                .identity(pub_subj.user)?
                .heads()
                .as_slice()
                .first()
                .unwrap();
            Ok((head, uhead))
        })
        .unwrap();

    // Construct a 16-deep chain of FORGED facts (bogus signature & ciphertext)
    // linked through unverified `header.context.parents`.
    const CHAIN_LEN: usize = 16;
    let mut forged_map: BTreeMap<FactId, SignedFactEnvelopeV1> = BTreeMap::new();
    let mut next_parent: Option<FactId> = None;
    let mut tip_id = None;
    for i in (0..CHAIN_LEN).rev() {
        let parents = match next_parent {
            Some(p) => CanonicalSet::new(vec![p]),
            None => CanonicalSet::new(Vec::new()),
        };
        let env = SignedFactEnvelopeV1 {
            encrypted: EncryptedFactMetadataV1 {
                header: FactCipherHeaderV1 {
                    context: FactContextV1 {
                        domain: pub_domain,
                        resource: pub_file.resource,
                        profile: PROTO_PROFILE,
                        author: DeviceRef {
                            subject: pub_subj,
                            control: pub_user_head,
                        },
                        policy: pub_head_ctrl,
                        parents,
                        kind: ResourceKind::File,
                    },
                    cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
                    plaintext_length: 16,
                    nonce: ObjectNonce::from_bytes([u8::try_from(i).unwrap(); 24]),
                },
                ciphertext: vec![0xaa; 32],
            },
            signature: Ed25519Signature::from_bytes([0x55; 64]),
        };
        let id = env.id();
        forged_map.insert(id, env);
        next_parent = Some(id);
        if i == 0 {
            tip_id = Some(id);
        }
    }
    let forged_tip = tip_id.unwrap();

    let (rogue_ep, _) = bind_loopback().await;
    let rogue_addr = rogue_ep.addr();
    let mut anchor = publisher.public_read_anchor(pub_domain).unwrap();
    anchor.publisher = rogue_ep.id();

    let forged_fetches = Arc::new(AtomicUsize::new(0));
    let forged_fetches_srv = Arc::clone(&forged_fetches);
    let publisher_addr = publisher.endpoint_addr();

    let srv_task = tokio::spawn(async move {
        let Some(incoming) = rogue_ep.accept_incoming().await else {
            return;
        };
        let Ok(net) = incoming.finish_net().await else {
            return;
        };
        let Ok((transport, watcher)) = TransportConnection::from_net(net) else {
            return;
        };
        let _watch = tokio::spawn(watcher);
        if transport.protocol() != TransportProtocol::PublicRead {
            return;
        }
        let Ok(mut server) = transport.accept_public_read() else {
            return;
        };
        let (upstream_transport, upstream_watcher) =
            rogue_ep.connect_public_read(publisher_addr).await.unwrap();
        let _up_watch = tokio::spawn(upstream_watcher);
        let mut upstream = upstream_transport
            .into_public_read_client(16 * 1024 * 1024)
            .unwrap();

        while let Ok(Some(req)) = server.receive().await {
            let resp = match &req {
                PublicReadRequest::ResourceInventory { target, .. } if *target == pub_file => {
                    PublicReadResponse::ResourceInventory(CanonicalSet::new(vec![forged_tip]))
                }
                PublicReadRequest::ResourceFact { target, fact } if *target == pub_file => {
                    forged_fetches_srv.fetch_add(1, AtomicOrdering::SeqCst);
                    if let Some(env) = forged_map.get(fact) {
                        PublicReadResponse::ResourceFact(Box::new(env.clone()))
                    } else {
                        PublicReadResponse::Unavailable
                    }
                }
                _ => upstream.exchange(&req).await.unwrap(),
            };
            if server.respond(&resp).await.is_err() {
                break;
            }
        }
        let _ = upstream.finish();
        server.close();
    });

    let pull_res = reader.pull_public_read_domain(rogue_addr, anchor).await;
    assert!(pull_res.is_err(), "forged public-read chain must fail");
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;

    let fetched = forged_fetches.load(AtomicOrdering::SeqCst);
    assert_eq!(
        fetched, 1,
        "reader followed unverified context.parents on forged facts: fetched {fetched} forged facts instead of rejecting on the 1st"
    );

    reader.shutdown().await;
    publisher.shutdown().await;
}
