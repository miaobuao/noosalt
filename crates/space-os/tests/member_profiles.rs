#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, GrantableRole, LocalNode, UserControlOp, UserControlRecordV1,
    UserIdentity,
};
use peer_fabric::{
    AccessDomainId, DomainGenesisSpec, FabricFacade, FabricNode, PeerCaps, ProtocolFlags, SpaceId,
    StorageClass,
};
use space_os::runtime_services::error::ClientErrorCode;
use space_os::runtime_services::media::{ContentDigest, SafeImageBounds, sanitize_raster};
use space_os::runtime_services::member_profiles::{
    SPACE_MEMBER_AVATARS_DIR, backfill_default_profile_for_space, get_self_profile_info,
    list_resolved_space_members, list_resolved_space_members_with_scope, member_avatar_vfs_path,
    read_default_display_name, read_space_member_profiles, read_verified_self_avatar,
    set_member_alias, set_self_profile_and_propagate, set_space_member_profile,
};
use space_os::runtime_services::model::{ProfileAvatarUpdate, ProfileTextUpdate};
use space_os::vfs::{SpaceVfsBackend, ensure_domain_five_partitions, ensure_etc_members_layout};
use space_os::{SpaceName, SpaceOs};
use space_vfs::{VfsBackend, VfsNodeKind, VfsPath, VfsWritePolicy};

struct NodeHarness {
    user: UserIdentity,
    endpoint: EndpointId,
    local: Arc<LocalNode>,
    fabric: Arc<dyn FabricFacade>,
    fabric_concrete: Arc<FabricNode>,
    os: Arc<SpaceOs>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn boot_node(
    hub: &InMemoryNetHub,
    user_seed: u8,
    dev_seed: u8,
    endpoint_tag: u8,
    env: Arc<DeterministicEnv>,
) -> NodeHarness {
    let user = UserIdentity::from_seed([user_seed; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [dev_seed; 32]);
    let endpoint = EndpointId::from_bytes([endpoint_tag; 32]);
    let net = hub.register_endpoint(endpoint);
    let key = Arc::new(InMemoryKey::from_seed([endpoint_tag.wrapping_add(100); 32]));
    let store = InMemoryRawStore::default();
    let local = LocalNode::boot_from_store(
        device.clone(),
        net,
        Arc::new(store),
        key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local node");

    let uc = UserControlRecordV1::sign(
        &user,
        0,
        UserControlOp::AuthorizeDevice {
            device: device.device_id(),
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth own device");

    let fabric_concrete = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fabric_concrete.spawn_handlers();
    let fabric: Arc<dyn FabricFacade> = Arc::clone(&fabric_concrete) as Arc<dyn FabricFacade>;
    let os = SpaceOs::new(Arc::clone(&fabric));

    let personal = SpaceId::personal(user.user_id());
    fabric
        .create_domain(DomainGenesisSpec {
            domain: personal.default_domain(),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create personal domain");
    ensure_domain_five_partitions(
        &fabric,
        personal.default_domain(),
        Some(SpaceName::parse("Personal").expect("name")),
        user.user_id(),
        None,
    )
    .await
    .expect("init personal partitions");

    NodeHarness {
        user,
        endpoint,
        local,
        fabric,
        fabric_concrete,
        os,
        _tasks: tasks,
    }
}

async fn exchange_user_controls(nodes: &[&NodeHarness]) {
    for src in nodes {
        let recs = src.local.all_user_controls().expect("user controls");
        for dst in nodes {
            for r in &recs {
                dst.local
                    .apply_user_control(r.clone())
                    .await
                    .expect("apply uc");
            }
        }
    }
}

async fn share_domain_to_peers(
    owner: &NodeHarness,
    peers: &[&NodeHarness],
    domain: AccessDomainId,
) {
    let dom_state = owner
        .local
        .domain_state(domain)
        .expect("dom state")
        .expect("dom exists");
    let mut secrets = Vec::new();
    for dc in dom_state.control_records_topo() {
        let cid = dc.control_id();
        if let Some(sec) = owner.local.domain_phase_secret(domain, cid).expect("sec") {
            secrets.push((cid, sec));
        }
    }
    for peer in peers {
        for dc in dom_state.control_records_topo() {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply dc");
        }
        for (cid, sec) in &secrets {
            peer.local
                .register_phase_secret(domain, *cid, sec.clone())
                .await
                .expect("reg sec");
        }
        peer.fabric_concrete.add_peer(owner.endpoint);
        owner.fabric_concrete.add_peer(peer.endpoint);
        peer.fabric_concrete
            .join_domain_topic(domain)
            .await
            .expect("join topic");
        peer.fabric_concrete
            .sync_with_peer(owner.endpoint, domain)
            .await
            .expect("peer sync owner");
    }
}

async fn boot_second_device(
    hub: &InMemoryNetHub,
    primary: &NodeHarness,
    dev_seed: u8,
    endpoint_tag: u8,
    env: Arc<DeterministicEnv>,
) -> NodeHarness {
    let device = DeviceIdentity::from_seed(primary.user.user_id(), [dev_seed; 32]);
    let endpoint = EndpointId::from_bytes([endpoint_tag; 32]);
    let net = hub.register_endpoint(endpoint);
    let key = Arc::new(InMemoryKey::from_seed([endpoint_tag.wrapping_add(100); 32]));
    let store = InMemoryRawStore::default();
    let local = LocalNode::boot_from_store(
        device.clone(),
        net,
        Arc::new(store),
        key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot second local node");

    let next_seq = primary
        .local
        .all_user_controls()
        .expect("existing ucs")
        .len() as u64;
    let uc = UserControlRecordV1::sign(
        &primary.user,
        next_seq,
        UserControlOp::AuthorizeDevice {
            device: device.device_id(),
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    primary
        .local
        .apply_user_control(uc)
        .await
        .expect("auth second device on primary");
    for rec in primary.local.all_user_controls().expect("all ucs") {
        local
            .apply_user_control(rec)
            .await
            .expect("apply uc to second device");
    }

    let fabric_concrete = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot second fabric");
    let tasks = fabric_concrete.spawn_handlers();
    let fabric: Arc<dyn FabricFacade> = Arc::clone(&fabric_concrete) as Arc<dyn FabricFacade>;
    let os = SpaceOs::new(Arc::clone(&fabric));

    let second = NodeHarness {
        user: primary.user.clone(),
        endpoint,
        local,
        fabric,
        fabric_concrete,
        os,
        _tasks: tasks,
    };

    let personal_domain = SpaceId::personal(primary.user.user_id()).default_domain();
    share_domain_to_peers(primary, &[&second], personal_domain).await;
    second
}

fn png_chunk(ty: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0u8; 4]);
    out
}

fn build_test_png(width: u32, height: u32, tag: u8) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    // Include a privacy metadata tEXt chunk to verify sanitizer strips it cleanly.
    out.extend_from_slice(&png_chunk(b"tEXt", b"Comment\0private-gps"));
    out.extend_from_slice(&png_chunk(
        b"IDAT",
        &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, tag],
    ));
    out.extend_from_slice(&png_chunk(b"IEND", &[]));
    out
}

async fn list_author_avatar_files(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    author_hex: &str,
) -> Vec<String> {
    let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), space);
    let prefix = format!("{author_hex}-");
    let entries = backend
        .readdir(&VfsPath::parse(SPACE_MEMBER_AVATARS_DIR).expect("avatars path"))
        .await
        .expect("readdir avatars");
    let mut names: Vec<String> = entries
        .into_iter()
        .filter(|e| e.kind == VfsNodeKind::File && e.name.as_str().starts_with(&prefix))
        .map(|e| e.name.into_string())
        .collect();
    names.sort();
    names
}

async fn assert_avatar_blob_present_and_verified(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    author_hex: &str,
    expected_digest_str: &str,
) {
    let digest = ContentDigest::parse(expected_digest_str).expect("valid digest");
    let path = member_avatar_vfs_path(author_hex, digest).expect("avatar vfs path");
    let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), space);
    let st = backend.stat(&path).await.expect("avatar blob must exist");
    assert_eq!(st.kind, VfsNodeKind::File);
    assert_eq!(st.creator_user_hex.as_deref(), Some(author_hex));
    let bytes = backend.read(&path).await.expect("read avatar blob");
    assert_eq!(ContentDigest::blake3_hash(&bytes), digest);
    assert!(
        !bytes.windows(11).any(|w| w == b"private-gps"),
        "sanitized avatar blob must not retain stripped tEXt metadata"
    );
}

#[tokio::test]
async fn member_profiles_sync_override_alias_and_viewer_readonly_enforcement() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_700_000_000_000));

    let alice = boot_node(&hub, 1, 11, 101, Arc::clone(&env)).await;
    let bob = boot_node(&hub, 2, 22, 102, Arc::clone(&env)).await;
    let charlie = boot_node(&hub, 3, 33, 103, Arc::clone(&env)).await;

    let alice_hex = hex::encode(alice.user.user_id().as_bytes());
    let bob_hex = hex::encode(bob.user.user_id().as_bytes());
    let charlie_hex = hex::encode(charlie.user.user_id().as_bytes());

    exchange_user_controls(&[&alice, &bob, &charlie]).await;

    // Alice creates a collaborative Space with Bob (Editor) and Charlie (Viewer)
    let space = SpaceId::from_bytes([0x44; 32]);
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Editor);
    members.insert(charlie.user.user_id(), GrantableRole::Viewer);
    alice
        .os
        .create_space(
            space.default_domain(),
            "Team",
            "/space",
            members,
            [0x55; 32],
        )
        .await
        .expect("create space");

    // Set default profiles in Personal Space before syncing
    set_self_profile_and_propagate(
        &alice.fabric,
        ProfileTextUpdate::Set("Alice".into()),
        ProfileAvatarUpdate::Keep,
        1_000,
    )
    .await
    .expect("alice self profile");
    set_self_profile_and_propagate(
        &bob.fabric,
        ProfileTextUpdate::Set("Bob".into()),
        ProfileAvatarUpdate::Keep,
        1_000,
    )
    .await
    .expect("bob self profile");
    assert_eq!(
        read_default_display_name(&alice.fabric)
            .await
            .expect("read alice self")
            .as_deref(),
        Some("Alice")
    );

    // Sync domain state to Bob & Charlie
    bob.fabric_concrete
        .sync_with_peer(alice.endpoint, space.default_domain())
        .await
        .expect("sync bob<-alice");
    charlie
        .fabric_concrete
        .sync_with_peer(alice.endpoint, space.default_domain())
        .await
        .expect("sync charlie<-alice");

    // Bob lists members -> auto-publishes his default profile "Bob" into Space /etc/members/profiles
    let bob_view = list_resolved_space_members(&bob.fabric, space, 2_000)
        .await
        .expect("bob list members");
    assert_eq!(
        bob_view
            .iter()
            .find(|m| m.user_hex == alice_hex)
            .and_then(|m| m.display_name.as_deref()),
        Some("Alice")
    );
    assert_eq!(
        bob_view
            .iter()
            .find(|m| m.user_hex == bob_hex)
            .and_then(|m| m.display_name.as_deref()),
        Some("Bob")
    );

    // Bob overrides his Space-specific nickname
    let bob_space_prof = set_space_member_profile(
        &bob.fabric,
        space,
        ProfileTextUpdate::Set("Bob Ops".into()),
        ProfileAvatarUpdate::Keep,
        3_000,
    )
    .await
    .expect("bob space override");
    assert_eq!(bob_space_prof.default_display_name.as_deref(), Some("Bob"));
    assert_eq!(
        bob_space_prof.space_display_name.as_deref(),
        Some("Bob Ops")
    );
    assert!(bob_space_prof.has_space_name_override);
    assert!(!bob_space_prof.has_space_avatar_override);

    // Changing Bob's default profile must NOT clobber his Space-specific override
    set_self_profile_and_propagate(
        &bob.fabric,
        ProfileTextUpdate::Set("Robert".into()),
        ProfileAvatarUpdate::Keep,
        4_000,
    )
    .await
    .expect("bob update default");
    let bob_prof_after = get_self_profile_info(&bob.fabric, Some(space))
        .await
        .expect("bob self profile info");
    assert_eq!(
        bob_prof_after.default_display_name.as_deref(),
        Some("Robert")
    );
    assert_eq!(
        bob_prof_after.space_display_name.as_deref(),
        Some("Bob Ops")
    );
    assert!(bob_prof_after.has_space_name_override);

    // Sync Bob -> Alice; Alice sees Bob's Space override "Bob Ops"
    alice
        .fabric_concrete
        .sync_with_peer(bob.endpoint, space.default_domain())
        .await
        .expect("sync alice<-bob");
    let alice_view = list_resolved_space_members(&alice.fabric, space, 5_000)
        .await
        .expect("alice list members");
    let bob_entry = alice_view
        .iter()
        .find(|m| m.user_hex == bob_hex)
        .expect("bob present");
    assert_eq!(bob_entry.display_name.as_deref(), Some("Bob Ops"));
    assert_eq!(bob_entry.profile_name.as_deref(), Some("Bob Ops"));
    assert_eq!(bob_entry.local_alias, None);
    assert!(bob_entry.has_space_name_override);
    assert!(!bob_entry.has_space_avatar_override);

    // Alice sets a private local alias for Bob -> takes precedence over Bob's Space profile
    set_member_alias(&alice.fabric, &bob_hex, Some("Bobby Remark"), 6_000)
        .await
        .expect("alice set alias");
    let alice_view_alias = list_resolved_space_members(&alice.fabric, space, 6_100)
        .await
        .expect("alice list with alias");
    let bob_aliased = alice_view_alias
        .iter()
        .find(|m| m.user_hex == bob_hex)
        .expect("bob present");
    assert_eq!(bob_aliased.display_name.as_deref(), Some("Bobby Remark"));
    assert_eq!(bob_aliased.profile_name.as_deref(), Some("Bob Ops"));
    assert_eq!(bob_aliased.local_alias.as_deref(), Some("Bobby Remark"));

    // Space-scoped apps (include_private_aliases = false) must NOT see private local aliases
    let space_scoped_view =
        list_resolved_space_members_with_scope(&alice.fabric, space, 6_150, false, false)
            .await
            .expect("space-scoped list");
    let bob_space_scoped = space_scoped_view
        .iter()
        .find(|m| m.user_hex == bob_hex)
        .expect("bob present");
    assert_eq!(bob_space_scoped.display_name.as_deref(), Some("Bob Ops"));
    assert_eq!(bob_space_scoped.local_alias, None);

    // Setting self-alias is rejected
    let self_alias_err = set_member_alias(&alice.fabric, &alice_hex, Some("Self"), 6_200)
        .await
        .expect_err("self alias rejected");
    assert_eq!(self_alias_err.code, ClientErrorCode::InvalidInput);

    // Bob resets his Space override -> reverts to his default "Robert"
    let bob_reset = set_space_member_profile(
        &bob.fabric,
        space,
        ProfileTextUpdate::Clear,
        ProfileAvatarUpdate::Keep,
        7_000,
    )
    .await
    .expect("bob reset space override");
    assert_eq!(bob_reset.space_display_name.as_deref(), Some("Robert"));
    assert!(!bob_reset.has_space_name_override);

    // Charlie (Viewer) MUST NOT be allowed to write a Space profile (strict read-only invariant)
    let viewer_err = set_space_member_profile(
        &charlie.fabric,
        space,
        ProfileTextUpdate::Set("Charlie".into()),
        ProfileAvatarUpdate::Keep,
        8_000,
    )
    .await
    .expect_err("viewer must be denied space profile write");
    assert_eq!(viewer_err.code, ClientErrorCode::PermissionDenied);

    // Charlie (Viewer) CAN still set a private local alias for Alice in Charlie's own Personal Space
    set_member_alias(&charlie.fabric, &alice_hex, Some("Boss Alice"), 8_100)
        .await
        .expect("viewer can set local alias");
    let charlie_view = list_resolved_space_members(&charlie.fabric, space, 8_200)
        .await
        .expect("charlie list members");
    assert_eq!(
        charlie_view
            .iter()
            .find(|m| m.user_hex == alice_hex)
            .and_then(|m| m.display_name.as_deref()),
        Some("Boss Alice")
    );
    assert_eq!(
        charlie_view
            .iter()
            .find(|m| m.user_hex == charlie_hex)
            .and_then(|m| m.display_name.as_deref()),
        None
    );
}

#[tokio::test]
async fn dual_device_concurrent_avatar_upload_zero_tear_and_wall_clock_independent_convergence() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(43, 1_700_000_000_000));

    let alice1 = boot_node(&hub, 10, 110, 111, Arc::clone(&env)).await;
    let alice2 = boot_second_device(&hub, &alice1, 112, 112, Arc::clone(&env)).await;
    let bob = boot_node(&hub, 20, 120, 121, Arc::clone(&env)).await;
    let charlie = boot_node(&hub, 30, 130, 131, Arc::clone(&env)).await;

    let alice_hex = hex::encode(alice1.user.user_id().as_bytes());
    let bob_hex = hex::encode(bob.user.user_id().as_bytes());

    exchange_user_controls(&[&alice1, &alice2, &bob, &charlie]).await;

    let space = SpaceId::from_bytes([0x66; 32]);
    let domain = space.default_domain();
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Editor);
    members.insert(charlie.user.user_id(), GrantableRole::Viewer);
    alice1
        .os
        .create_space(domain, "Dual Device Space", "/space", members, [0x67; 32])
        .await
        .expect("create space");

    share_domain_to_peers(&alice1, &[&alice2, &bob, &charlie], domain).await;
    alice2.fabric_concrete.add_peer(bob.endpoint);
    bob.fabric_concrete.add_peer(alice2.endpoint);
    alice2.fabric_concrete.add_peer(charlie.endpoint);
    charlie.fabric_concrete.add_peer(alice2.endpoint);

    // Bob uploads his own avatar so we also confirm Alice's orphan sweeps never touch Bob's file.
    let bob_png = build_test_png(48, 48, 0x77);
    let bob_prof = set_space_member_profile(
        &bob.fabric,
        space,
        ProfileTextUpdate::Set("Bob".into()),
        ProfileAvatarUpdate::SetBytes(bob_png),
        500,
    )
    .await
    .expect("bob avatar");
    let bob_avatar_digest = bob_prof
        .space_avatar
        .as_ref()
        .expect("bob avatar info")
        .digest
        .clone();
    for node in [&alice1, &alice2, &charlie] {
        node.fabric_concrete
            .sync_with_peer(bob.endpoint, domain)
            .await
            .expect("sync bob avatar");
    }

    // Partition Alice Device 1 and Alice Device 2 so both perform concurrent first-writes.
    hub.set_partition(alice1.endpoint, alice2.endpoint, true);
    hub.set_partition(alice1.endpoint, bob.endpoint, true);
    hub.set_partition(alice2.endpoint, bob.endpoint, true);
    hub.set_partition(alice1.endpoint, charlie.endpoint, true);
    hub.set_partition(alice2.endpoint, charlie.endpoint, true);

    let avatar_a = build_test_png(64, 64, 0x11);
    let avatar_b = build_test_png(96, 96, 0x22);
    let expected_a = sanitize_raster(&avatar_a, SafeImageBounds::AVATAR_DEFAULT).expect("san a");
    let expected_b = sanitize_raster(&avatar_b, SafeImageBounds::AVATAR_DEFAULT).expect("san b");
    assert_ne!(expected_a.digest, expected_b.digest);

    // Device 1 has a wildly skewed future clock; Device 2 has a normal clock.
    let prof_d1 = set_space_member_profile(
        &alice1.fabric,
        space,
        ProfileTextUpdate::Set("Alice FastClock".into()),
        ProfileAvatarUpdate::SetBytes(avatar_a),
        9_999_999_999_999,
    )
    .await
    .expect("device1 concurrent upload");
    let prof_d2 = set_space_member_profile(
        &alice2.fabric,
        space,
        ProfileTextUpdate::Set("Alice SlowClock".into()),
        ProfileAvatarUpdate::SetBytes(avatar_b),
        1_000,
    )
    .await
    .expect("device2 concurrent upload");

    // Zero tear on each device immediately after commit: avatar blob exists & matches digest.
    let d1_digest = prof_d1
        .space_avatar
        .as_ref()
        .expect("d1 avatar")
        .digest
        .clone();
    let d2_digest = prof_d2
        .space_avatar
        .as_ref()
        .expect("d2 avatar")
        .digest
        .clone();
    assert_eq!(d1_digest, expected_a.digest.to_canonical_string());
    assert_eq!(d2_digest, expected_b.digest.to_canonical_string());
    assert_avatar_blob_present_and_verified(&alice1.fabric, space, &alice_hex, &d1_digest).await;
    assert_avatar_blob_present_and_verified(&alice2.fabric, space, &alice_hex, &d2_digest).await;

    // Heal partition and deliver updates in OPPOSITE arrival orders:
    // Bob receives Device 1 -> Device 2; Charlie receives Device 2 -> Device 1.
    hub.set_partition(alice1.endpoint, alice2.endpoint, false);
    hub.set_partition(alice1.endpoint, bob.endpoint, false);
    hub.set_partition(alice2.endpoint, bob.endpoint, false);
    hub.set_partition(alice1.endpoint, charlie.endpoint, false);
    hub.set_partition(alice2.endpoint, charlie.endpoint, false);

    bob.fabric_concrete
        .sync_with_peer(alice1.endpoint, domain)
        .await
        .expect("bob<-a1");
    bob.fabric_concrete
        .sync_with_peer(alice2.endpoint, domain)
        .await
        .expect("bob<-a2");

    charlie
        .fabric_concrete
        .sync_with_peer(alice2.endpoint, domain)
        .await
        .expect("charlie<-a2");
    charlie
        .fabric_concrete
        .sync_with_peer(alice1.endpoint, domain)
        .await
        .expect("charlie<-a1");

    alice1
        .fabric_concrete
        .sync_with_peer(alice2.endpoint, domain)
        .await
        .expect("a1<-a2");
    alice2
        .fabric_concrete
        .sync_with_peer(alice1.endpoint, domain)
        .await
        .expect("a2<-a1");

    // All 4 replicas converge identically independent of arrival order, with zero tear!
    let mut converged = Vec::new();
    for node in [&alice1, &alice2, &bob, &charlie] {
        let profiles = read_space_member_profiles(&node.fabric, domain)
            .await
            .expect("read profiles");
        let resolved = profiles.get(&alice_hex).expect("alice present");
        let av = resolved.entry.avatar.as_ref().expect("winning avatar");
        assert_avatar_blob_present_and_verified(
            &node.fabric,
            space,
            &alice_hex,
            &av.digest.to_canonical_string(),
        )
        .await;
        converged.push((
            resolved.entry.profile_rev,
            resolved.entry.display_name.clone(),
            av.digest,
            resolved.latest_record_hex.clone(),
            resolved.redundant_subkeys.len(),
        ));
    }
    assert_eq!(converged[0], converged[1]);
    assert_eq!(converged[0], converged[2]);
    assert_eq!(converged[0], converged[3]);
    assert_eq!(converged[0].0, 1);
    assert_eq!(
        converged[0].4, 1,
        "concurrent first-writes yield one redundant own subkey pending redaction"
    );

    // Content-addressed filenames prevent concurrent uploads from overwriting each other.
    assert_eq!(
        list_author_avatar_files(&alice1.fabric, space, &alice_hex)
            .await
            .len(),
        2
    );

    // Now Device 1 writes with a maximal skewed future timestamp (u64::MAX - 1) at profile_rev = 2.
    let avatar_fast = build_test_png(80, 80, 0x33);
    set_space_member_profile(
        &alice1.fabric,
        space,
        ProfileTextUpdate::Set("Alice Skewed Future".into()),
        ProfileAvatarUpdate::SetBytes(avatar_fast),
        u64::MAX - 1,
    )
    .await
    .expect("device1 future clock write");
    alice2
        .fabric_concrete
        .sync_with_peer(alice1.endpoint, domain)
        .await
        .expect("a2<-a1 future");

    // Device 2 with a MUCH EARLIER wall-clock timestamp (2_000 << u64::MAX - 1) MUST NOT be locked out!
    let avatar_final = build_test_png(128, 128, 0x44);
    let expected_final =
        sanitize_raster(&avatar_final, SafeImageBounds::AVATAR_DEFAULT).expect("san final");
    let final_prof = set_space_member_profile(
        &alice2.fabric,
        space,
        ProfileTextUpdate::Set("Alice Normal Clock".into()),
        ProfileAvatarUpdate::SetBytes(avatar_final),
        2_000,
    )
    .await
    .expect("device2 subsequent edit must succeed");
    assert_eq!(
        final_prof.space_display_name.as_deref(),
        Some("Alice Normal Clock")
    );
    assert_eq!(
        final_prof.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(expected_final.digest.to_canonical_string().as_str())
    );

    // Sync everywhere and verify logical profile_rev = 3 wins, redundant subkeys are redacted,
    // all stale/losing Alice avatar blobs were lazily swept, and Bob's avatar is untouched.
    for node in [&alice1, &bob, &charlie] {
        node.fabric_concrete
            .sync_with_peer(alice2.endpoint, domain)
            .await
            .expect("sync final");
        let profiles = read_space_member_profiles(&node.fabric, domain)
            .await
            .expect("read final profiles");
        let resolved = profiles.get(&alice_hex).expect("alice final");
        assert_eq!(resolved.entry.profile_rev, 3);
        assert_eq!(
            resolved.entry.display_name.as_deref(),
            Some("Alice Normal Clock")
        );
        assert_eq!(
            resolved.entry.avatar.as_ref().map(|a| a.digest),
            Some(expected_final.digest)
        );
        assert!(resolved.redundant_subkeys.is_empty());
        assert_avatar_blob_present_and_verified(
            &node.fabric,
            space,
            &alice_hex,
            &expected_final.digest.to_canonical_string(),
        )
        .await;
        assert_eq!(
            list_author_avatar_files(&node.fabric, space, &alice_hex).await,
            vec![
                final_prof
                    .space_avatar
                    .as_ref()
                    .expect("final avatar")
                    .file_name
                    .clone()
            ],
            "orphan blob lazy sweep must remove all superseded and losing concurrent Alice blobs"
        );
        assert_avatar_blob_present_and_verified(&node.fabric, space, &bob_hex, &bob_avatar_digest)
            .await;
    }
}

#[tokio::test]
async fn independent_space_name_and_avatar_overrides_propagation_reset_and_orphan_sweep() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(44, 1_700_000_000_000));

    let alice = boot_node(&hub, 40, 140, 141, Arc::clone(&env)).await;
    let bob = boot_node(&hub, 41, 141, 142, Arc::clone(&env)).await;
    let alice_hex = hex::encode(alice.user.user_id().as_bytes());
    let bob_hex = hex::encode(bob.user.user_id().as_bytes());
    exchange_user_controls(&[&alice, &bob]).await;

    let space = SpaceId::from_bytes([0x77; 32]);
    let domain = space.default_domain();
    let personal = SpaceId::personal(alice.user.user_id());
    alice
        .os
        .create_space(
            domain,
            "Override Space",
            "/space",
            BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
            [0x78; 32],
        )
        .await
        .expect("create space");
    share_domain_to_peers(&alice, &[&bob], domain).await;

    // Bob sets his own avatar in the Space so we can prove Alice's sweeps never affect him.
    let bob_av = set_space_member_profile(
        &bob.fabric,
        space,
        ProfileTextUpdate::Set("Bob".into()),
        ProfileAvatarUpdate::SetBytes(build_test_png(32, 32, 0x99)),
        900,
    )
    .await
    .expect("bob avatar");
    let bob_digest = bob_av.space_avatar.expect("bob avatar").digest;
    alice
        .fabric_concrete
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice<-bob");

    // 1. Set Personal Space default name + avatar -> propagates to Space.
    let av_def1 = build_test_png(64, 64, 0x01);
    let san_def1 = sanitize_raster(&av_def1, SafeImageBounds::AVATAR_DEFAULT).expect("san1");
    set_self_profile_and_propagate(
        &alice.fabric,
        ProfileTextUpdate::Set("Alice Default".into()),
        ProfileAvatarUpdate::SetBytes(av_def1),
        1_000,
    )
    .await
    .expect("set default 1");

    let self_av = read_verified_self_avatar(&alice.fabric)
        .await
        .expect("read verified self avatar")
        .expect("self avatar present");
    assert_eq!(self_av.digest, san_def1.digest);
    assert_eq!(
        self_av.creator_user_hex.as_deref(),
        Some(alice_hex.as_str())
    );

    let info1 = get_self_profile_info(&alice.fabric, Some(space))
        .await
        .expect("info1");
    assert_eq!(info1.default_display_name.as_deref(), Some("Alice Default"));
    assert_eq!(info1.space_display_name.as_deref(), Some("Alice Default"));
    assert_eq!(
        info1.default_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_def1.digest.to_canonical_string().as_str())
    );
    assert_eq!(
        info1.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_def1.digest.to_canonical_string().as_str())
    );
    assert!(!info1.has_space_name_override);
    assert!(!info1.has_space_avatar_override);
    assert_avatar_blob_present_and_verified(
        &alice.fabric,
        space,
        &alice_hex,
        &san_def1.digest.to_canonical_string(),
    )
    .await;

    // 2. Override ONLY Space name (`custom_name_for_space = true`, `custom_avatar_for_space = false`).
    let info2 = set_space_member_profile(
        &alice.fabric,
        space,
        ProfileTextUpdate::Set("Alice SpaceNick".into()),
        ProfileAvatarUpdate::Keep,
        2_000,
    )
    .await
    .expect("override name only");
    assert!(info2.has_space_name_override);
    assert!(!info2.has_space_avatar_override);
    assert_eq!(info2.space_display_name.as_deref(), Some("Alice SpaceNick"));
    assert_eq!(
        info2.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_def1.digest.to_canonical_string().as_str())
    );

    // 3. Update Personal Space default name + avatar -> Space name stays custom, Space avatar propagates!
    let av_def2 = build_test_png(64, 64, 0x02);
    let san_def2 = sanitize_raster(&av_def2, SafeImageBounds::AVATAR_DEFAULT).expect("san2");
    set_self_profile_and_propagate(
        &alice.fabric,
        ProfileTextUpdate::Set("Alice Default V2".into()),
        ProfileAvatarUpdate::SetBytes(av_def2),
        3_000,
    )
    .await
    .expect("update default 2");

    let info3 = get_self_profile_info(&alice.fabric, Some(space))
        .await
        .expect("info3");
    assert_eq!(
        info3.default_display_name.as_deref(),
        Some("Alice Default V2")
    );
    assert_eq!(info3.space_display_name.as_deref(), Some("Alice SpaceNick"));
    assert!(info3.has_space_name_override);
    assert!(!info3.has_space_avatar_override);
    assert_eq!(
        info3.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_def2.digest.to_canonical_string().as_str())
    );
    // Superseded av_def1 must be removed in BOTH Personal Space and collaborative Space!
    assert_eq!(
        list_author_avatar_files(&alice.fabric, personal, &alice_hex)
            .await
            .len(),
        1
    );
    assert_eq!(
        list_author_avatar_files(&alice.fabric, space, &alice_hex)
            .await
            .len(),
        1
    );

    // 4. Override ONLY Space avatar (`custom_name_for_space = true`, `custom_avatar_for_space = true`).
    let av_custom = build_test_png(96, 96, 0x03);
    let san_custom = sanitize_raster(&av_custom, SafeImageBounds::AVATAR_DEFAULT).expect("san3");
    let info4 = set_space_member_profile(
        &alice.fabric,
        space,
        ProfileTextUpdate::Keep,
        ProfileAvatarUpdate::SetBytes(av_custom),
        4_000,
    )
    .await
    .expect("override avatar only");
    assert!(info4.has_space_name_override);
    assert!(info4.has_space_avatar_override);
    assert_eq!(info4.space_display_name.as_deref(), Some("Alice SpaceNick"));
    assert_eq!(
        info4.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_custom.digest.to_canonical_string().as_str())
    );
    assert_eq!(
        info4.default_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_def2.digest.to_canonical_string().as_str())
    );

    // 5. Reset ONLY Space name -> reverts to default name while preserving custom Space avatar!
    let info5 = set_space_member_profile(
        &alice.fabric,
        space,
        ProfileTextUpdate::Clear,
        ProfileAvatarUpdate::Keep,
        5_000,
    )
    .await
    .expect("reset name only");
    assert!(!info5.has_space_name_override);
    assert!(info5.has_space_avatar_override);
    assert_eq!(
        info5.space_display_name.as_deref(),
        Some("Alice Default V2")
    );
    assert_eq!(
        info5.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_custom.digest.to_canonical_string().as_str())
    );

    // 6. Update Personal Space default name + avatar again -> Space name propagates, custom avatar stays!
    let av_def3 = build_test_png(128, 128, 0x04);
    let san_def3 = sanitize_raster(&av_def3, SafeImageBounds::AVATAR_DEFAULT).expect("san4");
    set_self_profile_and_propagate(
        &alice.fabric,
        ProfileTextUpdate::Set("Alice Default V3".into()),
        ProfileAvatarUpdate::SetBytes(av_def3),
        6_000,
    )
    .await
    .expect("update default 3");

    let info6 = get_self_profile_info(&alice.fabric, Some(space))
        .await
        .expect("info6");
    assert_eq!(
        info6.space_display_name.as_deref(),
        Some("Alice Default V3")
    );
    assert!(!info6.has_space_name_override);
    assert!(info6.has_space_avatar_override);
    assert_eq!(
        info6.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_custom.digest.to_canonical_string().as_str())
    );

    // 7. Plant an orphaned own avatar blob in `/etc/members/avatars/`, then reset Space avatar ->
    //    reverts to Personal Space default avatar (av_def3) AND sweeps both av_custom and the orphan!
    let orphan_png = sanitize_raster(
        &build_test_png(32, 32, 0xEE),
        SafeImageBounds::AVATAR_DEFAULT,
    )
    .expect("san orphan");
    let orphan_path = member_avatar_vfs_path(&alice_hex, orphan_png.digest).expect("orphan path");
    let space_vfs = SpaceVfsBackend::for_space(Arc::clone(&alice.fabric), space);
    space_vfs
        .write_with_policy(&orphan_path, &orphan_png.bytes, VfsWritePolicy::AuthorOnly)
        .await
        .expect("plant orphan blob");
    assert_eq!(
        list_author_avatar_files(&alice.fabric, space, &alice_hex)
            .await
            .len(),
        2
    );

    let info7 = set_space_member_profile(
        &alice.fabric,
        space,
        ProfileTextUpdate::Keep,
        ProfileAvatarUpdate::Clear,
        7_000,
    )
    .await
    .expect("reset avatar only");
    assert!(!info7.has_space_name_override);
    assert!(!info7.has_space_avatar_override);
    assert_eq!(
        info7.space_display_name.as_deref(),
        Some("Alice Default V3")
    );
    let final_av = info7
        .space_avatar
        .as_ref()
        .expect("reverted default avatar");
    assert_eq!(final_av.digest, san_def3.digest.to_canonical_string());
    assert_avatar_blob_present_and_verified(&alice.fabric, space, &alice_hex, &final_av.digest)
        .await;
    assert_eq!(
        list_author_avatar_files(&alice.fabric, space, &alice_hex).await,
        vec![final_av.file_name.clone()],
        "reset must sweep both superseded custom avatar and orphan own blob"
    );

    // Sync to Bob and verify Bob sees Alice's final state and Bob's own avatar is untouched.
    bob.fabric_concrete
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("bob<-alice");
    let bob_members =
        list_resolved_space_members_with_scope(&bob.fabric, space, 7_100, false, false)
            .await
            .expect("bob list");
    let alice_in_bob = bob_members
        .iter()
        .find(|m| m.user_hex == alice_hex)
        .expect("alice present");
    assert_eq!(
        alice_in_bob.display_name.as_deref(),
        Some("Alice Default V3")
    );
    assert_eq!(
        alice_in_bob.avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_def3.digest.to_canonical_string().as_str())
    );
    assert!(!alice_in_bob.has_space_name_override);
    assert!(!alice_in_bob.has_space_avatar_override);
    assert_avatar_blob_present_and_verified(&bob.fabric, space, &bob_hex, &bob_digest).await;
}

#[tokio::test]
async fn invite_admission_default_profile_backfill() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(45, 1_700_000_000_000));

    let alice = boot_node(&hub, 50, 150, 151, Arc::clone(&env)).await;
    let bob = boot_node(&hub, 51, 151, 152, Arc::clone(&env)).await;
    let charlie = boot_node(&hub, 52, 152, 153, Arc::clone(&env)).await;
    let bob_hex = hex::encode(bob.user.user_id().as_bytes());
    let charlie_hex = hex::encode(charlie.user.user_id().as_bytes());
    exchange_user_controls(&[&alice, &bob, &charlie]).await;

    // Both Bob (Editor) and Charlie (Viewer) configure their default profile BEFORE joining Space.
    let bob_png = build_test_png(64, 64, 0x5A);
    let san_bob = sanitize_raster(&bob_png, SafeImageBounds::AVATAR_DEFAULT).expect("san bob");
    set_self_profile_and_propagate(
        &bob.fabric,
        ProfileTextUpdate::Set("Bob Admitted".into()),
        ProfileAvatarUpdate::SetBytes(bob_png),
        1_000,
    )
    .await
    .expect("bob default profile");

    let charlie_png = build_test_png(64, 64, 0x5B);
    set_self_profile_and_propagate(
        &charlie.fabric,
        ProfileTextUpdate::Set("Charlie Viewer".into()),
        ProfileAvatarUpdate::SetBytes(charlie_png),
        1_000,
    )
    .await
    .expect("charlie default profile");

    // Alice admits Bob (Editor) and Charlie (Viewer) into a newly created Space.
    let space = SpaceId::from_bytes([0x88; 32]);
    let domain = space.default_domain();
    alice
        .os
        .create_space(
            domain,
            "Admitted Space",
            "/space",
            BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (charlie.user.user_id(), GrantableRole::Viewer),
            ]),
            [0x89; 32],
        )
        .await
        .expect("create space");
    share_domain_to_peers(&alice, &[&bob, &charlie], domain).await;

    // Before backfill: neither Bob nor Charlie has written a profile entry in the Space.
    let before = read_space_member_profiles(&bob.fabric, domain)
        .await
        .expect("read before");
    assert!(!before.contains_key(&bob_hex));
    assert!(!before.contains_key(&charlie_hex));

    // Trigger post-admission backfill for both Editor (Bob) and Viewer (Charlie).
    backfill_default_profile_for_space(&bob.fabric, space, 2_000).await;
    backfill_default_profile_for_space(&charlie.fabric, space, 2_000).await;

    // Bob's default name and avatar blob are backfilled cleanly with override flags false.
    let after = read_space_member_profiles(&bob.fabric, domain)
        .await
        .expect("read after");
    let bob_resolved = after.get(&bob_hex).expect("bob backfilled");
    assert_eq!(bob_resolved.entry.profile_rev, 1);
    assert_eq!(
        bob_resolved.entry.display_name.as_deref(),
        Some("Bob Admitted")
    );
    assert_eq!(
        bob_resolved.entry.avatar.as_ref().map(|a| a.digest),
        Some(san_bob.digest)
    );
    assert!(!bob_resolved.entry.custom_name_for_space);
    assert!(!bob_resolved.entry.custom_avatar_for_space);
    assert_avatar_blob_present_and_verified(
        &bob.fabric,
        space,
        &bob_hex,
        &san_bob.digest.to_canonical_string(),
    )
    .await;

    // Backfill is idempotent (identical content & digest perform zero writes).
    backfill_default_profile_for_space(&bob.fabric, space, 2_500).await;
    let after_repeat = read_space_member_profiles(&bob.fabric, domain)
        .await
        .expect("read after repeat");
    assert_eq!(
        after_repeat
            .get(&bob_hex)
            .expect("bob still present")
            .entry
            .profile_rev,
        1,
        "idempotent backfill must not rewrite unchanged profile"
    );

    // Charlie (Viewer) must silently no-op and leave zero entries or avatar files in the Space.
    let charlie_after = read_space_member_profiles(&charlie.fabric, domain)
        .await
        .expect("charlie read");
    assert!(!charlie_after.contains_key(&charlie_hex));
    assert!(
        list_author_avatar_files(&charlie.fabric, space, &charlie_hex)
            .await
            .is_empty()
    );

    // Sync Bob -> Alice; Alice immediately observes Bob's backfilled name and verified avatar.
    alice
        .fabric_concrete
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice<-bob");
    let alice_members =
        list_resolved_space_members_with_scope(&alice.fabric, space, 3_000, false, false)
            .await
            .expect("alice list");
    let bob_member = alice_members
        .iter()
        .find(|m| m.user_hex == bob_hex)
        .expect("bob member");
    assert_eq!(bob_member.display_name.as_deref(), Some("Bob Admitted"));
    assert_eq!(
        bob_member.avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san_bob.digest.to_canonical_string().as_str())
    );
    assert!(!bob_member.has_space_name_override);
    assert!(!bob_member.has_space_avatar_override);
    assert_avatar_blob_present_and_verified(
        &alice.fabric,
        space,
        &bob_hex,
        &san_bob.digest.to_canonical_string(),
    )
    .await;

    let charlie_member = alice_members
        .iter()
        .find(|m| m.user_hex == charlie_hex)
        .expect("charlie member");
    assert_eq!(charlie_member.display_name, None);
    assert_eq!(charlie_member.avatar, None);
}

#[tokio::test]
async fn concurrent_domain_and_etc_members_initialization_never_duplicates_system_entries() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x99, 1_700_000_000));
    let alice = boot_node(&hub, 0x91, 0x92, 0x93, Arc::clone(&env)).await;
    let alice_hex = hex::encode(alice.user.user_id().as_bytes());

    let avatar_png = build_test_png(64, 64, 0x7A);
    let san = sanitize_raster(&avatar_png, SafeImageBounds::AVATAR_DEFAULT).expect("sanitize");
    set_self_profile_and_propagate(
        &alice.fabric,
        ProfileTextUpdate::Set("Alice Race-Free".into()),
        ProfileAvatarUpdate::SetBytes(avatar_png),
        1_000,
    )
    .await
    .expect("default profile");

    let space = SpaceId::from_bytes([0x99; 32]);
    let domain = space.default_domain();
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create domain");

    // Race full five-partition initialization with concurrent etc/members layout checks.
    let (init_res, layout_res_a, layout_res_b) = tokio::join!(
        ensure_domain_five_partitions(
            &alice.fabric,
            domain,
            Some(SpaceName::parse("Design Studio").expect("space name")),
            alice.user.user_id(),
            None,
        ),
        ensure_etc_members_layout(&alice.fabric, domain),
        ensure_etc_members_layout(&alice.fabric, domain),
    );
    init_res.expect("five partitions initialized cleanly");
    let _ = (layout_res_a, layout_res_b);

    // `/etc/members` MUST contain exactly one `profiles` log and one `avatars` directory (zero conflicts).
    let backend = SpaceVfsBackend::for_space(Arc::clone(&alice.fabric), space);
    let entries = backend
        .readdir(&VfsPath::parse("/etc/members").expect("path"))
        .await
        .expect("readdir etc/members");
    let profile_entries: Vec<_> = entries
        .iter()
        .filter(|e| e.name.as_str() == "profiles")
        .collect();
    let avatar_entries: Vec<_> = entries
        .iter()
        .filter(|e| e.name.as_str() == "avatars")
        .collect();
    assert_eq!(profile_entries.len(), 1, "profiles log must not duplicate");
    assert_eq!(avatar_entries.len(), 1, "avatars dir must not duplicate");

    // Backfill + get_self_profile + list_resolved_space_members must all succeed cleanly without Conflict.
    backfill_default_profile_for_space(&alice.fabric, space, 2_000).await;
    let prof = get_self_profile_info(&alice.fabric, Some(space))
        .await
        .expect("get_self_profile must not hit Conflict");
    assert_eq!(prof.space_display_name.as_deref(), Some("Alice Race-Free"));
    assert_eq!(
        prof.space_avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san.digest.to_canonical_string().as_str())
    );
    let members = list_resolved_space_members(&alice.fabric, space, 2_100)
        .await
        .expect("list members");
    let me = members
        .iter()
        .find(|m| m.user_hex == alice_hex)
        .expect("self member present");
    assert_eq!(
        me.avatar.as_ref().map(|a| a.digest.as_str()),
        Some(san.digest.to_canonical_string().as_str())
    );
    assert_avatar_blob_present_and_verified(
        &alice.fabric,
        space,
        &alice_hex,
        &san.digest.to_canonical_string(),
    )
    .await;
}
