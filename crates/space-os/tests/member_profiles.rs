#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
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
use space_os::runtime_services::media::{SafeImageBounds, sanitize_raster};
use space_os::runtime_services::member_profiles::{
    MemberAvatarMeta, SPACE_MEMBER_PROFILES_PATH, SpaceMemberProfileEntry,
    initialize_default_display_name, member_avatar_vfs_path, read_default_display_name,
    read_space_member_profiles, read_verified_self_avatar,
};
use space_os::vfs::{SpaceVfsBackend, ensure_domain_five_partitions, ensure_etc_members_layout};
use space_os::{SpaceName, SpaceOs};
use space_vfs::{VfsBackend, VfsError, VfsPath, VfsWritePolicy};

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

fn minimal_1x1_png() -> Vec<u8> {
    vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ]
}

#[tokio::test]
async fn etc_members_vfs_enforces_author_only_avatars_viewer_denial_and_host_self_identity_read() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(11, 1_750_000_000_000));
    let alice = boot_node(&hub, 0x11, 0x21, 0x01, Arc::clone(&env)).await;
    let bob = boot_node(&hub, 0x12, 0x22, 0x02, Arc::clone(&env)).await;
    let viewer = boot_node(&hub, 0x13, 0x23, 0x03, Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob, &viewer]).await;

    let alice_hex = hex::encode(alice.user.user_id().as_bytes());
    let bob_hex = hex::encode(bob.user.user_id().as_bytes());

    // 1. Onboarding initial display name + host-only self avatar verification in Personal Space.
    initialize_default_display_name(&alice.fabric, Some("Alice Home"), 1_000)
        .await
        .expect("init default display name");
    assert_eq!(
        read_default_display_name(&alice.fabric)
            .await
            .expect("read default name")
            .as_deref(),
        Some("Alice Home")
    );
    assert!(
        read_verified_self_avatar(&alice.fabric)
            .await
            .expect("read avatar before upload")
            .is_none()
    );

    // Write a verified raster avatar + profile entry to Personal Space `/etc/members` (as userland does).
    let safe_img = sanitize_raster(&minimal_1x1_png(), SafeImageBounds::AVATAR_DEFAULT)
        .expect("sanitize avatar");
    let personal = SpaceId::personal(alice.user.user_id());
    let personal_backend = SpaceVfsBackend::for_space(Arc::clone(&alice.fabric), personal);
    let avatar_path = member_avatar_vfs_path(&alice_hex, safe_img.digest).expect("avatar path");
    personal_backend
        .write_with_policy(&avatar_path, &safe_img.bytes, VfsWritePolicy::AuthorOnly)
        .await
        .expect("write personal avatar");
    let entry = SpaceMemberProfileEntry {
        profile_rev: 2,
        display_name: Some("Alice Updated".into()),
        avatar: Some(MemberAvatarMeta {
            digest: safe_img.digest,
            mime: safe_img.mime,
            width: NonZeroU32::new(safe_img.width).expect("nz width"),
            height: NonZeroU32::new(safe_img.height).expect("nz height"),
            size_bytes: NonZeroU64::new(safe_img.size_bytes).expect("nz size"),
            frames: NonZeroU32::new(safe_img.frames).expect("nz frames"),
            animated: safe_img.animated,
        }),
        custom_name_for_space: false,
        custom_avatar_for_space: false,
        updated_at_ms: 2_000,
    };
    personal_backend
        .append_log(
            &VfsPath::parse(SPACE_MEMBER_PROFILES_PATH).expect("profiles path"),
            &entry.encode_v1().expect("json"),
        )
        .await
        .expect("append personal profile");

    assert_eq!(
        read_default_display_name(&alice.fabric)
            .await
            .expect("read updated default name")
            .as_deref(),
        Some("Alice Updated")
    );
    let verified = read_verified_self_avatar(&alice.fabric)
        .await
        .expect("read verified self avatar")
        .expect("avatar present");
    assert_eq!(verified.digest, safe_img.digest);
    assert_eq!(verified.bytes, safe_img.bytes);

    // 2. Shared Space: cryptographic `AuthorOnly` on `/etc/members/avatars/*` & Viewer denial.
    let space = SpaceId::from_bytes([0x55; 32]);
    let domain = space.default_domain();
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Editor);
    members.insert(viewer.user.user_id(), GrantableRole::Viewer);
    alice
        .os
        .create_space(domain, "Design", "/design", members, [0x66; 32])
        .await
        .expect("create shared space");
    let _ = ensure_etc_members_layout(&alice.fabric, domain)
        .await
        .expect("ensure etc/members layout");
    share_domain_to_peers(&alice, &[&bob, &viewer], domain).await;

    let alice_shared = SpaceVfsBackend::for_space(Arc::clone(&alice.fabric), space);
    let bob_shared = SpaceVfsBackend::for_space(Arc::clone(&bob.fabric), space);
    let viewer_shared = SpaceVfsBackend::for_space(Arc::clone(&viewer.fabric), space);

    // Alice writes her avatar with AuthorOnly and appends her profile entry.
    alice_shared
        .write_with_policy(&avatar_path, &safe_img.bytes, VfsWritePolicy::AuthorOnly)
        .await
        .expect("alice writes own avatar");
    alice_shared
        .append_log(
            &VfsPath::parse(SPACE_MEMBER_PROFILES_PATH).expect("p"),
            &entry.encode_v1().expect("json"),
        )
        .await
        .expect("alice appends profile");

    bob.fabric_concrete
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("bob sync");
    viewer
        .fabric_concrete
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("viewer sync");

    // Bob (Editor) MUST NOT be able to overwrite Alice's AuthorOnly avatar file!
    let overwrite_err = bob_shared
        .write(&avatar_path, b"forged-by-bob")
        .await
        .expect_err("bob must not overwrite alice AuthorOnly avatar");
    assert_eq!(overwrite_err, VfsError::PermissionDenied);

    // Viewer MUST NOT be able to append to `/etc/members/profiles` or write avatars!
    let viewer_log_err = viewer_shared
        .append_log(
            &VfsPath::parse(SPACE_MEMBER_PROFILES_PATH).expect("p"),
            b"{}",
        )
        .await
        .expect_err("viewer cannot write profiles");
    assert_eq!(viewer_log_err, VfsError::PermissionDenied);

    // Bob can append his own profile entry cleanly, and Alice sees both after sync.
    let bob_entry = SpaceMemberProfileEntry {
        profile_rev: 1,
        display_name: Some("Bob Editor".into()),
        avatar: None,
        custom_name_for_space: true,
        custom_avatar_for_space: false,
        updated_at_ms: 3_000,
    };
    bob_shared
        .append_log(
            &VfsPath::parse(SPACE_MEMBER_PROFILES_PATH).expect("p"),
            &bob_entry.encode_v1().expect("json"),
        )
        .await
        .expect("bob appends own profile");
    alice
        .fabric_concrete
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice sync bob");

    let resolved = read_space_member_profiles(&alice.fabric, domain)
        .await
        .expect("read shared profiles");
    assert_eq!(
        resolved
            .get(&alice_hex)
            .and_then(|r| r.entry.display_name.as_deref()),
        Some("Alice Updated")
    );
    assert_eq!(
        resolved
            .get(&bob_hex)
            .and_then(|r| r.entry.display_name.as_deref()),
        Some("Bob Editor")
    );
}
