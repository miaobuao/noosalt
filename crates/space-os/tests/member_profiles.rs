#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, DomainVisibility, EndpointId, GrantableRole, LocalNode, UserControlOp,
    UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    DomainGenesisSpec, FabricFacade, FabricNode, PeerCaps, ProtocolFlags, SpaceId, StorageClass,
};
use space_os::runtime_services::error::ClientErrorCode;
use space_os::runtime_services::member_profiles::{
    get_self_profile_info, list_resolved_space_members, read_self_profile_file, set_member_alias,
    set_self_profile_and_propagate, set_space_member_profile,
};
use space_os::vfs::ensure_domain_five_partitions;
use space_os::{SpaceName, SpaceOs};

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
            visibility: DomainVisibility::PrivateEncrypted,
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
    set_self_profile_and_propagate(&alice.fabric, Some("Alice"), 1_000)
        .await
        .expect("alice self profile");
    set_self_profile_and_propagate(&bob.fabric, Some("Bob"), 1_000)
        .await
        .expect("bob self profile");
    assert_eq!(
        read_self_profile_file(&alice.fabric)
            .await
            .expect("read alice self")
            .display_name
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

    // Bob lists members -> auto-publishes his default profile "Bob" into Space /etc/member_profiles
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
    let bob_space_prof = set_space_member_profile(&bob.fabric, space, Some("Bob Ops"), 3_000)
        .await
        .expect("bob space override");
    assert_eq!(bob_space_prof.default_display_name.as_deref(), Some("Bob"));
    assert_eq!(
        bob_space_prof.space_display_name.as_deref(),
        Some("Bob Ops")
    );
    assert!(bob_space_prof.has_space_override);

    // Changing Bob's default profile must NOT clobber his Space-specific override
    set_self_profile_and_propagate(&bob.fabric, Some("Robert"), 4_000)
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
    assert!(bob_prof_after.has_space_override);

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
    assert!(bob_entry.has_space_override);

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
        space_os::runtime_services::member_profiles::list_resolved_space_members_with_scope(
            &alice.fabric,
            space,
            6_150,
            false,
        )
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
    let bob_reset = set_space_member_profile(&bob.fabric, space, None, 7_000)
        .await
        .expect("bob reset space override");
    assert_eq!(bob_reset.space_display_name.as_deref(), Some("Robert"));
    assert!(!bob_reset.has_space_override);

    // Charlie (Viewer) MUST NOT be allowed to write a Space profile (strict read-only invariant)
    let viewer_err = set_space_member_profile(&charlie.fabric, space, Some("Charlie"), 8_000)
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
