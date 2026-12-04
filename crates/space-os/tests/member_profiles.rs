#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    BaseWritePolicy, BoundedCanonicalSet, DeviceIdentity, EndpointId, GrantableRole, InlinePayload,
    LocalNode, RecordPayloadV1, UserControlOp, UserControlRecordV1, UserIdentity, WireValue,
};
use peer_fabric::{
    AccessDomainId, AppendRecordRequest, DomainGenesisSpec, FabricCeremonies, FabricDataPlane,
    FabricNode, GrantAudience, PeerCaps, ProtocolFlags, SpaceId, StorageClass, TipsPageLimit,
    TipsQuery,
};
use space_fs::{FsBackend, FsError, FsLogFlags, FsLogReadDirection, FsPath, FsWritePolicy};
use space_os::fs::{
    SpaceFsBackend, commit_domain_root, create_staged_domain_root, resolve_domain_root,
};
use space_os::runtime_services::bundle::inspect_invitation_bundle;
use space_os::runtime_services::media::{SafeImageBounds, sanitize_raster};
use space_os::runtime_services::model::GrantableRoleKind;
use space_os::{DirEntryName, DirOpV1, NodeKind, ObjectId, SpaceOs, SubkeyClaimV1};

struct NodeHarness {
    user: UserIdentity,
    endpoint: EndpointId,
    local: Arc<LocalNode>,
    fabric: Arc<dyn FabricDataPlane>,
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

    let uc = UserControlRecordV1::sign_genesis(
        &user,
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
    let fabric: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_concrete) as Arc<dyn FabricDataPlane>;
    let os = SpaceOs::new(Arc::clone(&fabric));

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

/// Userland-provisioned canonical Space volume layout (`initializeSpaceVolume` mirror) built
/// strictly on top of schema-blind kernel FS primitives and two-phase `DomainRoot` commit.
async fn init_userland_space_volume(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    space_name: &str,
) -> ObjectId {
    // Phase 1: Stage an unmaterialized ManagersOnly DomainRoot (hidden from `resolve_domain_root`).
    let owner = fabric.local_user().await.expect("local user");
    let staged_root =
        create_staged_domain_root(fabric, domain, owner, BaseWritePolicy::ManagersOnly, None)
            .await
            .expect("create staged domain root");
    assert_eq!(
        resolve_domain_root(fabric, domain)
            .await
            .expect("resolve before commit"),
        None,
        "staged Space MUST remain unmaterialized before commit_domain_root"
    );

    let staged_fs = SpaceFsBackend::new(Arc::clone(fabric), domain, staged_root);
    staged_fs
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir /data");
    staged_fs
        .mkdir_with_policy(
            &FsPath::parse("/.meta").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir /.meta");
    staged_fs
        .mkdir_with_policy(
            &FsPath::parse("/.meta/space").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir /.meta/space");
    let info_json = serde_json::json!({
        "schema_version": 1,
        "name": space_name,
    });
    staged_fs
        .write_with_policy(
            &FsPath::parse("/.meta/space/info.json").expect("p"),
            info_json.to_string().as_bytes(),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("write /.meta/space/info.json");
    staged_fs
        .mkdir_with_policy(
            &FsPath::parse("/.meta/members").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir /.meta/members");
    staged_fs
        .create_log_with_policy(
            &FsPath::parse("/.meta/members/profiles").expect("p"),
            FsLogFlags::default(),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("create_log_with_policy /.meta/members/profiles");
    staged_fs
        .mkdir_with_policy(
            &FsPath::parse("/.meta/members/avatars").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir /.meta/members/avatars");

    // Phase 2: Atomically commit SetDomainRoot once userland layout initialization completes.
    commit_domain_root(fabric, domain, staged_root)
        .await
        .expect("commit domain root");
    assert_eq!(
        resolve_domain_root(fabric, domain)
            .await
            .expect("resolve after commit"),
        Some(staged_root)
    );
    staged_root
}

#[tokio::test]
async fn userland_space_volume_and_member_profiles_enforce_pure_kernel_fs_policies() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(11, 1_750_000_000_000));
    let alice = boot_node(&hub, 0x11, 0x21, 0x01, Arc::clone(&env)).await;
    let bob = boot_node(&hub, 0x12, 0x22, 0x02, Arc::clone(&env)).await;
    let viewer = boot_node(&hub, 0x13, 0x23, 0x03, Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob, &viewer]).await;

    let alice_hex = hex::encode(alice.user.user_id().as_bytes());
    let bob_hex = hex::encode(bob.user.user_id().as_bytes());

    let space = SpaceId::from_bytes([0x55; 32]);
    let domain = space.default_domain();
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Editor);
    members.insert(viewer.user.user_id(), GrantableRole::Viewer);

    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: members,
        })
        .await
        .expect("create domain");
    let _root = init_userland_space_volume(&alice.fabric, domain, "Design Studio").await;
    share_domain_to_peers(&alice, &[&bob, &viewer], domain).await;

    let alice_fs = SpaceFsBackend::for_space(Arc::clone(&alice.fabric), space);
    let bob_fs = SpaceFsBackend::for_space(Arc::clone(&bob.fabric), space);
    let viewer_fs = SpaceFsBackend::for_space(Arc::clone(&viewer.fabric), space);

    let safe_img = sanitize_raster(&minimal_1x1_png(), SafeImageBounds::AVATAR_DEFAULT)
        .expect("sanitize avatar");
    let digest_canonical = safe_img.digest.to_canonical_string();
    let digest_hex = digest_canonical
        .strip_prefix("blake3:")
        .unwrap_or(&digest_canonical);
    let avatar_path = FsPath::parse(&format!(
        "/.meta/members/avatars/{}-{}.webp",
        &alice_hex[..16],
        &digest_hex[..16]
    ))
    .expect("avatar path");
    let profiles_path = FsPath::parse("/.meta/members/profiles").expect("profiles path");
    let info_path = FsPath::parse("/.meta/space/info.json").expect("info path");

    // 1. Alice (Owner) writes her AuthorOnly avatar and appends her profile fact to the log.
    alice_fs
        .write_with_policy(&avatar_path, &safe_img.bytes, FsWritePolicy::AuthorOnly)
        .await
        .expect("alice writes own avatar");
    let alice_profile_json = serde_json::json!({
        "schema_version": 1,
        "profile_rev": 1,
        "display_name": "Alice Designer",
        "updated_at_ms": 1_000,
    });
    alice_fs
        .append_log(&profiles_path, alice_profile_json.to_string().as_bytes())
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

    // 2. Editor Bob MUST NOT overwrite Alice's AuthorOnly avatar OR ManagersOnly Space metadata!
    let avatar_err = bob_fs
        .write(&avatar_path, b"forged-by-bob")
        .await
        .expect_err("bob must not overwrite alice AuthorOnly avatar");
    assert_eq!(avatar_err, FsError::PermissionDenied);

    let meta_err = bob_fs
        .write(&info_path, b"{\"schema_version\":1,\"name\":\"Hijacked\"}")
        .await
        .expect_err("editor must not overwrite ManagersOnly /.meta/space/info.json");
    assert_eq!(meta_err, FsError::PermissionDenied);

    // 3. Viewer MUST NOT append to /.meta/members/profiles or write avatars!
    let viewer_log_err = viewer_fs
        .append_log(&profiles_path, b"{}")
        .await
        .expect_err("viewer cannot append profiles");
    assert_eq!(viewer_log_err, FsError::PermissionDenied);

    let viewer_avatar_err = viewer_fs
        .write_with_policy(
            &FsPath::parse("/.meta/members/avatars/viewer.webp").expect("p"),
            &safe_img.bytes,
            FsWritePolicy::AuthorOnly,
        )
        .await
        .expect_err("viewer cannot write avatar");
    assert_eq!(viewer_avatar_err, FsError::PermissionDenied);

    // 4. Editor Bob CAN append his own profile entry; Alice reads both entries after sync.
    let bob_profile_json = serde_json::json!({
        "schema_version": 1,
        "profile_rev": 1,
        "display_name": "Bob Editor",
        "updated_at_ms": 2_000,
    });
    bob_fs
        .append_log(&profiles_path, bob_profile_json.to_string().as_bytes())
        .await
        .expect("bob appends own profile");
    alice
        .fabric_concrete
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice sync bob");

    let page = alice_fs
        .read_log(&profiles_path, None, 16, FsLogReadDirection::Forward)
        .await
        .expect("read profiles log");
    assert_eq!(page.events.len(), 2);
    let authors: Vec<String> = page
        .events
        .iter()
        .map(|ev| ev.author_user_hex.clone())
        .collect();
    assert!(authors.contains(&alice_hex));
    assert!(authors.contains(&bob_hex));

    // 5. Invitation bundle inspection exposes cryptographic Space hint & role and rejects tampering.
    let (_, bundle) = alice
        .fabric_concrete
        .create_invitation(
            domain,
            Some(space),
            GrantableRole::Viewer,
            GrantAudience::Open {
                max_uses: NonZeroU32::new(3),
            },
            NonZeroU64::new(1_900_000_000),
            Some("Design Studio".to_owned()),
        )
        .await
        .expect("create invitation");
    let bundle_str = bundle.to_hex();
    let preview = inspect_invitation_bundle(&bundle_str).expect("inspect invitation");
    assert_eq!(
        preview.space_hex.as_deref(),
        Some(hex::encode(space.as_bytes()).as_str())
    );
    assert_eq!(preview.role, GrantableRoleKind::Viewer);
    assert_eq!(preview.hint_space_name.as_deref(), Some("Design Studio"));
    assert_eq!(preview.expires_at_unix_secs, NonZeroU64::new(1_900_000_000));
    assert!(inspect_invitation_bundle("sk-invite-v1-not-valid-base64!!!").is_err());
}

#[tokio::test]
async fn name_agnostic_topology_guard_blocks_hardlinking_managed_entries_across_any_directory_name()
{
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(22, 1_750_000_000_000));
    let alice = boot_node(&hub, 0x31, 0x41, 0x05, Arc::clone(&env)).await;
    let bob = boot_node(&hub, 0x32, 0x42, 0x06, Arc::clone(&env)).await;
    exchange_user_controls(&[&alice, &bob]).await;

    let space = SpaceId::from_bytes([0x77; 32]);
    let domain = space.default_domain();
    let members = BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]);
    let _handle = alice
        .os
        .create_space(domain, "/space", members, [0x77; 32])
        .await
        .expect("create space");

    // Deliberately use completely custom names (`/vault` ManagersOnly, `/workspace` DomainEditors)
    // to prove the kernel topology guard does NOT rely on hardcoded `.meta` or `data` names!
    let alice_fs = SpaceFsBackend::for_space(Arc::clone(&alice.fabric), space);
    alice_fs
        .mkdir_with_policy(
            &FsPath::parse("/vault").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir /vault");
    alice_fs
        .write_with_policy(
            &FsPath::parse("/vault/secret.json").expect("p"),
            b"{\"classified\":true}",
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("write /vault/secret.json");
    alice_fs
        .create_log_with_policy(
            &FsPath::parse("/vault/events").expect("p"),
            FsLogFlags::default(),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("create_log /vault/events");
    alice_fs
        .mkdir_with_policy(
            &FsPath::parse("/workspace").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir /workspace");
    share_domain_to_peers(&alice, &[&bob], domain).await;

    let vault_ref = alice_fs
        .resolve_object_ref(&FsPath::parse("/vault").expect("p"))
        .await
        .expect("resolve /vault");
    let secret_ref = alice_fs
        .resolve_object_ref(&FsPath::parse("/vault/secret.json").expect("p"))
        .await
        .expect("resolve /vault/secret.json");
    let events_ref = alice_fs
        .resolve_object_ref(&FsPath::parse("/vault/events").expect("p"))
        .await
        .expect("resolve /vault/events");
    let workspace_ref = alice_fs
        .resolve_object_ref(&FsPath::parse("/workspace").expect("p"))
        .await
        .expect("resolve /workspace");

    // Helper to fetch current tips of `/workspace` so forged dir entries pass causal parent checks.
    let read_workspace_parents = || async {
        let tips = bob
            .fabric
            .read_tips(TipsQuery {
                domain,
                object: workspace_ref.object,
                cursor: None,
                limit: TipsPageLimit::DEFAULT,
            })
            .await
            .expect("read workspace tips");
        BoundedCanonicalSet::try_new(tips.items().iter().map(|t| t.record_id).collect())
            .expect("parents")
    };

    // Attack 1: Modified Editor hardlinks top-level `/vault` directory inside `/workspace/leak-dir`.
    let link_dir_subkey = SubkeyClaimV1 {
        owner_user: bob.user.user_id(),
        nonce: [0xA1; 32],
    };
    let link_dir_op = DirOpV1::CreateEntry {
        entry_subkey: link_dir_subkey,
        name: DirEntryName::parse("leak-dir").expect("name"),
        target_domain: domain,
        target_object: vault_ref.object,
        kind: NodeKind::Dir,
        flags: space_os::NodeFlags::NONE,
    };
    bob.fabric
        .append_record(AppendRecordRequest {
            domain,
            object: workspace_ref.object,
            parents: read_workspace_parents().await,
            subkey: Some(link_dir_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(link_dir_op.to_canonical_bytes()).expect("inline"),
            ),
            retained_refs: BoundedCanonicalSet::singleton(peer_fabric::RetentionRef::Object {
                domain,
                object: vault_ref.object,
            })
            .expect("retained_ref"),
        })
        .await
        .expect("bob links /vault into /workspace");

    // Attack 2: Modified Editor hardlinks `/vault/secret.json` directly inside `/workspace/leak.json`.
    let link_file_subkey = SubkeyClaimV1 {
        owner_user: bob.user.user_id(),
        nonce: [0xA2; 32],
    };
    let link_file_op = DirOpV1::CreateEntry {
        entry_subkey: link_file_subkey,
        name: DirEntryName::parse("leak.json").expect("name"),
        target_domain: domain,
        target_object: secret_ref.object,
        kind: NodeKind::File,
        flags: space_os::NodeFlags::NONE,
    };
    bob.fabric
        .append_record(AppendRecordRequest {
            domain,
            object: workspace_ref.object,
            parents: read_workspace_parents().await,
            subkey: Some(link_file_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(link_file_op.to_canonical_bytes()).expect("inline"),
            ),
            retained_refs: BoundedCanonicalSet::singleton(peer_fabric::RetentionRef::Object {
                domain,
                object: secret_ref.object,
            })
            .expect("retained_ref"),
        })
        .await
        .expect("bob links /vault/secret.json into /workspace");

    // Attack 3: Modified Editor hardlinks a DomainEditors child (`/vault/events`) out of the
    // ManagersOnly `/vault` subtree into `/workspace/escaped-events` to expose it to `/workspace`-only mounts.
    let link_log_subkey = SubkeyClaimV1 {
        owner_user: bob.user.user_id(),
        nonce: [0xA3; 32],
    };
    let link_log_op = DirOpV1::CreateEntry {
        entry_subkey: link_log_subkey,
        name: DirEntryName::parse("escaped-events").expect("name"),
        target_domain: domain,
        target_object: events_ref.object,
        kind: NodeKind::AppendLog,
        flags: space_os::NodeFlags::NONE,
    };
    bob.fabric
        .append_record(AppendRecordRequest {
            domain,
            object: workspace_ref.object,
            parents: read_workspace_parents().await,
            subkey: Some(link_log_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(link_log_op.to_canonical_bytes()).expect("inline"),
            ),
            retained_refs: BoundedCanonicalSet::singleton(peer_fabric::RetentionRef::Object {
                domain,
                object: events_ref.object,
            })
            .expect("retained_ref"),
        })
        .await
        .expect("bob links /vault/events into /workspace");

    alice
        .fabric_concrete
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice sync bob");

    // All topology-escape hardlinks MUST be rejected by name-agnostic `collect_topology_guards`!
    let workspace_entries = alice_fs
        .readdir(&FsPath::parse("/workspace").expect("p"))
        .await
        .expect("readdir /workspace");
    assert!(
        workspace_entries.is_empty(),
        "forged hardlinks to top-level or ManagersOnly entries must be hidden: {workspace_entries:?}"
    );
    assert_eq!(
        alice_fs
            .read(&FsPath::parse("/workspace/leak.json").expect("p"))
            .await
            .unwrap_err(),
        FsError::PermissionDenied
    );
    assert_eq!(
        alice_fs
            .stat(&FsPath::parse("/workspace/leak-dir").expect("p"))
            .await
            .unwrap_err(),
        FsError::PermissionDenied
    );
    assert_eq!(
        alice_fs
            .stat(&FsPath::parse("/workspace/escaped-events").expect("p"))
            .await
            .unwrap_err(),
        FsError::PermissionDenied
    );
    // Legitimate paths remain intact and readable!
    assert_eq!(
        alice_fs
            .read(&FsPath::parse("/vault/secret.json").expect("p"))
            .await
            .expect("legitimate /vault/secret.json"),
        b"{\"classified\":true}"
    );
    assert_eq!(
        alice_fs
            .stat(&FsPath::parse("/vault/events").expect("p"))
            .await
            .expect("legitimate /vault/events")
            .kind,
        space_fs::FsNodeKind::AppendLog
    );
}
