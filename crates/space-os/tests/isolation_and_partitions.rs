//! Three-axis subject isolation, two-root cryptographic volume security, concurrent offline
//! directory convergence, SpaceBinding isolation, and package manifest validation regression suite.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AccessDomainId, FabricDataPlane, FabricNode, GrantableRole, PeerCaps, ProtocolFlags, SpaceId,
    StorageClass,
};
use space_os::runtime_services::instances::LaunchOrigin;
use space_os::runtime_services::manifest::{
    AppManifest, CAP_FS_MOUNT, CAP_IO_HTTP, CAP_SRV_CONNECT, CONTRACT_SURFACE_WM,
    GrantedCapability, HttpHostPattern, IoGrant, KernelContract,
};
const PKG_WORKBENCH: &str = "sys.workbench";
use space_fs::{FsBackend, FsError, FsPath, FsWritePolicy, MemoryBackend};
use space_os::fs::SpaceFsBackend;
use space_os::runtime_services::model::{
    HttpHostPolicyDecision, PermissionDecisionKind, PermissionTargetInput, SpaceBindingInfo,
    SpaceMountBindingInput,
};
use space_os::runtime_services::package::{PackageInstallStatus, UpdateIfNotExpandedOutcome};
use space_os::runtime_services::process::{ProcessManager, TargetKind};
use space_os::runtime_services::sys_tree::SysTree;
use space_os::{SpaceOs, SpaceOsError};

const TEST_ICON_WEBP: &[u8] = &[
    82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0, 7,
    208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
];

struct Harness {
    user: UserIdentity,
    user_ctrl: UserControlRecordV1,
    endpoint: EndpointId,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    facade: Arc<dyn FabricDataPlane>,
    os: Arc<SpaceOs>,
    pm: Arc<ProcessManager>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn make_desktop_sys_tree() -> Arc<SysTree> {
    let mem = Arc::new(MemoryBackend::new());
    mem.mkdir(&FsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    mem.mkdir(&FsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    mem.mkdir(&FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir");
    let workbench_pkg = serde_json::json!({
        "name": PKG_WORKBENCH,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Workbench" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM],
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage workspace windows" } }
                    ]
                }
            ]
        }
    });
    mem.write(
        &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
        workbench_pkg.to_string().as_bytes(),
    )
    .await
    .expect("write workbench package.json");
    mem.write(
        &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
        TEST_ICON_WEBP,
    )
    .await
    .expect("write workbench icon");
    mem.write(
        &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
        b"<html><body>workbench</body></html>",
    )
    .await
    .expect("write workbench html");
    Arc::new(SysTree::new(mem, BTreeMap::new()))
}

async fn boot_harness(
    hub: &InMemoryNetHub,
    env: Arc<DeterministicEnv>,
    user_seed: u8,
    dev_seed: u8,
    ep_tag: u8,
) -> Harness {
    let user = UserIdentity::from_seed([user_seed; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [dev_seed; 32]);
    let endpoint = EndpointId::from_bytes([ep_tag; 32]);
    let net = hub.register_endpoint(endpoint);
    let key = Arc::new(InMemoryKey::from_seed([ep_tag.wrapping_add(50); 32]));
    let store = InMemoryRawStore::new();
    let local = LocalNode::boot_from_store(
        device.clone(),
        net,
        Arc::new(store),
        key,
        env as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local");
    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: device.device_id(),
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    local
        .apply_user_control(uc.clone())
        .await
        .expect("auth own device");
    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fabric.spawn_handlers();
    let facade: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
    let os = SpaceOs::new(Arc::clone(&facade));
    let sys = make_desktop_sys_tree().await;
    let pm = Arc::new(ProcessManager::with_sys_tree(Arc::clone(&facade), sys));

    Harness {
        user,
        user_ctrl: uc,
        endpoint,
        local,
        fabric,
        facade,
        os,
        pm,
        _tasks: tasks,
    }
}

async fn init_space(
    h: &Harness,
    space: SpaceId,
    _name: &str,
    members: Vec<(peer_fabric::UserId, GrantableRole)>,
    nonce: [u8; 32],
) -> Result<(), SpaceOsError> {
    let domain = space.default_domain();
    let _ =
        h.os.create_space(domain, "/space", members.into_iter().collect(), nonce)
            .await?;
    let backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), space);
    backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir /data");
    backend
        .mkdir_with_policy(
            &FsPath::parse("/.meta").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir /.meta");
    Ok(())
}

async fn share_domain_to_peers(owner: &Harness, peers: &[&Harness], domain: AccessDomainId) {
    // Exchange user control logs so every peer verifies every other peer's device signatures.
    let mut all_nodes = Vec::with_capacity(peers.len() + 1);
    all_nodes.push(owner);
    all_nodes.extend_from_slice(peers);
    for node in &all_nodes {
        for other in &all_nodes {
            let _ = node.local.apply_user_control(other.user_ctrl.clone()).await;
        }
    }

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
        peer.fabric.add_peer(owner.endpoint);
        owner.fabric.add_peer(peer.endpoint);
        peer.fabric
            .join_domain_topic(domain)
            .await
            .expect("join topic");
        owner
            .fabric
            .sync_with_peer(peer.endpoint, domain)
            .await
            .expect("owner sync peer");
        peer.fabric
            .sync_with_peer(owner.endpoint, domain)
            .await
            .expect("peer sync owner");
    }
}

async fn write_space_app(
    backend: &SpaceFsBackend,
    app_id: &str,
    package_json: &serde_json::Value,
    files: &[(&str, &[u8])],
) {
    let apps_dir = FsPath::parse("/data/apps").expect("p");
    if backend.stat(&apps_dir).await.is_err() {
        backend
            .mkdir_with_policy(&apps_dir, FsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir /data/apps");
    }
    let app_root = FsPath::parse(&format!("/data/apps/{app_id}")).expect("p");
    if backend.stat(&app_root).await.is_err() {
        backend
            .mkdir_with_policy(&app_root, FsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir app_root");
    }
    backend
        .write(
            &app_root.join_segment("package.json").expect("p"),
            package_json.to_string().as_bytes(),
        )
        .await
        .expect("write package.json");
    let assets_dir = app_root.join_segment("assets").expect("p");
    if backend.stat(&assets_dir).await.is_err() {
        backend
            .mkdir_with_policy(&assets_dir, FsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir assets");
    }
    backend
        .write(
            &assets_dir.join_segment("icon.webp").expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("write icon");
    for (rel, content) in files {
        let full = FsPath::parse(&format!("/data/apps/{app_id}/{rel}")).expect("p");
        backend.write(&full, content).await.expect("write app file");
    }
}

/// Verifies three-axis isolation across Spaces, Accounts, and Units, plus immutable
/// PackageRevision continuity across upgrades.
#[tokio::test]
async fn three_axis_isolation_cross_space_cross_account_cross_unit_and_package_revision() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(101, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 10, 110, 10).await;
    let bob = boot_harness(&hub, Arc::clone(&env), 11, 111, 11).await;

    let space_a = SpaceId::from_bytes([0x11; 32]);
    let space_b = SpaceId::from_bytes([0x22; 32]);
    init_space(
        &alice,
        space_a,
        "Space A",
        vec![(bob.user.user_id(), GrantableRole::Manager)],
        [1; 32],
    )
    .await
    .expect("init space A");
    init_space(&alice, space_b, "Space B", vec![], [2; 32])
        .await
        .expect("init space B");

    // Share Space A bootstrap with Bob and sync both nodes.
    share_domain_to_peers(&alice, &[&bob], space_a.default_domain()).await;

    let app_id = "u.alice.tool";
    let pkg_v1 = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Alice Tool" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "ui.html",
                    "capabilities": [
                        { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/.config/alice-tool", "mode": "rw" }, "reason": { "en": "Store app settings" } },
                        { "id": CAP_IO_HTTP, "arguments": { "hosts": ["*"] }, "reason": { "en": "Connect to model endpoints" } }
                    ]
                },
                {
                    "id": "helper",
                    "kind": "service",
                    "entry": "helper.js",
                    "exported": true,
                    "capabilities": [
                        { "id": CAP_IO_HTTP, "arguments": { "hosts": ["*"] }, "reason": { "en": "Connect to model endpoints" } }
                    ]
                }
            ]
        }
    });

    let space_a_hex = hex::encode(space_a.as_bytes());
    let space_b_hex = hex::encode(space_b.as_bytes());
    let backend_a = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space_a);
    let backend_b = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space_b);
    write_space_app(
        &backend_a,
        app_id,
        &pkg_v1,
        &[
            ("ui.html", b"<html>v1-A</html>"),
            ("helper.js", b"// helper"),
        ],
    )
    .await;
    write_space_app(
        &backend_b,
        app_id,
        &pkg_v1,
        &[
            ("ui.html", b"<html>v1-B</html>"),
            ("helper.js", b"// helper"),
        ],
    )
    .await;

    // Sync package bytes in Space A to Bob.
    alice
        .fabric
        .sync_with_peer(bob.endpoint, space_a.default_domain())
        .await
        .expect("sync pkg to bob");
    bob.fabric
        .sync_with_peer(alice.endpoint, space_a.default_domain())
        .await
        .expect("bob pull pkg");

    let cfg_cap = "fs:mount:rw:/data/.config/alice-tool".to_owned();
    let caps = vec![
        cfg_cap.clone(),
        GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any)).to_key(),
    ];
    alice
        .pm
        .install_from_source(
            Some(space_a),
            &format!("/data/apps/{app_id}"),
            caps.clone(),
            vec![SpaceMountBindingInput {
                capability_key: cfg_cap.clone(),
                binding: SpaceBindingInfo::Selected {
                    space_hexes: vec![space_a_hex.clone()],
                },
            }],
            1_000,
        )
        .await
        .expect("alice install A");
    alice
        .pm
        .install_from_source(
            Some(space_b),
            &format!("/data/apps/{app_id}"),
            caps.clone(),
            vec![SpaceMountBindingInput {
                capability_key: cfg_cap.clone(),
                binding: SpaceBindingInfo::Selected {
                    space_hexes: vec![space_b_hex.clone()],
                },
            }],
            1_000,
        )
        .await
        .expect("alice install B");
    bob.pm
        .install_from_source(
            Some(space_a),
            &format!("/data/apps/{app_id}"),
            caps.clone(),
            vec![SpaceMountBindingInput {
                capability_key: cfg_cap.clone(),
                binding: SpaceBindingInfo::Selected {
                    space_hexes: vec![space_a_hex.clone()],
                },
            }],
            1_000,
        )
        .await
        .expect("bob install A");

    let alice_wb = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("alice wb");
    let bob_wb = bob
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("bob wb");

    let (alice_a_ui, _) = alice
        .pm
        .spawn_instance(
            alice_wb.pid,
            Some(&space_a_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("alice A ui");
    let alice_a_ui = alice_a_ui.expect("alice A ui launched");
    let (alice_a_helper_pid, _) = alice
        .pm
        .ensure_service_unit_running(Some(&space_a_hex), app_id, "helper")
        .await
        .expect("alice A helper");
    let (alice_b_ui, _) = alice
        .pm
        .spawn_instance(
            alice_wb.pid,
            Some(&space_b_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("alice B ui");
    let alice_b_ui = alice_b_ui.expect("alice B ui launched");
    let (bob_a_ui, _) = bob
        .pm
        .spawn_instance(
            bob_wb.pid,
            Some(&space_a_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("bob A ui");
    let bob_a_ui = bob_a_ui.expect("bob A ui launched");

    // 1. Static "*" allows public HTTPS, but loopback ALWAYS requires explicit runtime approval.
    let port_443 = std::num::NonZeroU16::new(443).expect("nz");
    let port_11434 = std::num::NonZeroU16::new(11434).expect("nz");
    assert_eq!(
        alice
            .pm
            .check_process_http_target(
                alice_a_ui.pid,
                space_os::runtime_services::grants::HttpEndpointScheme::Https,
                "api.openai.com",
                port_443,
            )
            .await
            .expect("check public https"),
        HttpHostPolicyDecision::Allowed {
            is_explicit_loopback: false
        }
    );
    assert!(matches!(
        alice
            .pm
            .check_process_http_target(
                alice_a_ui.pid,
                space_os::runtime_services::grants::HttpEndpointScheme::Http,
                "127.0.0.1",
                port_11434,
            )
            .await
            .expect("check loopback"),
        HttpHostPolicyDecision::RequiresApproval { port, .. } if port == port_11434
    ));
    // Non-canonical WHATWG IPv4 literals (octal, hex, shortened, decimal integer)
    // MUST also require runtime approval even when static hosts includes "*".
    for disguised in [
        "0177.0.0.1",
        "012.0.0.1",
        "127.1",
        "10.1",
        "0x7f000001",
        "2130706433",
    ] {
        assert!(
            matches!(
                alice
                    .pm
                    .check_process_http_target(
                        alice_a_ui.pid,
                        space_os::runtime_services::grants::HttpEndpointScheme::Https,
                        disguised,
                        port_443,
                    )
                    .await
                    .expect("check disguised ipv4"),
                HttpHostPolicyDecision::RequiresApproval { .. }
            ),
            "non-canonical private/loopback IPv4 '{disguised}' must never match static '*'"
        );
    }

    // Approve http://127.0.0.1:11434 ONLY for (Alice, Space A, u.alice.tool, ui) via GrantStore.
    let loopback_target = space_os::runtime_services::model::PermissionTargetInput::HttpEndpoint {
        scheme: space_os::runtime_services::model::HttpSchemeKind::Http,
        host: "127.0.0.1".to_owned(),
        port: port_11434,
    };
    let prepared = alice
        .pm
        .permissions_prepare_request(alice_a_ui.pid, &loopback_target)
        .await
        .expect("prepare loopback approval");
    let approval_id = prepared.approval_id.expect("requires host approval ticket");
    alice
        .pm
        .permissions_commit_approval(
            alice_a_ui.pid,
            &approval_id,
            space_os::runtime_services::model::PermissionDecisionKind::GrantPersistent,
            None,
        )
        .await
        .expect("commit loopback approval");
    assert_eq!(
        alice
            .pm
            .check_process_http_target(
                alice_a_ui.pid,
                space_os::runtime_services::grants::HttpEndpointScheme::Http,
                "127.0.0.1",
                port_11434,
            )
            .await
            .expect("alice A ui allowed"),
        HttpHostPolicyDecision::Allowed {
            is_explicit_loopback: true
        }
    );

    // Cross-Space isolation: Alice in Space B MUST NOT inherit approval!
    assert!(matches!(
        alice
            .pm
            .check_process_http_target(
                alice_b_ui.pid,
                space_os::runtime_services::grants::HttpEndpointScheme::Http,
                "127.0.0.1",
                port_11434,
            )
            .await
            .expect("alice B ui check"),
        HttpHostPolicyDecision::RequiresApproval { .. }
    ));
    // Cross-Unit isolation: Same package `helper` unit in Space A MUST NOT inherit `ui` approval!
    assert!(matches!(
        alice
            .pm
            .check_process_http_target(
                alice_a_helper_pid,
                space_os::runtime_services::grants::HttpEndpointScheme::Http,
                "127.0.0.1",
                port_11434,
            )
            .await
            .expect("alice A helper check"),
        HttpHostPolicyDecision::RequiresApproval { .. }
    ));
    // Cross-Account isolation: Bob in Space A MUST NOT inherit Alice's approval!
    assert!(matches!(
        bob.pm
            .check_process_http_target(
                bob_a_ui.pid,
                space_os::runtime_services::grants::HttpEndpointScheme::Http,
                "127.0.0.1",
                port_11434,
            )
            .await
            .expect("bob A ui check"),
        HttpHostPolicyDecision::RequiresApproval { .. }
    ));

    // 2. Unit-private `/var` isolation across Units and Accounts!
    let draft_path = FsPath::parse("/var/secret-draft.txt").expect("p");
    alice
        .pm
        .process(alice_a_ui.pid)
        .expect("proc")
        .namespace
        .write(&draft_path, b"alice-ui-only-draft")
        .await
        .expect("alice ui write /var");
    assert_eq!(
        alice
            .pm
            .process(alice_a_helper_pid)
            .expect("helper")
            .namespace
            .read(&draft_path)
            .await
            .expect_err("exported helper unit must not read ui unit's /var"),
        FsError::NotFound
    );
    assert_eq!(
        bob.pm
            .process(bob_a_ui.pid)
            .expect("bob")
            .namespace
            .read(&draft_path)
            .await
            .expect_err("bob must not read alice's /var"),
        FsError::NotFound
    );

    // 3. SpaceBinding isolation across Spaces AND continuity across PackageRevision upgrades!
    let data_file_a = FsPath::parse(&format!(
        "/spaces/{space_a_hex}/data/.config/alice-tool/state.json"
    ))
    .expect("p");
    alice
        .pm
        .process(alice_a_ui.pid)
        .expect("proc")
        .namespace
        .write(&data_file_a, b"{\"space\":\"A\"}")
        .await
        .expect("write config in A");
    assert_eq!(
        alice
            .pm
            .process(alice_b_ui.pid)
            .expect("proc B")
            .namespace
            .read(&data_file_a)
            .await
            .expect_err("Space B package bound only to Space B must not read Space A"),
        FsError::NotFound
    );

    // Upgrade package in Space A to v2 -> produces new PackageRevision while config stays continuous!
    let pkg_v2 = serde_json::json!({
        "name": app_id,
        "version": "2.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Alice Tool" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "ui.html",
                    "capabilities": [
                        { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/.config/alice-tool", "mode": "rw" }, "reason": { "en": "Store app settings" } },
                        { "id": CAP_IO_HTTP, "arguments": { "hosts": ["*"] }, "reason": { "en": "Connect to model endpoints" } }
                    ]
                }
            ]
        }
    });
    write_space_app(
        &backend_a,
        app_id,
        &pkg_v2,
        &[("ui.html", b"<html>v2-A</html>")],
    )
    .await;
    alice
        .pm
        .install_from_source(
            Some(space_a),
            &format!("/data/apps/{app_id}"),
            vec![
                cfg_cap.clone(),
                GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any)).to_key(),
            ],
            vec![SpaceMountBindingInput {
                capability_key: cfg_cap,
                binding: SpaceBindingInfo::Selected {
                    space_hexes: vec![space_a_hex.clone()],
                },
            }],
            2_000,
        )
        .await
        .expect("upgrade to v2");
    let (alice_a_v2, _) = alice
        .pm
        .spawn_instance(
            alice_wb.pid,
            Some(&space_a_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn v2");
    let alice_a_v2 = alice_a_v2.expect("v2 launched");
    assert_ne!(
        alice_a_ui.tree_hash_hex, alice_a_v2.tree_hash_hex,
        "upgrade must advance PackageRevision"
    );
    assert_eq!(alice_a_v2.entry_html, "<html>v2-A</html>");
    let persisted_data = alice
        .pm
        .process(alice_a_v2.pid)
        .expect("v2 proc")
        .namespace
        .read(&data_file_a)
        .await
        .expect("v2 must retain Space A config access");
    assert_eq!(persisted_data, b"{\"space\":\"A\"}");

    // Killing old process invalidates its pid (no stale execution after account switch / kill).
    let _ = alice.pm.kill_process(alice_a_v2.pid);
    assert!(
        alice
            .pm
            .check_process_http_target(
                alice_a_v2.pid,
                space_os::runtime_services::grants::HttpEndpointScheme::Https,
                "api.openai.com",
                port_443,
            )
            .await
            .is_err()
    );
}

/// Verifies two-root cryptographic WritePolicy boundaries (`DomainRoot(ManagersOnly)` ->
/// `{ data/(DomainEditors), .meta/(ManagersOnly) }`), `/spaces/<hex>/data` jailing away from
/// `/.meta`, deterministic arrival-order-independent directory convergence on offline concurrent
/// `mkdir("/data/Chats")`, and `SpaceBinding` hot-remount with `mount_revocation_epoch` bumps.
#[tokio::test]
async fn two_root_cryptographic_isolation_offline_mkdir_convergence_and_space_binding_hot_remount()
{
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(102, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 20, 120, 20).await;
    let bob = boot_harness(&hub, Arc::clone(&env), 21, 121, 21).await;
    let carol = boot_harness(&hub, Arc::clone(&env), 22, 122, 22).await;

    let space = SpaceId::from_bytes([0x33; 32]);
    let space_b = SpaceId::from_bytes([0x34; 32]);
    let space_hex = hex::encode(space.as_bytes());
    let space_b_hex = hex::encode(space_b.as_bytes());
    let domain = space.default_domain();
    init_space(
        &alice,
        space,
        "TwoRoot Space",
        vec![
            (bob.user.user_id(), GrantableRole::Manager),
            (carol.user.user_id(), GrantableRole::Editor),
        ],
        [3; 32],
    )
    .await
    .expect("init space");
    init_space(&alice, space_b, "Second Space", vec![], [4; 32])
        .await
        .expect("init space_b");

    share_domain_to_peers(&alice, &[&bob, &carol], domain).await;
    bob.fabric.add_peer(carol.endpoint);
    carol.fabric.add_peer(bob.endpoint);

    // 1. Cryptographic boundary on `DomainRoot(ManagersOnly)`:
    //    Ordinary Editor (Carol) CANNOT create a fake `.meta`, create any top-level entry under `/`,
    //    delete/rename `data` or `.meta`, or write `/.meta/info.json` — rejected cryptographically!
    let carol_backend = SpaceFsBackend::for_space(Arc::clone(&carol.facade), space);
    assert_eq!(
        carol_backend
            .mkdir(&FsPath::parse("/rogue-root").expect("p"))
            .await
            .expect_err("editor must be rejected on ManagersOnly DomainRoot"),
        FsError::PermissionDenied
    );
    assert_eq!(
        carol_backend
            .write(&FsPath::parse("/.meta/info.json").expect("p"), b"{}")
            .await
            .expect_err("editor must be rejected writing ManagersOnly .meta/info.json"),
        FsError::PermissionDenied
    );
    assert!(
        carol_backend
            .remove(&FsPath::parse("/.meta").expect("p"))
            .await
            .is_err(),
        "editor must not remove .meta"
    );
    assert_eq!(
        carol_backend
            .rename(
                &FsPath::parse("/data").expect("p"),
                &FsPath::parse("/data-hijack").expect("p"),
            )
            .await
            .expect_err("editor must not rename data"),
        FsError::PermissionDenied
    );
    // Even if a modified client bypasses FS and appends directly to `DomainRoot` in peer-fabric,
    // `DomainRoot`'s cryptographic `ManagersOnly` write policy rejects the Editor!
    let domain_root = carol
        .facade
        .domain_info(domain)
        .await
        .expect("domain info")
        .expect("exists")
        .domain_roots[0];
    let fake_claim = peer_fabric::SubkeyClaimV1 {
        owner_user: carol.user.user_id(),
        nonce: [0x99; 32],
    };
    let fake_op = space_os::projectors::DirOpV1::CreateEntry {
        entry_subkey: fake_claim,
        name: space_os::projectors::DirEntryName::parse(".meta").expect("name"),
        target_domain: domain,
        target_object: peer_fabric::ObjectId::from_bytes([0x88; 32]),
        kind: space_os::projectors::NodeKind::Dir,
        flags: space_os::projectors::NodeFlags::NONE,
    };
    let root_recs = carol
        .facade
        .list_object_records(domain, domain_root)
        .await
        .expect("root recs");
    let valid_parent =
        peer_fabric::BoundedCanonicalSet::singleton(root_recs[0].record_id).expect("parent");
    let raw_err = carol
        .facade
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: domain_root,
            parents: valid_parent,
            payload: peer_fabric::RecordPayloadV1::Inline(
                peer_fabric::InlinePayload::new(
                    peer_fabric::WireValue::to_canonical_bytes(&fake_op),
                )
                .expect("inline"),
            ),
            subkey: Some(fake_claim),
            retained_refs: peer_fabric::BoundedCanonicalSet::empty(),
        })
        .await
        .expect_err("modified-client Editor appending fake .meta directly to DomainRoot MUST fail cryptographically");
    assert!(
        matches!(raw_err, peer_fabric::FabricError::Unauthorized)
            || format!("{raw_err:?}").contains("Unauthorized")
            || format!("{raw_err:?}").contains("WritePolicy"),
        "expected cryptographic write-policy rejection from peer-fabric, got {raw_err:?}"
    );

    // 2. Process mounting `fs:mount("/data", rw)` with `SpaceBinding::Selected([space])`:
    //    sees `/spaces/<hex>/data`, cannot escape to `/.meta`, and cannot see `space_b` until
    //    hot-updated to `SpaceBinding::All`!
    let files_app_id = "org.example.filesviewer";
    let alice_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space);
    let alice_backend_b = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space_b);
    alice_backend_b
        .write(&FsPath::parse("/data/secret-b.txt").expect("p"), b"only-b")
        .await
        .expect("write space_b file");
    write_space_app(
        &alice_backend,
        files_app_id,
        &serde_json::json!({
            "name": files_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "FilesViewer" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_FS_MOUNT,
                        "arguments": {
                            "path": "/data",
                            "mode": "rw"
                        },
                        "reason": { "en": "Browse space files" }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>files</html>")],
    )
    .await;
    alice
        .pm
        .install_from_source(
            Some(space),
            &format!("/data/apps/{files_app_id}"),
            vec!["fs:mount:rw:/data".to_owned()],
            vec![SpaceMountBindingInput {
                capability_key: "fs:mount:rw:/data".to_owned(),
                binding: SpaceBindingInfo::Selected {
                    space_hexes: vec![space_hex.clone()],
                },
            }],
            1_000,
        )
        .await
        .expect("install files viewer");
    let wb = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("wb");
    let (fv, _) = alice
        .pm
        .spawn_instance(
            wb.pid,
            Some(&space_hex),
            files_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn files viewer");
    let fv = fv.expect("files viewer launched");
    let fv_proc = alice.pm.process(fv.pid).expect("proc");
    fv_proc
        .namespace
        .write(
            &FsPath::parse(&format!("/spaces/{space_hex}/data/hello.txt")).expect("p"),
            b"in-data",
        )
        .await
        .expect("write /spaces/<hex>/data/hello.txt");
    assert_eq!(
        alice_backend
            .read(&FsPath::parse("/data/hello.txt").expect("p"))
            .await
            .expect("landed in /data"),
        b"in-data"
    );
    // Jailed away from `/.meta` and away from unbound `space_b`!
    assert_eq!(
        fv_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{space_hex}/.meta/info.json")).expect("p"))
            .await
            .expect_err("/data mount must never expose /.meta"),
        FsError::NotFound
    );
    assert_eq!(
        fv_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{space_b_hex}/data/secret-b.txt")).expect("p"))
            .await
            .expect_err("Selected([space]) binding must not mount space_b"),
        FsError::NotFound
    );

    // Hot-expand SpaceBinding from Selected([space]) -> All, then narrow back -> epoch bumps!
    let pkg_ref_key = fv_proc.package_ref.canonical_key();
    alice
        .pm
        .permissions_set_by_host(
            &pkg_ref_key,
            "main",
            &PermissionTargetInput::Capability {
                key: "fs:mount:rw:/data".to_owned(),
            },
            PermissionDecisionKind::GrantPersistent,
            Some(&SpaceBindingInfo::All),
        )
        .await
        .expect("hot expand binding to All");
    assert_eq!(
        fv_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{space_b_hex}/data/secret-b.txt")).expect("p"))
            .await
            .expect("All binding mounts space_b immediately"),
        b"only-b"
    );
    let epoch_before = fv_proc.namespace.mount_revocation_epoch();
    alice
        .pm
        .permissions_set_by_host(
            &pkg_ref_key,
            "main",
            &PermissionTargetInput::Capability {
                key: "fs:mount:rw:/data".to_owned(),
            },
            PermissionDecisionKind::GrantPersistent,
            Some(&SpaceBindingInfo::Selected {
                space_hexes: vec![space_hex.clone()],
            }),
        )
        .await
        .expect("hot narrow binding back to Selected([space])");
    assert!(
        fv_proc.namespace.mount_revocation_epoch() > epoch_before,
        "narrowing SpaceBinding must bump mount_revocation_epoch"
    );
    assert_eq!(
        fv_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{space_b_hex}/data/secret-b.txt")).expect("p"))
            .await
            .expect_err("narrowed SpaceBinding must immediately unmount space_b"),
        FsError::NotFound
    );

    // 2b. Deep `/data/.config/<app>` mount lazily materializes parent directories on first write,
    //     while rejecting out-of-mount parent `mkdir` or sibling reads.
    let prefs_app_id = "org.example.prefs";
    write_space_app(
        &alice_backend,
        prefs_app_id,
        &serde_json::json!({
            "name": prefs_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Prefs" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_FS_MOUNT,
                        "arguments": {
                            "path": "/data/.config/workbench",
                            "mode": "rw"
                        },
                        "reason": { "en": "Persist app preferences" }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>prefs</html>")],
    )
    .await;
    alice
        .pm
        .install_from_source(
            Some(space),
            &format!("/data/apps/{prefs_app_id}"),
            vec!["fs:mount:rw:/data/.config/workbench".to_owned()],
            vec![SpaceMountBindingInput {
                capability_key: "fs:mount:rw:/data/.config/workbench".to_owned(),
                binding: SpaceBindingInfo::Selected {
                    space_hexes: vec![space_hex.clone()],
                },
            }],
            1_001,
        )
        .await
        .expect("install prefs app");
    let (prefs_inst, _) = alice
        .pm
        .spawn_instance(
            wb.pid,
            Some(&space_hex),
            prefs_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn prefs app");
    let prefs_proc = alice
        .pm
        .process(prefs_inst.expect("prefs instance").pid)
        .expect("prefs proc");
    // Out-of-mount parent mkdir MUST fail: `/data/.config` is only a synthetic read-only parent
    // path above the app's `/data/.config/workbench` mount.
    assert_eq!(
        prefs_proc
            .namespace
            .mkdir(&FsPath::parse(&format!("/spaces/{space_hex}/data/.config")).expect("p"))
            .await
            .expect_err("parent /data/.config is outside /data/.config/workbench mount"),
        FsError::ReadOnly
    );
    // Direct first write inside `/data/.config/workbench` succeeds via lazy subtree creation.
    let prefs_payload = br#"{"schemaVersion":1,"spaceOrder":{"order":[],"updatedAtMs":1}}"#;
    prefs_proc
        .namespace
        .write(
            &FsPath::parse(&format!(
                "/spaces/{space_hex}/data/.config/workbench/prefs.json"
            ))
            .expect("p"),
            prefs_payload,
        )
        .await
        .expect("first direct write inside lazy /data/.config/workbench mount must succeed");
    assert_eq!(
        prefs_proc
            .namespace
            .read(
                &FsPath::parse(&format!(
                    "/spaces/{space_hex}/data/.config/workbench/prefs.json"
                ))
                .expect("p"),
            )
            .await
            .expect("read back lazy prefs.json"),
        prefs_payload
    );
    assert_eq!(
        alice_backend
            .read(&FsPath::parse("/data/.config/workbench/prefs.json").expect("p"))
            .await
            .expect("prefs.json materialized under Space /data/.config/workbench"),
        prefs_payload
    );
    assert_eq!(
        prefs_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{space_hex}/data/hello.txt")).expect("p"))
            .await
            .expect_err("subtree mount must remain jailed away from sibling /data files"),
        FsError::NotFound
    );

    // Editor (Carol) CAN write in `/data`, CANNOT delete Manager's `/data/apps` (`SubkeyAuthorOnly`)!
    alice
        .fabric
        .sync_with_peer(carol.endpoint, domain)
        .await
        .expect("alice sync carol");
    carol
        .fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("carol sync alice");
    assert_eq!(
        carol_backend
            .rename(
                &FsPath::parse("/data/apps").expect("p"),
                &FsPath::parse("/data/apps-hijack").expect("p"),
            )
            .await
            .expect_err("editor must be rejected renaming manager-owned /data/apps"),
        FsError::PermissionDenied
    );
    assert_eq!(
        carol_backend
            .mkdir(&FsPath::parse("/data/apps/evil").expect("p"))
            .await
            .expect_err("editor must be rejected writing inside ManagersOnly /data/apps"),
        FsError::PermissionDenied
    );
    carol_backend
        .write(&FsPath::parse("/data/carol-note.txt").expect("p"), b"ok")
        .await
        .expect("editor writes inside /data");

    // 3. Offline concurrent `mkdir("/data/Chats")` between Alice and Bob converges deterministically
    //    across all three peers with zero `Conflict` lockout!
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    hub.set_partition(bob.endpoint, carol.endpoint, true);

    let bob_backend = SpaceFsBackend::for_space(Arc::clone(&bob.facade), space);
    alice_backend
        .mkdir(&FsPath::parse("/data/Chats").expect("p"))
        .await
        .expect("alice offline mkdir Chats");
    alice_backend
        .write(
            &FsPath::parse("/data/Chats/from-alice.txt").expect("p"),
            b"alice-msg",
        )
        .await
        .expect("alice write");
    bob_backend
        .mkdir(&FsPath::parse("/data/Chats").expect("p"))
        .await
        .expect("bob offline mkdir Chats");
    bob_backend
        .write(
            &FsPath::parse("/data/Chats/from-bob.txt").expect("p"),
            b"bob-msg",
        )
        .await
        .expect("bob write");

    // Heal network & sync all three peers in opposite orders.
    hub.set_partition(alice.endpoint, bob.endpoint, false);
    hub.set_partition(alice.endpoint, carol.endpoint, false);
    hub.set_partition(bob.endpoint, carol.endpoint, false);

    alice
        .fabric
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice sync bob");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("bob sync alice");
    carol
        .fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("carol sync alice");
    carol
        .fabric
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("carol sync bob");

    let chats_path = FsPath::parse("/data/Chats").expect("p");
    let alice_stat = alice_backend
        .stat(&chats_path)
        .await
        .expect("alice resolves Chats deterministically");
    let bob_stat = bob_backend
        .stat(&chats_path)
        .await
        .expect("bob resolves Chats deterministically");
    let carol_stat = carol_backend
        .stat(&chats_path)
        .await
        .expect("carol resolves Chats deterministically");
    assert_eq!(alice_stat.resource_hex, bob_stat.resource_hex);
    assert_eq!(alice_stat.resource_hex, carol_stat.resource_hex);
    let chats_entries: std::collections::BTreeSet<String> = alice_backend
        .readdir(&chats_path)
        .await
        .expect("alice readdir converged sibling Chats dir")
        .into_iter()
        .map(|e| e.name.into_string())
        .collect();
    assert!(
        chats_entries.contains("from-alice.txt") && chats_entries.contains("from-bob.txt"),
        "readdir across concurrent sibling dirs must preserve entries from both forks, got {chats_entries:?}"
    );

    // 4. Offline concurrent `create_log("/data/Chats/general/messages")` + offline appends
    //    between Alice and Bob MUST converge without `Conflict`, preserve BOTH offline messages
    //    on `read_log`, allow `mutate_log` on events in non-primary sibling logs, and converge
    //    subsequent `append_log` calls onto a single canonical primary log!
    alice_backend
        .mkdir(&FsPath::parse("/data/Chats/general").expect("p"))
        .await
        .expect("alice mkdir general");
    for (a, b) in [
        (&alice, &bob),
        (&bob, &alice),
        (&carol, &alice),
        (&carol, &bob),
    ] {
        a.fabric
            .sync_with_peer(b.endpoint, domain)
            .await
            .expect("sync general dir");
    }

    hub.set_partition(alice.endpoint, bob.endpoint, true);
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    hub.set_partition(bob.endpoint, carol.endpoint, true);

    let msg_log = FsPath::parse("/data/Chats/general/messages").expect("p");
    alice_backend
        .create_log(&msg_log, space_fs::FsLogFlags::default())
        .await
        .expect("alice offline create_log");
    let alice_ev = alice_backend
        .append_log(&msg_log, b"offline-from-alice")
        .await
        .expect("alice offline append");

    bob_backend
        .create_log(&msg_log, space_fs::FsLogFlags::default())
        .await
        .expect("bob offline create_log");
    let bob_ev = bob_backend
        .append_log(&msg_log, b"offline-from-bob")
        .await
        .expect("bob offline append");

    // Also verify concurrent creation of regular Files STILL fails closed with `FsError::Conflict`.
    let regular_file = FsPath::parse("/data/Chats/general/note.txt").expect("p");
    alice_backend
        .write(&regular_file, b"alice-file")
        .await
        .expect("alice offline file");
    bob_backend
        .write(&regular_file, b"bob-file")
        .await
        .expect("bob offline file");

    hub.set_partition(alice.endpoint, bob.endpoint, false);
    hub.set_partition(alice.endpoint, carol.endpoint, false);
    hub.set_partition(bob.endpoint, carol.endpoint, false);

    alice
        .fabric
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("alice sync bob log");
    bob.fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("bob sync alice log");
    carol
        .fabric
        .sync_with_peer(alice.endpoint, domain)
        .await
        .expect("carol sync alice log");
    carol
        .fabric
        .sync_with_peer(bob.endpoint, domain)
        .await
        .expect("carol sync bob log");

    // Regular File sibling conflict MUST still fail closed with Conflict.
    assert_eq!(
        alice_backend
            .read(&regular_file)
            .await
            .expect_err("concurrent file creation must remain Conflict"),
        FsError::Conflict
    );

    // AppendLog sibling convergence: ALL 3 peers read BOTH offline messages in identical order!
    let alice_page = alice_backend
        .read_log(&msg_log, None, 50, space_fs::FsLogReadDirection::Forward)
        .await
        .expect("alice read merged log");
    let bob_page = bob_backend
        .read_log(&msg_log, None, 50, space_fs::FsLogReadDirection::Forward)
        .await
        .expect("bob read merged log");
    let carol_page = carol_backend
        .read_log(&msg_log, None, 50, space_fs::FsLogReadDirection::Forward)
        .await
        .expect("carol read merged log");
    assert_eq!(alice_page.events.len(), 2);
    assert_eq!(alice_page.events, bob_page.events);
    assert_eq!(alice_page.events, carol_page.events);
    let bodies: std::collections::BTreeSet<Vec<u8>> = alice_page
        .events
        .iter()
        .filter_map(|e| match &e.content {
            space_fs::FsLogEventContent::Active(b) => Some(b.clone()),
            space_fs::FsLogEventContent::Redacted => None,
        })
        .collect();
    assert!(bodies.contains(b"offline-from-alice".as_slice()));
    assert!(bodies.contains(b"offline-from-bob".as_slice()));

    // Mutate BOTH events (one is guaranteed to live in the non-primary sibling log!) + append post-sync.
    alice_backend
        .mutate_log(
            &msg_log,
            &alice_ev.subkey_owner_hex,
            &alice_ev.subkey_nonce_hex,
            &alice_ev.active_record_hexes,
            space_fs::FsLogMutationOp::Edit(b"edited-alice".to_vec()),
        )
        .await
        .expect("alice mutate own offline event");
    bob_backend
        .mutate_log(
            &msg_log,
            &bob_ev.subkey_owner_hex,
            &bob_ev.subkey_nonce_hex,
            &bob_ev.active_record_hexes,
            space_fs::FsLogMutationOp::Edit(b"edited-bob".to_vec()),
        )
        .await
        .expect("bob mutate own offline event");
    carol_backend
        .append_log(&msg_log, b"post-sync-from-carol")
        .await
        .expect("carol append post-sync");

    for (a, b) in [
        (&alice, &bob),
        (&alice, &carol),
        (&bob, &alice),
        (&bob, &carol),
        (&carol, &alice),
        (&carol, &bob),
    ] {
        a.fabric
            .sync_with_peer(b.endpoint, domain)
            .await
            .expect("sync post-mutation");
    }

    let final_alice = alice_backend
        .read_log(&msg_log, None, 50, space_fs::FsLogReadDirection::Forward)
        .await
        .expect("final alice read");
    let final_bob = bob_backend
        .read_log(&msg_log, None, 50, space_fs::FsLogReadDirection::Forward)
        .await
        .expect("final bob read");
    let final_carol = carol_backend
        .read_log(&msg_log, None, 50, space_fs::FsLogReadDirection::Forward)
        .await
        .expect("final carol read");
    assert_eq!(final_alice.events.len(), 3);
    assert_eq!(final_alice.events, final_bob.events);
    assert_eq!(final_alice.events, final_carol.events);
    let final_bodies: std::collections::BTreeSet<Vec<u8>> = final_alice
        .events
        .iter()
        .filter_map(|e| match &e.content {
            space_fs::FsLogEventContent::Active(b) => Some(b.clone()),
            space_fs::FsLogEventContent::Redacted => None,
        })
        .collect();
    assert!(final_bodies.contains(b"edited-alice".as_slice()));
    assert!(final_bodies.contains(b"edited-bob".as_slice()));
    assert!(final_bodies.contains(b"post-sync-from-carol".as_slice()));

    // 4b. Multi-level offline concurrent directory + log creation (`/data/NestedChat/general/messages`)
    //     MUST carry intermediate directory siblings through `walk_with_siblings` so offline messages
    //     written inside a losing parent directory fork are NEVER orphaned after convergence.
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    hub.set_partition(bob.endpoint, carol.endpoint, true);

    let nested_root = FsPath::parse("/data/NestedChat").expect("p");
    let nested_gen = FsPath::parse("/data/NestedChat/general").expect("p");
    let nested_log = FsPath::parse("/data/NestedChat/general/messages").expect("p");
    for (backend, body) in [
        (&alice_backend, b"nested-from-alice".as_slice()),
        (&bob_backend, b"nested-from-bob".as_slice()),
    ] {
        backend.mkdir(&nested_root).await.expect("nested root");
        backend.mkdir(&nested_gen).await.expect("nested general");
        backend
            .create_log(&nested_log, space_fs::FsLogFlags::default())
            .await
            .expect("nested log");
        backend
            .append_log(&nested_log, body)
            .await
            .expect("nested append");
    }

    hub.set_partition(alice.endpoint, bob.endpoint, false);
    hub.set_partition(alice.endpoint, carol.endpoint, false);
    hub.set_partition(bob.endpoint, carol.endpoint, false);
    for (a, b) in [
        (&alice, &bob),
        (&bob, &alice),
        (&carol, &alice),
        (&carol, &bob),
    ] {
        a.fabric
            .sync_with_peer(b.endpoint, domain)
            .await
            .expect("sync nested concurrent chat init");
    }

    for (label, backend) in [
        ("alice", &alice_backend),
        ("bob", &bob_backend),
        ("carol", &carol_backend),
    ] {
        let page = backend
            .read_log(&nested_log, None, 50, space_fs::FsLogReadDirection::Forward)
            .await
            .expect("read nested merged log");
        let nested_bodies: std::collections::BTreeSet<Vec<u8>> = page
            .events
            .iter()
            .filter_map(|e| match &e.content {
                space_fs::FsLogEventContent::Active(b) => Some(b.clone()),
                space_fs::FsLogEventContent::Redacted => None,
            })
            .collect();
        assert_eq!(
            nested_bodies.len(),
            2,
            "{label} must see BOTH messages across forked parent directories, got {nested_bodies:?}"
        );
        assert!(nested_bodies.contains(b"nested-from-alice".as_slice()));
        assert!(nested_bodies.contains(b"nested-from-bob".as_slice()));
    }

    // Verify k-way incremental pagination (`limit = 1`) in BOTH Forward and Backward directions
    // across concurrent offline sibling logs converges identically to the full merged order.
    for (name, backend) in [
        ("alice", &alice_backend),
        ("bob", &bob_backend),
        ("carol", &carol_backend),
    ] {
        let mut fwd_events = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..10 {
            let page = backend
                .read_log(
                    &msg_log,
                    cursor.as_deref(),
                    1,
                    space_fs::FsLogReadDirection::Forward,
                )
                .await
                .expect("forward sibling page");
            fwd_events.extend(page.events);
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert!(
            cursor.is_none(),
            "{name}: forward sibling pagination must terminate"
        );
        assert_eq!(
            fwd_events, final_alice.events,
            "{name}: forward limit=1 sibling pagination must match full order"
        );

        let mut bwd_events = Vec::new();
        let mut bwd_cursor: Option<String> = None;
        for _ in 0..10 {
            let page = backend
                .read_log(
                    &msg_log,
                    bwd_cursor.as_deref(),
                    1,
                    space_fs::FsLogReadDirection::Backward,
                )
                .await
                .expect("backward sibling page");
            bwd_events.extend(page.events);
            bwd_cursor = page.next_cursor;
            if bwd_cursor.is_none() {
                break;
            }
        }
        assert!(
            bwd_cursor.is_none(),
            "{name}: backward sibling pagination must terminate"
        );
        bwd_events.reverse();
        assert_eq!(
            bwd_events, final_alice.events,
            "{name}: backward limit=1 sibling pagination reversed must match full order"
        );
    }
}

/// Verifies strict package.json validation rules and permission-set expansion blocking
/// during `update_if_not_expanded`.
#[tokio::test]
async fn package_json_validation_and_permission_hash_expansion_guard() {
    // 1. Unknown field rejection (deny_unknown_fields).
    let with_unknown = serde_json::json!({
        "name": "org.example.bad",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Bad" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "bogusField": true
        }
    });
    assert!(
        AppManifest::parse_validated(with_unknown.to_string().as_bytes(), "org.example.bad")
            .is_err()
    );

    // 2. Deprecated `accent` field rejected.
    let with_accent = serde_json::json!({
        "name": "org.example.accent",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Accent" },
            "icon": "assets/icon.webp",
            "accent": "#ff0000",
            "entry": "index.html"
        }
    });
    assert!(
        AppManifest::parse_validated(with_accent.to_string().as_bytes(), "org.example.accent")
            .is_err()
    );

    // 3. Missing or unsafe icon rejected.
    for bad_icon in [
        "../escape.svg",
        "https://cdn.example/icon.webp",
        "icon.html",
        "",
    ] {
        let pkg = serde_json::json!({
            "name": "org.example.badicon",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "BadIcon" },
                "icon": bad_icon,
                "entry": "index.html"
            }
        });
        assert!(
            AppManifest::parse_validated(pkg.to_string().as_bytes(), "org.example.badicon")
                .is_err(),
            "icon '{bad_icon}' must be rejected"
        );
    }

    // 4. Tier 2 capability missing non-empty reason rejected.
    let missing_reason = serde_json::json!({
        "name": "org.example.noreason",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "NoReason" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [{ "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] } }]
        }
    });
    assert!(
        AppManifest::parse_validated(
            missing_reason.to_string().as_bytes(),
            "org.example.noreason"
        )
        .is_err()
    );

    // 5. Headless units forbidden from UI/WM caps and subject to timing quotas.
    let headless_wm = serde_json::json!({
        "name": "org.example.headlesswm",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "HeadlessWm" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "svc",
                "kind": "service",
                "entry": "svc.js",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Try hijack WM" } }
                ]
            }]
        }
    });
    assert!(
        AppManifest::parse_validated(headless_wm.to_string().as_bytes(), "org.example.headlesswm")
            .is_err()
    );

    let fast_timer = serde_json::json!({
        "name": "org.example.fasttimer",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "FastTimer" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "tick",
                "kind": "oneshot",
                "entry": "tick.js",
                "triggers": [{ "kind": "timer", "intervalSecs": 60 }]
            }]
        }
    });
    assert!(
        AppManifest::parse_validated(fast_timer.to_string().as_bytes(), "org.example.fasttimer")
            .is_err()
    );

    let long_oneshot = serde_json::json!({
        "name": "org.example.longoneshot",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "LongOneshot" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "job",
                "kind": "oneshot",
                "entry": "job.js",
                "maxDurationSecs": 300
            }]
        }
    });
    assert!(
        AppManifest::parse_validated(
            long_oneshot.to_string().as_bytes(),
            "org.example.longoneshot"
        )
        .is_err()
    );

    let long_idle = serde_json::json!({
        "name": "org.example.longidle",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "LongIdle" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "svc",
                "kind": "service",
                "entry": "svc.js",
                "idleTimeoutSecs": 600
            }]
        }
    });
    assert!(
        AppManifest::parse_validated(long_idle.to_string().as_bytes(), "org.example.longidle")
            .is_err()
    );

    // 6. Permission-set expansion requires re-approval in `update_if_not_expanded`.
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(103, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 30, 130, 30).await;
    let personal = SpaceId::personal(h.user.user_id());
    let team = SpaceId::from_bytes([0x44; 32]);
    init_space(&h, personal, "Personal", vec![], [10; 32])
        .await
        .expect("personal");
    init_space(&h, team, "Team", vec![], [11; 32])
        .await
        .expect("team");
    let team_backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), team);
    let app_id = "org.example.permguard";

    let pkg_v1 = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "PermGuard" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "Fetch API" } }
            ]
        }
    });
    write_space_app(
        &team_backend,
        app_id,
        &pkg_v1,
        &[("index.html", b"<html>v1</html>")],
    )
    .await;
    let v1_out =
        h.pm.install_from_source(
            Some(team),
            &format!("/data/apps/{app_id}"),
            vec![
                GrantedCapability::Io(IoGrant::Http(
                    HttpHostPattern::parse("api.example.com").expect("host"),
                ))
                .to_key(),
            ],
            vec![],
            1_000,
        )
        .await
        .expect("install v1");
    let v1_hash = v1_out.summary.installed_hash_hex.expect("v1 hash");

    // Now v2 adds a new HTTP host (`evil.example.com`) -> permission surface widens!
    let pkg_v2 = serde_json::json!({
        "name": app_id,
        "version": "2.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "PermGuard" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com", "evil.example.com"] }, "reason": { "en": "Fetch API" } }
            ]
        }
    });
    write_space_app(
        &team_backend,
        app_id,
        &pkg_v2,
        &[("index.html", b"<html>v2</html>")],
    )
    .await;
    let team_hex = hex::encode(team.as_bytes());
    let v2_meta =
        h.pm.inspect_source_package(Some(&team_hex), &format!("/data/apps/{app_id}"))
            .await
            .expect("inspect v2");
    assert_ne!(v2_meta.source_hash_hex.as_deref(), Some(v1_hash.as_str()));

    let update_out =
        h.pm.update_if_not_expanded(Some(team), &format!("/data/apps/{app_id}"), 2_000)
            .await
            .expect("update_if_not_expanded");
    assert!(
        matches!(
            update_out.outcome,
            UpdateIfNotExpandedOutcome::ReapprovalRequired(_)
        ),
        "update_if_not_expanded MUST require re-approval when HTTP hosts widen"
    );

    // Local device MUST stay pinned on v1_hash because permission surface widened!
    let installed = h.pm.list_installed_packages().await.expect("list");
    let p = installed
        .iter()
        .find(|x| x.app_id == app_id)
        .expect("installed");
    assert_eq!(
        p.installed_hash_hex.as_deref(),
        Some(v1_hash.as_str()),
        "local package MUST stay pinned on v1 when re-approval is required"
    );
    let _ = personal;

    // 8. Per-unit has_expanded_permissions catches unit-level privilege shifts, exported flips,
    //    new privileged units, and widened fs:mount mode or path!
    let base_multi = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_FS_MOUNT,
                                "arguments": {
                                    "path": "/data/docs",
                                    "mode": "ro"
                                },
                                "reason": { "en": "Read docs" }
                            }
                        ]
                    },
                    {
                        "id": "helper",
                        "kind": "service",
                        "entry": "helper.js",
                        "exported": true
                    }
                ]
            }
        })
        .to_string()
        .as_bytes(),
        "org.example.perunit",
    )
    .expect("base_multi");

    // Flipping exported false -> true on privileged unit `ui` MUST count as expansion.
    let flipped_exported = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.1",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": true,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_FS_MOUNT,
                                "arguments": {
                                    "path": "/data/docs",
                                    "mode": "ro"
                                },
                                "reason": { "en": "Read docs" }
                            }
                        ]
                    },
                    {
                        "id": "helper",
                        "kind": "service",
                        "entry": "helper.js",
                        "exported": true
                    }
                ]
            }
        })
        .to_string()
        .as_bytes(),
        "org.example.perunit",
    )
    .expect("flipped_exported");
    assert!(base_multi.has_expanded_permissions(&flipped_exported));

    // Moving CAP_IO_HTTP from `ui` into `exported: true` `helper` MUST count as expansion.
    let shifted_cap = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.1",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_FS_MOUNT,
                                "arguments": {
                                    "path": "/data/docs",
                                    "mode": "ro"
                                },
                                "reason": { "en": "Read docs" }
                            }
                        ]
                    },
                    {
                        "id": "helper",
                        "kind": "service",
                        "entry": "helper.js",
                        "exported": true,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } }
                        ]
                    }
                ]
            }
        })
        .to_string()
        .as_bytes(),
        "org.example.perunit",
    )
    .expect("shifted_cap");
    assert!(base_multi.has_expanded_permissions(&shifted_cap));

    // Widening fs:mount mode (ro -> rw) MUST count as expansion.
    let widened_mode = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.1",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_FS_MOUNT,
                                "arguments": {
                                    "path": "/data/docs",
                                    "mode": "rw"
                                },
                                "reason": { "en": "Write docs" }
                            }
                        ]
                    },
                    {
                        "id": "helper",
                        "kind": "service",
                        "entry": "helper.js",
                        "exported": true
                    }
                ]
            }
        })
        .to_string()
        .as_bytes(),
        "org.example.perunit",
    )
    .expect("widened_mode");
    assert!(base_multi.has_expanded_permissions(&widened_mode));

    // Widening fs:mount path (/data/docs -> /data) MUST also count as expansion.
    let widened_subpath = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.1",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_FS_MOUNT,
                                "arguments": {
                                    "path": "/data",
                                    "mode": "ro"
                                },
                                "reason": { "en": "Read all files" }
                            }
                        ]
                    },
                    {
                        "id": "helper",
                        "kind": "service",
                        "entry": "helper.js",
                        "exported": true
                    }
                ]
            }
        })
        .to_string()
        .as_bytes(),
        "org.example.perunit",
    )
    .expect("widened_subpath");
    assert!(base_multi.has_expanded_permissions(&widened_subpath));
}

#[tokio::test]
async fn application_parity_uniform_lifecycle_and_global_mounts() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 41, 141, 41).await;

    let personal = SpaceId::personal(alice.user.user_id());
    init_space(&alice, personal, "Personal", vec![], [41; 32])
        .await
        .expect("init personal");
    let space_a = SpaceId::from_bytes([0x41; 32]);
    let space_b = SpaceId::from_bytes([0x42; 32]);
    init_space(&alice, space_a, "Space A", vec![], [42; 32])
        .await
        .expect("init space A");
    init_space(&alice, space_b, "Space B", vec![], [43; 32])
        .await
        .expect("init space B");

    // 1. Uninstalling the sole remaining WM contract provider must be refused uniformly.
    let err = alice
        .pm
        .uninstall_package(None, PKG_WORKBENCH)
        .await
        .expect_err("must not uninstall last WM provider");
    assert!(matches!(err, FsError::PermissionDenied));

    // 2. Publish and install a Space-authored WM provider in Personal Space.
    let custom_wm_id = "org.acme.custom-wm";
    let custom_wm_pkg = serde_json::json!({
        "name": custom_wm_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Custom WM" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM],
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage windows" } }
                    ]
                }
            ]
        }
    });
    let personal_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), personal);
    write_space_app(
        &personal_backend,
        custom_wm_id,
        &custom_wm_pkg,
        &[("index.html", b"<html><body>custom wm</body></html>")],
    )
    .await;
    alice
        .pm
        .install_from_source(
            Some(personal),
            &format!("/data/apps/{custom_wm_id}"),
            vec![GrantedCapability::kernel_srv(KernelContract::Wm).to_key()],
            vec![],
            1_000,
        )
        .await
        .expect("install Space-authored WM");

    // 3. With a replacement WM installed, the bundled workbench can be uninstalled cleanly
    //    and stays uninstalled across registry reloads, then reinstalled from /sys/apps/.
    let uninstalled = alice
        .pm
        .uninstall_package(None, PKG_WORKBENCH)
        .await
        .expect("uninstall bundled workbench once another WM exists");
    assert!(uninstalled.removed);

    let installed_after_uninstall = alice
        .pm
        .list_installed_packages()
        .await
        .expect("list installed");
    assert!(
        !installed_after_uninstall
            .iter()
            .any(|p| p.app_id == PKG_WORKBENCH),
        "uninstalled bundled app must not resurrect on reload"
    );
    let inspected = alice
        .pm
        .inspect_source_package(None, &format!("/sys/apps/{PKG_WORKBENCH}"))
        .await
        .expect("inspect uninstalled bundled source");
    assert_eq!(inspected.install_status, PackageInstallStatus::NotInstalled);

    let reinstalled = alice
        .pm
        .install_from_source(
            None,
            &format!("/sys/apps/{PKG_WORKBENCH}"),
            vec![GrantedCapability::kernel_srv(KernelContract::Wm).to_key()],
            vec![],
            2_000,
        )
        .await
        .expect("reinstall bundled package via uniform install flow");
    assert_eq!(
        reinstalled.summary.install_status,
        PackageInstallStatus::Installed
    );

    // 4. A Space-authored app installed from space_a mounts authorized Spaces uniformly
    //    at `/spaces/<space_b_hex>/data`, matching bundled apps.
    let reader_id = "org.acme.global-reader";
    let reader_pkg = serde_json::json!({
        "name": reader_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Global Reader" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "capabilities": [
                        {
                            "id": CAP_FS_MOUNT,
                            "arguments": {
                                "path": "/data",
                                "mode": "ro"
                            },
                            "reason": { "en": "Read files in authorized Spaces" }
                        }
                    ]
                }
            ]
        }
    });
    let backend_a = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space_a);
    write_space_app(
        &backend_a,
        reader_id,
        &reader_pkg,
        &[("index.html", b"<html><body>reader</body></html>")],
    )
    .await;

    let data_ro_cap = "fs:mount:ro:/data".to_owned();
    alice
        .pm
        .install_from_source(
            Some(space_a),
            &format!("/data/apps/{reader_id}"),
            vec![data_ro_cap],
            vec![],
            3_000,
        )
        .await
        .expect("install Space app sourced from space_a");

    let backend_b = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space_b);
    backend_b
        .write(&FsPath::parse("/data/hello.txt").expect("p"), b"parity-ok")
        .await
        .expect("write file in space_b");

    let wb = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let source_a_hex = hex::encode(space_a.as_bytes());
    let space_b_hex = hex::encode(space_b.as_bytes());
    let (launched, _) = alice
        .pm
        .spawn_instance(
            wb.pid,
            Some(&source_a_hex),
            reader_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn Space app");
    let child_pid = launched.expect("fresh launch").pid;
    let bytes = alice
        .pm
        .process(child_pid)
        .expect("child process")
        .namespace
        .read(&FsPath::parse(&format!("/spaces/{space_b_hex}/data/hello.txt")).expect("p"))
        .await
        .expect("Space app must receive approved /spaces/<b_hex>/data mount");
    assert_eq!(bytes, b"parity-ok");
}
