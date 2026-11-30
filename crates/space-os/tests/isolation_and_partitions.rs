//! Three-axis subject isolation, five-partition storage security, deterministic conflict merge,
//! domain-tag isolation, and package manifest validation regression suite.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AccessDomainId, FabricFacade, FabricNode, GrantableRole, PeerCaps, ProtocolFlags, SpaceId,
    StorageClass,
};
use space_os::projectors::project_dir;
use space_os::runtime_services::instances::LaunchOrigin;
use space_os::runtime_services::manifest::{
    AppManifest, ApprovedMount, CAP_IO_HTTP, CAP_SRV_CONNECT, CAP_VFS_MOUNT, CONTRACT_SURFACE_WM,
    GrantedCapability, HttpHostPattern, IoGrant, KernelContract, PackageRef,
};
const PKG_WORKBENCH: &str = "sys.workbench";
use space_os::runtime_services::model::HttpHostPolicyDecision;
use space_os::runtime_services::package::{
    PackageAvailabilityScope, PackageInstallStatus, UpdateIfNotExpandedOutcome,
};
use space_os::runtime_services::process::{ProcessManager, TargetKind};
use space_os::runtime_services::sys_tree::SysTree;
use space_os::vfs::SpaceVfsBackend;
use space_os::vfs::partitions::{
    ensure_app_data_dir, merge_app_data_conflicts, resolve_app_data_dir, resolve_data_partition_dir,
};
use space_os::{SpaceOs, SpaceOsError};
use space_vfs::{MemoryBackend, VfsBackend, VfsError, VfsPath, VfsWritePolicy};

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
    facade: Arc<dyn FabricFacade>,
    os: Arc<SpaceOs>,
    pm: Arc<ProcessManager>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn make_desktop_sys_tree() -> Arc<SysTree> {
    let mem = Arc::new(MemoryBackend::new());
    mem.mkdir(&VfsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    mem.mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    mem.mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir");
    let workbench_pkg = serde_json::json!({
        "name": PKG_WORKBENCH,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "home",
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
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
        workbench_pkg.to_string().as_bytes(),
    )
    .await
    .expect("write workbench package.json");
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
        TEST_ICON_WEBP,
    )
    .await
    .expect("write workbench icon");
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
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
    let uc = UserControlRecordV1::sign(
        &user,
        0,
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
    let facade: Arc<dyn FabricFacade> = Arc::clone(&fabric) as Arc<dyn FabricFacade>;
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
    name: &str,
    members: Vec<(peer_fabric::UserId, GrantableRole)>,
    nonce: [u8; 32],
) -> Result<(), SpaceOsError> {
    let domain = space.default_domain();
    let _ =
        h.os.create_space(domain, name, "/space", members.into_iter().collect(), nonce)
            .await?;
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
    backend: &SpaceVfsBackend,
    app_id: &str,
    package_json: &serde_json::Value,
    files: &[(&str, &[u8])],
) {
    let apps_dir = VfsPath::parse("/apps").expect("p");
    if backend.stat(&apps_dir).await.is_err() {
        backend
            .mkdir_with_policy(&apps_dir, VfsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir /apps");
    }
    let app_root = VfsPath::parse(&format!("/apps/{app_id}")).expect("p");
    if backend.stat(&app_root).await.is_err() {
        backend
            .mkdir_with_policy(&app_root, VfsWritePolicy::ManagersOnly)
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
            .mkdir_with_policy(&assets_dir, VfsWritePolicy::ManagersOnly)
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
        let full = VfsPath::parse(&format!("/apps/{app_id}/{rel}")).expect("p");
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
                        { "id": CAP_VFS_MOUNT, "arguments": { "scope": "current_space", "node": "own_data", "mode": "rw" } },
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

    let backend_a = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space_a);
    let backend_b = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space_b);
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

    let caps = vec![
        "vfs:mount:current_space:own_data:rw".to_owned(),
        GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any)).to_key(),
    ];
    alice
        .pm
        .install_from_source(
            space_a,
            Some(space_a),
            app_id,
            vec![],
            caps.clone(),
            PackageAvailabilityScope::SpaceScoped,
            1_000,
        )
        .await
        .expect("alice install A");
    alice
        .pm
        .install_from_source(
            space_b,
            Some(space_b),
            app_id,
            vec![],
            caps.clone(),
            PackageAvailabilityScope::SpaceScoped,
            1_000,
        )
        .await
        .expect("alice install B");
    // Sync Alice's initialized `data/<key>` partition to Bob before Bob installs
    // so both managers share the same primary app-data root (concurrent offline
    // `data/<key>` conflict resolution is tested separately below).
    bob.fabric
        .sync_with_peer(alice.endpoint, space_a.default_domain())
        .await
        .expect("bob sync alice data dir");
    bob.pm
        .install_from_source(
            space_a,
            Some(space_a),
            app_id,
            vec![],
            caps.clone(),
            PackageAvailabilityScope::SpaceScoped,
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
        .spawn_instance_in_domain(
            alice_wb.pid,
            Some(space_a),
            None,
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
        .ensure_service_unit_running(space_a, None, app_id, "helper")
        .await
        .expect("alice A helper");
    let (alice_b_ui, _) = alice
        .pm
        .spawn_instance_in_domain(
            alice_wb.pid,
            Some(space_b),
            None,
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
        .spawn_instance_in_domain(
            bob_wb.pid,
            Some(space_a),
            None,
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
    let draft_path = VfsPath::parse("/var/secret-draft.txt").expect("p");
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
        VfsError::NotFound
    );
    assert_eq!(
        bob.pm
            .process(bob_a_ui.pid)
            .expect("bob")
            .namespace
            .read(&draft_path)
            .await
            .expect_err("bob must not read alice's /var"),
        VfsError::NotFound
    );

    // 3. `/data` domain isolation across Spaces AND continuity across PackageRevision upgrades!
    let data_file = VfsPath::parse("/data/state.json").expect("p");
    alice
        .pm
        .process(alice_a_ui.pid)
        .expect("proc")
        .namespace
        .write(&data_file, b"{\"space\":\"A\"}")
        .await
        .expect("write /data in A");
    assert_eq!(
        alice
            .pm
            .process(alice_b_ui.pid)
            .expect("proc B")
            .namespace
            .read(&data_file)
            .await
            .expect_err("Space B /data must be isolated from Space A"),
        VfsError::NotFound
    );

    // Upgrade package in Space A to v2 -> produces new PackageRevision while `/data` stays continuous!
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
                        { "id": CAP_VFS_MOUNT, "arguments": { "scope": "current_space", "node": "own_data", "mode": "rw" } },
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
            space_a,
            Some(space_a),
            app_id,
            vec![],
            vec![
                "vfs:mount:current_space:own_data:rw".to_owned(),
                GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any)).to_key(),
            ],
            PackageAvailabilityScope::SpaceScoped,
            2_000,
        )
        .await
        .expect("upgrade to v2");
    let (alice_a_v2, _) = alice
        .pm
        .spawn_instance_in_domain(
            alice_wb.pid,
            Some(space_a),
            None,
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
        .read(&data_file)
        .await
        .expect("v2 must retain /data ownership");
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

/// Verifies Plan 9 five-partition WritePolicy boundaries, `/space` jail to `files/`,
/// arrival-order-independent deterministic primary election for offline concurrent `data/<key>`,
/// lossless merge retaining secondary root refs, and GC safety on late offline writes.
#[tokio::test]
async fn five_partition_write_policy_jail_and_deterministic_conflict_merge_with_gc() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(102, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 20, 120, 20).await;
    let bob = boot_harness(&hub, Arc::clone(&env), 21, 121, 21).await;
    let carol = boot_harness(&hub, Arc::clone(&env), 22, 122, 22).await;

    let space = SpaceId::from_bytes([0x33; 32]);
    let domain = space.default_domain();
    init_space(
        &alice,
        space,
        "Partition Space",
        vec![
            (bob.user.user_id(), GrantableRole::Manager),
            (carol.user.user_id(), GrantableRole::Editor),
        ],
        [3; 32],
    )
    .await
    .expect("init space");

    share_domain_to_peers(&alice, &[&bob, &carol], domain).await;
    bob.fabric.add_peer(carol.endpoint);
    carol.fabric.add_peer(bob.endpoint);

    // 1. `/space` mount is strictly jailed to `files/` and cannot escape to sibling partitions.
    let files_app_id = "org.example.filesviewer";
    let alice_backend = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space);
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
                        "id": CAP_VFS_MOUNT,
                        "arguments": {
                            "scope": "current_space",
                            "node": "files",
                            "mode": "rw",
                            "mountPoint": "/space",
                            "subpath": "/"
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
            space,
            Some(space),
            files_app_id,
            vec![space_os::runtime_services::manifest::ApprovedMount {
                mount_point: "/space".to_owned(),
                space_subpath: "/".to_owned(),
                writable: true,
            }],
            vec!["vfs:mount:current_space:files:rw".to_owned()],
            PackageAvailabilityScope::SpaceScoped,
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
        .spawn_instance_in_domain(
            wb.pid,
            Some(space),
            None,
            files_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn files viewer");
    let fv = fv.expect("files viewer launched");
    alice
        .pm
        .process(fv.pid)
        .expect("proc")
        .namespace
        .write(&VfsPath::parse("/space/hello.txt").expect("p"), b"in-files")
        .await
        .expect("write /space/hello.txt");
    assert_eq!(
        alice_backend
            .read(&VfsPath::parse("/files/hello.txt").expect("p"))
            .await
            .expect("landed in /files"),
        b"in-files"
    );
    let space_entries = alice
        .pm
        .process(fv.pid)
        .expect("proc")
        .namespace
        .readdir(&VfsPath::parse("/space").expect("p"))
        .await
        .expect("readdir /space");
    for forbidden in ["data", "apps", "etc", "share"] {
        assert!(
            !space_entries.iter().any(|e| e.name == forbidden),
            "/space must never expose sibling partition '{forbidden}'"
        );
    }

    // 2. Partition network between Alice (Owner) and Bob (Manager), then concurrently create
    //    `data/<key>` with colliding + distinct files!
    let data_key = PackageRef::bundled("sys.chat").domain_local_key();
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    hub.set_partition(bob.endpoint, carol.endpoint, true);

    let alice_res = ensure_app_data_dir(&alice.facade, domain, &data_key)
        .await
        .expect("alice ensure app data");
    let bob_res = ensure_app_data_dir(&bob.facade, domain, &data_key)
        .await
        .expect("bob ensure app data");
    assert_ne!(
        alice_res.primary_object_id, bob_res.primary_object_id,
        "offline managers create distinct concurrent data/<key> directory objects"
    );

    let alice_data_vfs = SpaceVfsBackend::new(
        Arc::clone(&alice.facade),
        domain,
        alice_res.primary_object_id,
    );
    alice_data_vfs
        .write(&VfsPath::parse("/from-alice.txt").expect("p"), b"alice-msg")
        .await
        .expect("alice write");
    alice_data_vfs
        .write(
            &VfsPath::parse("/shared.json").expect("p"),
            b"{\"by\":\"alice\"}",
        )
        .await
        .expect("alice colliding write");

    let bob_data_vfs =
        SpaceVfsBackend::new(Arc::clone(&bob.facade), domain, bob_res.primary_object_id);
    bob_data_vfs
        .write(&VfsPath::parse("/from-bob.txt").expect("p"), b"bob-msg")
        .await
        .expect("bob write");
    bob_data_vfs
        .write(
            &VfsPath::parse("/shared.json").expect("p"),
            b"{\"by\":\"bob\"}",
        )
        .await
        .expect("bob colliding write");

    // Heal network & sync all three peers (in opposite orders for Alice vs Bob).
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

    // 3. Deterministic arrival-order-independent primary election (zero Conflict lockout!).
    let resolved_alice = resolve_app_data_dir(&alice.facade, domain, &data_key)
        .await
        .expect("resolve alice")
        .expect("present");
    let resolved_bob = resolve_app_data_dir(&bob.facade, domain, &data_key)
        .await
        .expect("resolve bob")
        .expect("present");
    let resolved_carol = resolve_app_data_dir(&carol.facade, domain, &data_key)
        .await
        .expect("resolve carol")
        .expect("present");
    assert_eq!(resolved_alice, resolved_bob);
    assert_eq!(resolved_alice, resolved_carol);
    assert!(resolved_alice.has_conflict);
    assert_eq!(resolved_alice.secondary_objects.len(), 1);

    // 4. Plain Editor (Carol) CAN write inside `data/<key>`, CANNOT delete a non-conflicting
    //    `data/<single_key>` from `ManagersOnly` `data/`!
    let single_key = PackageRef::bundled("sys.notes").domain_local_key();
    let single_res = ensure_app_data_dir(&alice.facade, domain, &single_key)
        .await
        .expect("alice init single_key");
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
    let carol_root_vfs = SpaceVfsBackend::for_space(Arc::clone(&carol.facade), space);
    let remove_err = carol_root_vfs
        .remove(&VfsPath::parse(&format!("/data/{single_key}")).expect("p"))
        .await
        .expect_err("editor must be rejected from deleting data/<key> in ManagersOnly data/");
    assert_eq!(remove_err, VfsError::PermissionDenied);

    let carol_single_vfs = SpaceVfsBackend::new(
        Arc::clone(&carol.facade),
        domain,
        single_res.primary_object_id,
    );
    carol_single_vfs
        .write(&VfsPath::parse("/editor-ok.txt").expect("p"), b"ok")
        .await
        .expect("editor must be able to write inside single data/<key>");

    let carol_primary_vfs = SpaceVfsBackend::new(
        Arc::clone(&carol.facade),
        domain,
        resolved_carol.primary_object_id,
    );
    carol_primary_vfs
        .write(
            &VfsPath::parse("/from-carol.txt").expect("p"),
            b"carol-edit",
        )
        .await
        .expect("editor must be able to write inside conflicting primary data/<key>");

    // 5. Lossless merge preserves all files (including colliding shared.json under .conflict-*)
    //    AND permanently retains secondary root ref so late offline writes + GC stay 100% recoverable!
    let merge = merge_app_data_conflicts(&alice.facade, domain, &data_key)
        .await
        .expect("lossless merge");
    assert_eq!(merge.primary_object_id, resolved_alice.primary_object_id);
    assert_eq!(merge.merged_entries, 2);
    assert_eq!(
        merge.retained_secondary_objects,
        resolved_alice.secondary_objects
    );

    let primary_vfs =
        SpaceVfsBackend::new(Arc::clone(&alice.facade), domain, merge.primary_object_id);
    let merged_list = primary_vfs
        .readdir(&VfsPath::root())
        .await
        .expect("readdir");
    assert!(merged_list.iter().any(|e| e.name == "from-alice.txt"));
    assert!(merged_list.iter().any(|e| e.name == "from-bob.txt"));
    assert!(merged_list.iter().any(|e| e.name == "shared.json"));
    assert!(
        merged_list
            .iter()
            .any(|e| e.name.starts_with("shared.conflict-") && e.name.ends_with(".json")),
        "colliding entry must be preserved with .conflict-* suffix: {merged_list:?}"
    );

    // Simulate a late write from an old running instance pointing at the secondary object,
    // then run GC sweep and confirm the secondary dir & late write remain 100% reachable!
    let sec_obj = merge.retained_secondary_objects[0];
    let sec_vfs = SpaceVfsBackend::new(Arc::clone(&alice.facade), domain, sec_obj);
    sec_vfs
        .write(
            &VfsPath::parse("/late-offline.txt").expect("p"),
            b"still-alive",
        )
        .await
        .expect("late write to secondary dir");

    // Verify secondary dir is STILL linked in `data/` partition (never unlinked).
    let data_dir = resolve_data_partition_dir(&alice.facade, domain)
        .await
        .expect("data dir")
        .expect("present");
    let data_recs = alice
        .facade
        .list_object_records(domain, data_dir)
        .await
        .expect("data recs");
    let data_proj = project_dir(domain, data_dir, &data_recs);
    assert!(
        data_proj.entries.iter().any(|e| e.target_object == sec_obj),
        "secondary dir object must remain permanently linked under data/ for GC reachability"
    );
    let _ = alice.local.step_conservative_gc(1000).await;
    assert_eq!(
        sec_vfs
            .read(&VfsPath::parse("/late-offline.txt").expect("p"))
            .await
            .expect("late offline write must survive GC"),
        b"still-alive"
    );

    // Re-running merge picks up the late offline write losslessly!
    let merge2 = merge_app_data_conflicts(&alice.facade, domain, &data_key)
        .await
        .expect("second merge");
    assert_eq!(merge2.merged_entries, 1);
    assert_eq!(
        primary_vfs
            .read(&VfsPath::parse("/late-offline.txt").expect("p"))
            .await
            .expect("merged late write"),
        b"still-alive"
    );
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
    let team_backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), team);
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
            team,
            Some(team),
            app_id,
            vec![],
            vec![
                GrantedCapability::Io(IoGrant::Http(
                    HttpHostPattern::parse("api.example.com").expect("host"),
                ))
                .to_key(),
            ],
            PackageAvailabilityScope::SpaceScoped,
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
    let v2_meta =
        h.pm.inspect_source_package(team, None, app_id)
            .await
            .expect("inspect v2");
    assert_ne!(v2_meta.source_hash_hex.as_deref(), Some(v1_hash.as_str()));

    let update_out =
        h.pm.update_if_not_expanded(team, Some(team), app_id, 2_000)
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
    let installed = h.pm.list_installed_packages(team).await.expect("list");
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
    //    new privileged units, and widened vfs:mount files mode or subpath!
    let base_multi = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "scope": "home",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_VFS_MOUNT,
                                "arguments": {
                                    "scope": "current_space",
                                    "node": "files",
                                    "mode": "ro",
                                    "mountPoint": "/space",
                                    "subpath": "/docs"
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
        "org.example.perunit")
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
                "scope": "home",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": true,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_VFS_MOUNT,
                                "arguments": {
                                    "scope": "current_space",
                                    "node": "files",
                                    "mode": "ro",
                                    "mountPoint": "/space",
                                    "subpath": "/docs"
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
        "org.example.perunit")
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
                "scope": "home",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_VFS_MOUNT,
                                "arguments": {
                                    "scope": "current_space",
                                    "node": "files",
                                    "mode": "ro",
                                    "mountPoint": "/space",
                                    "subpath": "/docs"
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
        "org.example.perunit")
    .expect("shifted_cap");
    assert!(base_multi.has_expanded_permissions(&shifted_cap));

    // Widening vfs:mount files mode (ro -> rw) MUST count as expansion.
    let widened_mode = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.1",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "scope": "home",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_VFS_MOUNT,
                                "arguments": {
                                    "scope": "current_space",
                                    "node": "files",
                                    "mode": "rw",
                                    "mountPoint": "/space",
                                    "subpath": "/docs"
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
        "org.example.perunit")
    .expect("widened_mode");
    assert!(base_multi.has_expanded_permissions(&widened_mode));

    // Widening vfs:mount files subpath (/docs -> /) MUST also count as expansion.
    let widened_subpath = AppManifest::parse_validated(
        serde_json::json!({
            "name": "org.example.perunit",
            "version": "1.0.1",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "PerUnit" },
                "icon": "assets/icon.webp",
                "scope": "home",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "exported": false,
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "API" } },
                            {
                                "id": CAP_VFS_MOUNT,
                                "arguments": {
                                    "scope": "current_space",
                                    "node": "files",
                                    "mode": "ro",
                                    "mountPoint": "/space",
                                    "subpath": "/"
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
        "org.example.perunit")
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
    assert!(matches!(err, VfsError::PermissionDenied));

    // 2. Publish and install a Space-authored WM provider in Personal Space.
    let custom_wm_id = "org.acme.custom-wm";
    let custom_wm_pkg = serde_json::json!({
        "name": custom_wm_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "home",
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
    let personal_backend = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), personal);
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
            personal,
            Some(personal),
            custom_wm_id,
            vec![],
            vec![GrantedCapability::kernel_srv(KernelContract::Wm).to_key()],
            PackageAvailabilityScope::Global,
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
        .list_installed_packages(personal)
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
        .inspect_source_package(personal, None, &format!("/sys/apps/{PKG_WORKBENCH}"))
        .await
        .expect("inspect uninstalled bundled source");
    assert_eq!(inspected.install_status, PackageInstallStatus::NotInstalled);

    let reinstalled = alice
        .pm
        .install_from_source(
            personal,
            None,
            &format!("/sys/apps/{PKG_WORKBENCH}"),
            vec![],
            vec![GrantedCapability::kernel_srv(KernelContract::Wm).to_key()],
            PackageAvailabilityScope::Global,
            2_000,
        )
        .await
        .expect("reinstall bundled package via uniform install flow");
    assert_eq!(
        reinstalled.summary.install_status,
        PackageInstallStatus::Installed
    );

    // 4. A Space-authored app installed with Global availability receives its approved
    //    `/space` mount uniformly in another Space (space_b), matching bundled Global apps.
    let reader_id = "org.acme.global-reader";
    let reader_pkg = serde_json::json!({
        "name": reader_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "space",
            "displayName": { "en": "Global Reader" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "capabilities": [
                        {
                            "id": CAP_VFS_MOUNT,
                            "arguments": {
                                "scope": "current_space",
                                "node": "files",
                                "mode": "ro",
                                "mountPoint": "/space",
                                "subpath": "/"
                            },
                            "reason": { "en": "Read files in active Space" }
                        }
                    ]
                }
            ]
        }
    });
    let backend_a = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space_a);
    write_space_app(
        &backend_a,
        reader_id,
        &reader_pkg,
        &[("index.html", b"<html><body>reader</body></html>")],
    )
    .await;

    let files_ro_cap = "vfs:mount:current_space:files:ro".to_owned();
    let mount_spec = ApprovedMount {
        mount_point: "/space".to_owned(),
        space_subpath: "/".to_owned(),
        writable: false,
    };
    // Install from App Store context (personal) with Global availability, sourced from space_a.
    alice
        .pm
        .install_from_source(
            personal,
            Some(space_a),
            reader_id,
            vec![mount_spec],
            vec![files_ro_cap],
            PackageAvailabilityScope::Global,
            3_000,
        )
        .await
        .expect("install global Space app from personal App Store context");

    let backend_b = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space_b);
    backend_b
        .write(
            &VfsPath::parse("/files/hello.txt").expect("p"),
            b"parity-ok",
        )
        .await
        .expect("write file in space_b");

    let wb = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let source_a_hex = hex::encode(space_a.as_bytes());
    let (launched, _) = alice
        .pm
        .spawn_instance_in_domain(
            wb.pid,
            Some(space_b),
            Some(&source_a_hex),
            reader_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn global Space app in space_b");
    let child_pid = launched.expect("fresh launch").pid;
    let bytes = alice
        .pm
        .process(child_pid)
        .expect("child process")
        .namespace
        .read(&VfsPath::parse("/space/hello.txt").expect("p"))
        .await
        .expect("Global Space app must receive approved /space mount in space_b");
    assert_eq!(bytes, b"parity-ok");
}
