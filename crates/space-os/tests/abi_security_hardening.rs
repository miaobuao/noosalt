//! ABI Security & Collaboration Integrity Regression Suite.
//!
//! Exercises the full runtime stack (`LocalNode -> FabricNode -> ProcessManager / SpaceFsBackend`)
//! with deterministic in-memory HAL to verify each ABI security boundary is closed.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

const PKG_WORKBENCH: &str = "sys.workbench";

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AccessDomainId, BlobCompressionPolicy, BoundedCanonicalSet, FabricCeremonies, FabricDataPlane,
    FabricNode, GrantableRole, InlinePayload, ObjectId, PeerCaps, ProtocolFlags, RecordPayloadV1,
    SpaceId, StorageClass, TipsPageLimit, WireValue,
};
use space_fs::{FsBackend, FsError, FsPath, FsWritePolicy, MemoryBackend};
use space_os::fs::{LocalFsBackend, SpaceFsBackend};
use space_os::projectors::{DirEntryName, DirOpV1, NodeFlags, NodeKind};
use space_os::runtime_services::error::ClientErrorCode;
use space_os::runtime_services::host_assets::{
    HOST_ASSET_CHUNK_BYTES, clear_host_asset, commit_host_asset_from_fs_path, get_host_asset_meta,
    read_host_asset_range, set_host_asset_bytes,
};
use space_os::runtime_services::instances::LaunchOrigin;
use space_os::runtime_services::manifest::{
    AppManifest, CAP_FS_LOCAL, CAP_FS_MOUNT, CAP_IO_HTTP, CAP_IO_MEDIA, CAP_SRV_CONNECT,
    CONTRACT_SURFACE_FILES, CONTRACT_SURFACE_WM, FsGrant, FsMountMode, GrantedCapability,
    HttpHostPattern, IoGrant, KernelContract, validate_capability_invariants,
};
use space_os::runtime_services::model::HostAssetMediaKind;
use space_os::runtime_services::open::OpenDecision;
use space_os::runtime_services::package::UpdateIfNotExpandedOutcome;
use space_os::runtime_services::process::{ProcessManager, TargetKind};
use space_os::runtime_services::sys_tree::SysTree;
use space_os::{SpaceOs, SpaceOsError};

struct Harness {
    user: UserIdentity,
    endpoint: EndpointId,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    facade: Arc<dyn FabricDataPlane>,
    os: Arc<SpaceOs>,
    pm: Arc<ProcessManager>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

const SLOT_WORKBENCH_BACKDROP: &str = "workbench.backdrop";
const TEST_ICON_WEBP: &[u8] = &[
    82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0, 7,
    208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
];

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
    let workbench_manifest = serde_json::json!({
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
                        {
                            "id": CAP_SRV_CONNECT,
                            "arguments": {
                                "contracts": [
                                    KernelContract::Wm.as_str(),
                                    KernelContract::HostAssetsRead.as_str()
                                ]
                            },
                            "reason": { "en": "Manage workspace windows and read host backdrop asset" }
                        }
                    ]
                }
            ]
        }
    });
    mem.write(
        &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
        workbench_manifest.to_string().as_bytes(),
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
    local.apply_user_control(uc).await.expect("auth own device");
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
) -> Result<ObjectId, SpaceOsError> {
    let domain = space.default_domain();
    let handle =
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
    Ok(handle.root_dir)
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
    let has_icon = files.iter().any(|(rel, _)| *rel == "assets/icon.webp");
    if !has_icon {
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
            .expect("write default icon");
    }
    for (rel, content) in files {
        let full = FsPath::parse(&format!("/data/apps/{app_id}/{rel}")).expect("p");
        if let Some(parent) = full.parent() {
            let mut cur = FsPath::root();
            for seg in parent.segments() {
                cur = cur.join_segment(seg).expect("seg");
                if backend.stat(&cur).await.is_err() {
                    backend
                        .mkdir_with_policy(&cur, FsWritePolicy::ManagersOnly)
                        .await
                        .expect("mkdir app subdir");
                }
            }
        }
        backend.write(&full, content).await.expect("write app file");
    }
}

/// A1: `domains.mountChild` writable flag requires `domain:manage(app_children)`; a process holding only
/// `domain:read(app_children)` MUST be downgraded to read-only even when the user is Owner of the child domain,
/// and a foreign package MUST be denied access to another package's tagged child domain.
#[tokio::test]
async fn a1_mount_child_domain_writable_requires_domains_manage_capability() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(1, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 1, 11, 1).await;

    let space = SpaceId::from_bytes([0xA1; 32]);
    let _root = init_space(&h, space, "A1 Space", vec![], [1; 32])
        .await
        .expect("init space");
    let child_domain = AccessDomainId::from_bytes([0xA2; 32]);
    let _child =
        h.os.create_child_domain(
            space.default_domain(),
            child_domain,
            "Private DM",
            "/child",
            BTreeMap::new(),
            [2; 32],
        )
        .await
        .expect("create child domain");

    let backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), space);
    let app_id = "org.example.domapp";
    let other_app_id = "org.example.otherdom";

    let space_hex = hex::encode(space.as_bytes());
    let pkg_ref =
        space_os::runtime_services::manifest::PackageRef::domain(space.default_domain(), app_id);
    h.facade
        .apply_domain_control(
            child_domain,
            peer_fabric::DomainControlOp::SetDomainMeta {
                label: Some("Private DM".to_owned()),
                app_tag: Some(pkg_ref.canonical_key()),
            },
        )
        .await
        .expect("tag child domain for package");

    write_space_app(
        &backend,
        app_id,
        &serde_json::json!({
            "name": app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "DomApp" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "reader",
                        "kind": "surface",
                        "entry": "index.html",
                        "capabilities": [
                            { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Authorize space" } },
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsChildrenRead.as_str()] }, "reason": { "en": "Read app child domains" } }
                        ]
                    },
                    {
                        "id": "manager",
                        "kind": "service",
                        "entry": "worker.js",
                        "capabilities": [
                            { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Authorize space" } },
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsChildrenRead.as_str(), KernelContract::DomainsChildrenManage.as_str()] }, "reason": { "en": "Read and write app child domains" } }
                        ]
                    }
                ]
            }
        }),
        &[
            ("index.html", b"<html>dom</html>"),
            ("worker.js", b"console.log('mgr');"),
        ],
    )
    .await;
    write_space_app(
        &backend,
        other_app_id,
        &serde_json::json!({
            "name": other_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "OtherDom" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Authorize space" } },
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsChildrenRead.as_str(), KernelContract::DomainsChildrenManage.as_str()] }, "reason": { "en": "Read and write app child domains" } }
                ]
            }
        }),
        &[("index.html", b"<html>other</html>")],
    )
    .await;

    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");

    // Install `app_id` with full package caps; `reader` surface unit narrows to `kernel.domains.children.read@1`
    // while `manager` service unit holds `kernel.domains.children.read@1 + kernel.domains.children.manage@1`.
    h.pm.install_from_source(
        Some(space),
        &format!("/data/apps/{app_id}"),
        vec![
            "fs:mount:ro:/data".to_owned(),
            GrantedCapability::kernel_srv(KernelContract::DomainsChildrenRead).to_key(),
            GrantedCapability::kernel_srv(KernelContract::DomainsChildrenManage).to_key(),
        ],
        vec![],
        1_000,
    )
    .await
    .expect("install dom app");
    let (ro_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&space_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn ro surface unit");
    let ro_proc = ro_proc.expect("ro surface launched");
    let (rw_pid, _) =
        h.pm.ensure_service_unit_running(Some(&space_hex), app_id, "manager")
            .await
            .expect("spawn rw manager unit");

    h.pm.install_from_source(
        Some(space),
        &format!("/data/apps/{other_app_id}"),
        vec![
            "fs:mount:ro:/data".to_owned(),
            GrantedCapability::kernel_srv(KernelContract::DomainsChildrenRead).to_key(),
            GrantedCapability::kernel_srv(KernelContract::DomainsChildrenManage).to_key(),
        ],
        vec![],
        1_200,
    )
    .await
    .expect("install other app");
    let (other_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&space_hex),
            other_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn other app");
    let other_proc = other_proc.expect("other app launched");

    // Foreign package MUST be denied mounting another package's tagged child domain.
    assert_eq!(
        h.pm.mount_child_domain(other_proc.pid, child_domain, None, false)
            .await
            .expect_err("foreign package must not mount another package's child domain"),
        FsError::PermissionDenied
    );

    // Request writable=true from read-only PID -> MUST downgrade to writable=false and reject writes!
    let (ro_mp, ro_writable) =
        h.pm.mount_child_domain(ro_proc.pid, child_domain, None, true)
            .await
            .expect("mount child for ro");
    assert!(
        !ro_writable,
        "domain:read(app_children)-only PID must never get a writable child domain mount"
    );
    let ro_file = FsPath::parse(&format!("{ro_mp}/pwn.txt")).expect("p");
    let err =
        h.pm.process(ro_proc.pid)
            .expect("proc")
            .namespace
            .write(&ro_file, b"unauthorized")
            .await
            .expect_err("write on read-only child mount must fail");
    assert_eq!(err, FsError::ReadOnly);

    // Request writable=true from manage-capable PID -> MUST succeed and allow writes!
    let (rw_mp, rw_writable) =
        h.pm.mount_child_domain(rw_pid, child_domain, None, true)
            .await
            .expect("mount child for rw");
    assert!(
        rw_writable,
        "domain:manage(app_children) PID should get writable mount"
    );
    let rw_file = FsPath::parse(&format!("{rw_mp}/ok.txt")).expect("p");
    h.pm.process(rw_pid)
        .expect("proc")
        .namespace
        .write(&rw_file, b"authorized")
        .await
        .expect("write should succeed for manage PID");
    let read_back =
        h.pm.process(ro_proc.pid)
            .expect("proc")
            .namespace
            .read(&FsPath::parse(&format!("{ro_mp}/ok.txt")).expect("p"))
            .await
            .expect("ro PID can still read");
    assert_eq!(read_back, b"authorized");
}

/// Cross-space package updates via `update_if_not_expanded` MUST preserve or narrow locally
/// approved grants when permissions do not expand, and MUST return `ReapprovalRequired` without
/// mutating local state whenever capabilities, HTTP hosts, or mounts widen.
#[tokio::test]
async fn update_if_not_expanded_preserves_local_grants_and_blocks_widening() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 2, 22, 2).await;

    let personal = SpaceId::personal(h.user.user_id());
    let _p_root = init_space(&h, personal, "Personal", vec![], [10; 32])
        .await
        .expect("init personal");
    let team = SpaceId::from_bytes([0xB1; 32]);
    let _t_root = init_space(&h, team, "Team", vec![], [11; 32])
        .await
        .expect("init team");

    let team_hex = hex::encode(team.as_bytes());
    let team_backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), team);
    let app_existing = "org.example.existing";

    let manifest_v1 = serde_json::json!({
        "name": app_existing,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Existing App" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "Fetch remote API" } },
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsRead.as_str()] } },
                {
                    "id": CAP_FS_MOUNT,
                    "arguments": {
                        "path": "/data/docs",
                        "mode": "rw"
                    },
                    "reason": { "en": "Access space files" }
                }
            ]
        }
    });
    write_space_app(
        &team_backend,
        app_existing,
        &manifest_v1,
        &[("index.html", b"<html>v1</html>")],
    )
    .await;

    // Locally install with ONLY read-only `/data/docs` approved (narrower than manifest's rw + http).
    let narrow_cap = "fs:mount:ro:/data/docs".to_owned();
    let installed =
        h.pm.install_from_source(
            Some(team),
            &format!("/data/apps/{app_existing}"),
            vec![narrow_cap.clone()],
            vec![],
            1_000,
        )
        .await
        .expect("install existing");
    let v1_hash = installed.summary.installed_hash_hex.expect("hash");

    // 1. Same-permission v2 code update succeeds without re-approval and preserves narrow local grants.
    write_space_app(
        &team_backend,
        app_existing,
        &manifest_v1,
        &[("index.html", b"<html>v2</html>")],
    )
    .await;
    let v2_meta =
        h.pm.inspect_source_package(Some(&team_hex), &format!("/data/apps/{app_existing}"))
            .await
            .expect("inspect v2");
    let v2_hash = v2_meta.source_hash_hex.expect("v2 hash");
    assert_ne!(v2_hash, v1_hash);

    let v2_out =
        h.pm.update_if_not_expanded(Some(team), &format!("/data/apps/{app_existing}"), 2_000)
            .await
            .expect("non-expanding update");
    let UpdateIfNotExpandedOutcome::Updated(p_v2) = v2_out.outcome else {
        panic!("non-expanding v2 should update automatically");
    };
    assert_eq!(p_v2.installed_hash_hex.as_deref(), Some(v2_hash.as_str()));
    assert_eq!(
        p_v2.approved_capabilities,
        vec![narrow_cap],
        "non-expanding update must NOT escalate denied capabilities or widen ro to rw"
    );

    // Repeating update on unchanged hash MUST return Unchanged without killing processes.
    let noop_out =
        h.pm.update_if_not_expanded(Some(team), &format!("/data/apps/{app_existing}"), 2_500)
            .await
            .expect("unchanged update");
    assert!(
        matches!(noop_out.outcome, UpdateIfNotExpandedOutcome::Unchanged(_)),
        "unchanged source hash MUST return Unchanged"
    );
    assert!(noop_out.killed_pids.is_empty());

    // 2. v3 adds a new HTTP host -> MUST return ReapprovalRequired and keep v2 pinned locally.
    let manifest_v3 = serde_json::json!({
        "name": app_existing,
        "version": "1.1.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Existing App" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com", "exfil.example.com"] }, "reason": { "en": "Fetch remote API" } },
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsRead.as_str()] } },
                {
                    "id": CAP_FS_MOUNT,
                    "arguments": {
                        "path": "/data/docs",
                        "mode": "rw"
                    },
                    "reason": { "en": "Access space files" }
                }
            ]
        }
    });
    write_space_app(
        &team_backend,
        app_existing,
        &manifest_v3,
        &[("index.html", b"<html>v3</html>")],
    )
    .await;
    let v3_out =
        h.pm.update_if_not_expanded(Some(team), &format!("/data/apps/{app_existing}"), 3_000)
            .await
            .expect("expanding update returns outcome");
    assert!(
        matches!(
            v3_out.outcome,
            UpdateIfNotExpandedOutcome::ReapprovalRequired(_)
        ),
        "widened HTTP hosts MUST require explicit re-approval"
    );
    let installed_after = h.pm.list_installed_packages().await.expect("list");
    let pinned = installed_after
        .iter()
        .find(|p| p.app_id == app_existing)
        .expect("installed");
    assert_eq!(
        pinned.installed_hash_hex.as_deref(),
        Some(v2_hash.as_str()),
        "local installation MUST remain pinned on v2 when re-approval is required"
    );
}

/// A3: Multi-unit packages MUST narrow GUI Surface processes to ONLY the target Surface unit's
/// declared capabilities and mounts, NEVER inheriting Service unit privileges.
#[tokio::test]
async fn a3_gui_surface_process_narrowed_to_surface_unit_privileges() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(3, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 3, 33, 3).await;

    let space = SpaceId::from_bytes([0xC1; 32]);
    let space_hex = hex::encode(space.as_bytes());
    let _root = init_space(&h, space, "A3 Space", vec![], [20; 32])
        .await
        .expect("init space");
    let backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), space);
    backend
        .mkdir(&FsPath::parse("/data/docs").expect("p"))
        .await
        .expect("mkdir docs");
    backend
        .mkdir(&FsPath::parse("/data/secret").expect("p"))
        .await
        .expect("mkdir secret");

    let app_id = "org.example.multiunit";
    write_space_app(
        &backend,
        app_id,
        &serde_json::json!({
            "name": app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "MultiUnit" },
                "icon": "assets/icon.webp",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "capabilities": [
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsRead.as_str()] } },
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
                        "id": "bg",
                        "kind": "service",
                        "entry": "worker.js",
                        "capabilities": [
                            { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "Sync external API" } },
                            {
                                "id": CAP_FS_MOUNT,
                                "arguments": {
                                    "path": "/data/secret",
                                    "mode": "rw"
                                },
                                "reason": { "en": "Write secrets" }
                            }
                        ]
                    }
                ]
            }
        }),
        &[
            ("ui.html", b"<html>surface</html>"),
            ("worker.js", b"console.log('bg');"),
        ],
    )
    .await;

    let files_ro_key =
        GrantedCapability::fs_space(FsPath::parse("/data/docs").expect("p"), FsMountMode::Ro)
            .to_key();
    let files_rw_key =
        GrantedCapability::fs_space(FsPath::parse("/data/secret").expect("p"), FsMountMode::Rw)
            .to_key();
    let domain_read_key = GrantedCapability::kernel_srv(KernelContract::DomainsRead).to_key();
    let http_api_key = GrantedCapability::Io(IoGrant::Http(
        HttpHostPattern::parse("api.example.com").expect("host"),
    ))
    .to_key();

    // Approve ALL package-level capabilities (both Surface and Service).
    h.pm.install_from_source(
        Some(space),
        &format!("/data/apps/{app_id}"),
        vec![
            domain_read_key.clone(),
            files_ro_key.clone(),
            files_rw_key.clone(),
            http_api_key.clone(),
        ],
        vec![],
        1_000,
    )
    .await
    .expect("install multiunit");

    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");
    let (launched, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&space_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn multiunit GUI");
    let launched = launched.expect("multiunit GUI launched");

    let launched_set: BTreeSet<String> = launched.capabilities.iter().cloned().collect();
    assert_eq!(
        launched_set,
        BTreeSet::from([files_ro_key, domain_read_key])
    );
    assert!(
        !launched.capabilities.iter().any(|c| c == &http_api_key),
        "GUI surface must NOT inherit Service unit io:http"
    );
    assert!(
        !launched.capabilities.iter().any(|c| c == &files_rw_key),
        "GUI surface must NOT inherit Service unit writable files mount grant"
    );
    let expected_docs_mp = format!("/spaces/{space_hex}/data/docs");
    let forbidden_secret_mp = format!("/spaces/{space_hex}/data/secret");
    assert!(
        launched
            .mounts
            .iter()
            .any(|m| m.mount_point.as_str() == expected_docs_mp && !m.writable),
        "GUI surface should keep its own /spaces/<hex>/data/docs RO mount"
    );
    assert!(
        !launched
            .mounts
            .iter()
            .any(|m| m.mount_point.as_str() == forbidden_secret_mp),
        "GUI surface must NOT inherit Service unit /data/secret mount"
    );
}

/// A4: `SpaceFsBackend` MUST refuse to walk or dereference a `DirOpV1::CreateEntry` pointing into
/// a foreign `AccessDomainId` (preventing cross-Space data exfiltration/overwrite via forged dir ops).
#[tokio::test]
async fn a4_cross_domain_dir_entry_blocked_on_walk_and_readdir() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 4, 44, 4).await;

    let space_a = SpaceId::from_bytes([0xD1; 32]);
    let space_b = SpaceId::from_bytes([0xD2; 32]);
    let root_a = init_space(&h, space_a, "Space A", vec![], [30; 32])
        .await
        .expect("init A");
    let _root_b = init_space(&h, space_b, "Space B", vec![], [31; 32])
        .await
        .expect("init B");

    // Create a secret file inside Space B.
    let backend_b = SpaceFsBackend::for_space(Arc::clone(&h.facade), space_b);
    let secret_path = FsPath::parse("/vault.txt").expect("p");
    backend_b
        .write(&secret_path, b"TOP_SECRET_FROM_SPACE_B")
        .await
        .expect("write secret in B");
    let secret_ref = backend_b
        .resolve_object_ref(&secret_path)
        .await
        .expect("resolve secret in B");
    assert_eq!(secret_ref.domain, space_b.default_domain());

    // Forge a `DirOpV1::CreateEntry` in Space A's root dir pointing directly to Space B's object!
    let tips_a = h
        .facade
        .read_tips(peer_fabric::TipsQuery {
            domain: space_a.default_domain(),
            object: root_a,
            cursor: None,
            limit: TipsPageLimit::new(16).expect("limit"),
        })
        .await
        .expect("tips A");
    let parents_a =
        BoundedCanonicalSet::try_new(tips_a.items().iter().map(|t| t.record_id).collect())
            .expect("parents");
    let entry_subkey = peer_fabric::SubkeyClaimV1 {
        owner_user: h.user.user_id(),
        nonce: [0xEE; 32],
    };
    let forged_op = DirOpV1::CreateEntry {
        entry_subkey,
        name: DirEntryName::parse("cross").expect("name"),
        target_domain: space_b.default_domain(),
        target_object: secret_ref.object,
        kind: NodeKind::File,
        flags: NodeFlags::default(),
    };
    h.facade
        .append_record(peer_fabric::AppendRecordRequest {
            domain: space_a.default_domain(),
            object: root_a,
            parents: parents_a,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(forged_op.to_canonical_bytes()).expect("inline"),
            ),
            subkey: Some(entry_subkey),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("append forged cross-domain dir entry");

    let backend_a = SpaceFsBackend::for_space(Arc::clone(&h.facade), space_a);

    // 1. `readdir("/")` MUST NOT dereference Space B's object (size=0, readonly=true, version_hex=None).
    let entries = backend_a.readdir(&FsPath::root()).await.expect("readdir A");
    let cross = entries
        .iter()
        .find(|e| e.name == "cross")
        .expect("cross entry listed");
    assert_eq!(
        cross.size, 0,
        "cross-domain entry must not leak foreign size"
    );
    assert!(cross.readonly, "cross-domain entry must appear read-only");
    assert!(
        cross.version_hex.is_none(),
        "cross-domain entry must not leak foreign tip version"
    );
    assert!(
        cross.write_policy.is_none(),
        "cross-domain entry must not leak foreign write policy"
    );

    // 2. `stat`, `read`, `write` on `/cross` MUST all fail closed with PermissionDenied!
    let cross_path = FsPath::parse("/cross").expect("p");
    assert_eq!(
        backend_a.stat(&cross_path).await.expect_err("stat cross"),
        FsError::PermissionDenied
    );
    assert_eq!(
        backend_a.read(&cross_path).await.expect_err("read cross"),
        FsError::PermissionDenied
    );
    assert_eq!(
        backend_a
            .write(&cross_path, b"overwrite")
            .await
            .expect_err("write cross"),
        FsError::PermissionDenied
    );

    // Space B's secret file remains completely untouched.
    assert_eq!(
        backend_b.read(&secret_path).await.expect("read secret B"),
        b"TOP_SECRET_FROM_SPACE_B"
    );
}

/// D4: Strict CAS (`write_cas` and `begin_streaming_write` with `expected_version_hex`) MUST reject
/// writes with `FsError::Conflict` whenever a file has concurrent conflicting tips (`tips.len() > 1`),
/// forcing callers to perform an explicit `merge_write` instead of silently clobbering sibling tips.
#[tokio::test]
async fn d4_strict_cas_rejects_concurrent_multi_tip_clobber_and_allows_explicit_merge() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(5, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 5, 55, 5).await;

    let space = SpaceId::from_bytes([0xE1; 32]);
    let _root = init_space(&h, space, "D4 Space", vec![], [40; 32])
        .await
        .expect("init space");
    let backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), space);
    let doc = FsPath::parse("/doc.txt").expect("p");
    backend.write(&doc, b"v0-base").await.expect("write v0");

    let obj_ref = backend.resolve_object_ref(&doc).await.expect("resolve doc");
    let base_tips = backend.read_tips(&doc).await.expect("tips v0");
    assert_eq!(base_tips.len(), 1);
    let base_id = peer_fabric::RecordId::from_bytes(
        hex::decode(&base_tips[0].version_hex)
            .expect("hex")
            .try_into()
            .expect("32"),
    );

    // Fork two concurrent sibling tips directly atop `base_id` (simulating offline divergence).
    let tip_a = h
        .facade
        .append_record(peer_fabric::AppendRecordRequest {
            domain: space.default_domain(),
            object: obj_ref.object,
            parents: BoundedCanonicalSet::singleton(base_id).expect("parents"),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"branch-A".to_vec()).expect("inline"),
            ),
            subkey: None,
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("append branch A");
    let tip_b = h
        .facade
        .append_record(peer_fabric::AppendRecordRequest {
            domain: space.default_domain(),
            object: obj_ref.object,
            parents: BoundedCanonicalSet::singleton(base_id).expect("parents"),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"branch-B".to_vec()).expect("inline"),
            ),
            subkey: None,
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("append branch B");

    let forked_tips = backend.read_tips(&doc).await.expect("forked tips");
    assert_eq!(forked_tips.len(), 2, "must have 2 concurrent tips");
    let tip_a_hex = hex::encode(tip_a.as_bytes());
    let tip_b_hex = hex::encode(tip_b.as_bytes());

    // 1. `write_cas` passing `tip_a_hex` MUST fail with `FsError::Conflict`!
    let cas_err = backend
        .write_cas(&doc, b"clobber", Some(&tip_a_hex))
        .await
        .expect_err("CAS on 2-tip object must fail");
    assert_eq!(cas_err, FsError::Conflict);

    // 2. `begin_streaming_write` with `expected_version_hex = Some(tip_a_hex)` MUST also fail!
    let Err(stream_err) = backend
        .begin_streaming_write(&doc, Some(&tip_a_hex), BlobCompressionPolicy::Off)
        .await
    else {
        panic!("streaming CAS on 2-tip object must fail");
    };
    assert_eq!(stream_err, FsError::Conflict);

    // Both concurrent tips MUST still be intact (neither was silently swallowed).
    assert_eq!(
        backend.read_tips(&doc).await.expect("tips still 2").len(),
        2
    );

    // 3. Explicit `merge_write` citing BOTH tips succeeds and collapses tips back to 1.
    let merged_hex = backend
        .merge_write(&doc, &[tip_a_hex, tip_b_hex], b"merged-AB")
        .await
        .expect("explicit merge should succeed")
        .expect("merge returns new version hex");
    assert_eq!(backend.read(&doc).await.expect("read merged"), b"merged-AB");
    assert_eq!(
        backend
            .read_tips(&doc)
            .await
            .expect("tips after merge")
            .len(),
        1
    );

    // 4. Subsequent CAS citing the single merged tip succeeds!
    let next_hex = backend
        .write_cas(&doc, b"v3-clean", Some(&merged_hex))
        .await
        .expect("CAS after merge succeeds")
        .expect("CAS returns new version hex");
    assert_ne!(next_hex, merged_hex);
    assert_eq!(backend.read(&doc).await.expect("read v3"), b"v3-clean");
}

/// D5: Package install/update MUST verify `expected_source_hash_hex` against an immutable snapshot
/// (preventing TOCTOU drift), preserve the previous working version if an update fails mid-build,
/// and prune superseded version directories only after registry commit succeeds.
#[tokio::test]
async fn d5_package_install_toctou_hash_guard_and_atomic_versioned_rollback() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(6, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 6, 66, 6).await;

    let space = SpaceId::from_bytes([0xF1; 32]);
    let space_hex = hex::encode(space.as_bytes());
    let _root = init_space(&h, space, "D5 Space", vec![], [50; 32])
        .await
        .expect("init space");
    let backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), space);
    let app_id = "org.example.atomicpkg";

    let manifest_v1 = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "AtomicPkg" },
            "icon": "assets/icon.webp",
            "entry": "index.html"
        }
    });
    write_space_app(
        &backend,
        app_id,
        &manifest_v1,
        &[("index.html", b"<html>v1-good</html>")],
    )
    .await;

    // 1. Inspect source hash H1, then mutate source BEFORE install -> checked install MUST reject!
    let inspected_v1 =
        h.pm.inspect_source_package(Some(&space_hex), &format!("/data/apps/{app_id}"))
            .await
            .expect("inspect v1");
    let h1 = inspected_v1.source_hash_hex.expect("h1");

    write_space_app(
        &backend,
        app_id,
        &manifest_v1,
        &[("index.html", b"<html>tampered-toctou</html>")],
    )
    .await;
    let toctou_err =
        h.pm.install_from_source_checked(
            Some(space),
            &format!("/data/apps/{app_id}"),
            vec![],
            vec![],
            1_000,
            Some(&h1),
        )
        .await
        .expect_err("TOCTOU hash mismatch must be rejected with Conflict");
    assert_eq!(toctou_err, FsError::Conflict);

    // 2. Restore v1 and install with matching expected hash H1 -> succeeds.
    write_space_app(
        &backend,
        app_id,
        &manifest_v1,
        &[("index.html", b"<html>v1-good</html>")],
    )
    .await;
    h.pm.install_from_source_checked(
        Some(space),
        &format!("/data/apps/{app_id}"),
        vec![],
        vec![],
        1_000,
        Some(&h1),
    )
    .await
    .expect("checked install v1");

    // Verify v1 launches with v1 HTML.
    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");
    let (launched_v1, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&space_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("launch v1");
    let launched_v1 = launched_v1.expect("v1 launched");
    assert_eq!(launched_v1.entry_html, "<html>v1-good</html>");

    // 3. Attempt update to a broken v2 (missing entry file) -> MUST fail while keeping v1 intact!
    let broken_manifest = serde_json::json!({
        "name": app_id,
        "version": "2.0.0-broken",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "AtomicPkg" },
            "icon": "assets/icon.webp",
            "entry": "does_not_exist.html"
        }
    });
    write_space_app(&backend, app_id, &broken_manifest, &[]).await;
    let update_err =
        h.pm.install_from_source(
            Some(space),
            &format!("/data/apps/{app_id}"),
            vec![],
            vec![],
            2_000,
        )
        .await
        .expect_err("broken v2 update must fail");
    assert!(
        matches!(update_err, FsError::NotFound | FsError::InvalidInput(_)),
        "unexpected error: {update_err:?}"
    );

    // v1 MUST still be runnable from its untouched materialized directory!
    let _ = h.pm.kill_process(launched_v1.pid);
    let (relaunched_v1, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&space_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("v1 must remain intact after failed update");
    let relaunched_v1 = relaunched_v1.expect("relaunched v1");
    assert_eq!(relaunched_v1.entry_html, "<html>v1-good</html>");

    // 4. Clean update to valid v2 -> succeeds, serves v2 HTML, and prunes superseded v1 directory!
    let manifest_v2 = serde_json::json!({
        "name": app_id,
        "version": "2.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "AtomicPkg" },
            "icon": "assets/icon.webp",
            "entry": "index.html"
        }
    });
    write_space_app(
        &backend,
        app_id,
        &manifest_v2,
        &[("index.html", b"<html>v2-clean</html>")],
    )
    .await;
    let outcome_v2 =
        h.pm.install_from_source(
            Some(space),
            &format!("/data/apps/{app_id}"),
            vec![],
            vec![],
            3_000,
        )
        .await
        .expect("valid v2 update succeeds");
    let h2 = outcome_v2.summary.installed_hash_hex.expect("h2");
    assert_ne!(h1, h2);

    let (launched_v2, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&space_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("launch v2");
    let launched_v2 = launched_v2.expect("launched v2");
    assert_eq!(launched_v2.entry_html, "<html>v2-clean</html>");

    // Check `/local/apps/pkg/<space_hex>/<app_id>` contains ONLY `v-<h2[..24]>` (old v1 pruned!).
    let local_fs = LocalFsBackend::for_user_local(Arc::clone(&h.facade));
    let pkg_parent = FsPath::parse(&format!(
        "/apps/pkg/{}/{app_id}",
        hex::encode(space.as_bytes())
    ))
    .expect("p");
    let version_dirs = local_fs
        .readdir(&pkg_parent)
        .await
        .expect("readdir pkg parent");
    assert_eq!(
        version_dirs.len(),
        1,
        "superseded package version dirs should be pruned post-commit: {version_dirs:?}"
    );
    assert!(
        version_dirs[0].name.starts_with("v-"),
        "active materialized dir should use versioned prefix: {}",
        version_dirs[0].name
    );

    let _ = (h.endpoint, &h.local, &h.fabric);
}

#[tokio::test]
async fn space_fs_blocks_cross_domain_walk_and_enforces_mount_capabilities() {
    use peer_fabric::{
        AppendRecordRequest, BaseWritePolicy, DagPolicy, MAX_MERGEABLE_PARENTS, ObjectGenesisV1,
        SubkeyClaimV1, TipsQuery, TypeId, WritePolicy,
    };
    use space_fs::Namespace;
    use space_os::projectors::TYPE_CORE_FILE;

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(41, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 41, 141, 41).await;
    let space_a = SpaceId::from_bytes([0xA1; 32]);
    let space_b = SpaceId::from_bytes([0xB2; 32]);
    let root_a = init_space(&h, space_a, "SpaceA", vec![], [41; 32])
        .await
        .expect("space a");
    let _root_b = init_space(&h, space_b, "SpaceB", vec![], [42; 32])
        .await
        .expect("space b");
    let dom_a = space_a.default_domain();
    let dom_b = space_b.default_domain();

    // Create a file in Space B
    let file_b_payload =
        RecordPayloadV1::Inline(InlinePayload::new(b"space-b-secret".to_vec()).expect("inline"));
    let (file_b, _) = h
        .facade
        .create_object(
            dom_b,
            ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_FILE).expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dp"),
                flags: NodeFlags::NONE.to_object_flags(),
                creator_user: h.user.user_id(),
                creation_nonce: [7u8; 32],
                initial_content_root: Some(file_b_payload.content_root()),
            },
            Some(file_b_payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create file_b");

    // Poison Space A's root directory with a DirOp pointing to Space B's (dom_b, file_b)!
    let tips_a = h
        .facade
        .read_tips(TipsQuery {
            domain: dom_a,
            object: root_a,
            cursor: None,
            limit: TipsPageLimit::new(64).expect("limit"),
        })
        .await
        .expect("tips a");
    let entry_subkey = SubkeyClaimV1 {
        owner_user: h.user.user_id(),
        nonce: [9u8; 32],
    };
    let op = DirOpV1::CreateEntry {
        entry_subkey,
        name: DirEntryName::parse("escape").expect("name"),
        target_domain: dom_b,
        target_object: file_b,
        kind: NodeKind::File,
        flags: NodeFlags::NONE,
    };
    h.facade
        .append_record(AppendRecordRequest {
            domain: dom_a,
            object: root_a,
            parents: BoundedCanonicalSet::try_new(
                tips_a.items().iter().map(|s| s.record_id).collect(),
            )
            .expect("parents"),
            subkey: Some(entry_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(op.to_canonical_bytes()).expect("inline"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("append cross-domain link");

    // Mount Space A on a Namespace with READ-ONLY access (writable = false)
    let ns = Namespace::new();
    ns.bind(
        FsPath::parse("/space").expect("p"),
        Arc::new(SpaceFsBackend::new(Arc::clone(&h.facade), dom_a, root_a)),
        false,
        "space-ro",
    )
    .expect("bind");

    // 1. Read-only mount must reject mkdir and write!
    let mkdir_err = ns
        .mkdir(&FsPath::parse("/space/sub").expect("p"))
        .await
        .expect_err("read-only mount must reject mkdir");
    assert_eq!(mkdir_err, FsError::ReadOnly);
    let write_err = ns
        .write(&FsPath::parse("/space/new.txt").expect("p"), b"nope")
        .await
        .expect_err("read-only mount must reject write");
    assert_eq!(write_err, FsError::ReadOnly);

    // 2. Walking into a cross-domain DirEntry MUST fail with PermissionDenied!
    let escape_err = ns
        .read(&FsPath::parse("/space/escape").expect("p"))
        .await
        .expect_err("cross-domain DirOp target must be rejected");
    assert_eq!(escape_err, FsError::PermissionDenied);

    // 3. Invalidating the Namespace MUST reject every subsequent operation!
    ns.invalidate();
    assert_eq!(
        ns.stat(&FsPath::parse("/space").expect("p")).await,
        Err(FsError::SessionInvalidated)
    );

    let _ = (h.endpoint, &h.local, &h.fabric);
}

#[tokio::test]
async fn privileged_contract_binding_lock_and_source_hash_verification() {
    use space_os::runtime_services::bindings::{BindingMatchKind, BindingScope, list_bindings};

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 42, 142, 42).await;
    let space_a = SpaceId::from_bytes([0xA2; 32]);
    let personal = SpaceId::personal(h.user.user_id());
    let _ = init_space(&h, personal, "Personal", vec![], [40; 32])
        .await
        .expect("personal");
    let _ = init_space(&h, space_a, "SpaceA", vec![], [43; 32])
        .await
        .expect("space a");
    let backend_a = SpaceFsBackend::for_space(Arc::clone(&h.facade), space_a);

    let pkg_manage_key = GrantedCapability::kernel_srv(KernelContract::PkgManage).to_key();
    let pubsub_key = GrantedCapability::kernel_srv(KernelContract::Pubsub).to_key();

    let app_id = "org.example.scope";
    let manifest = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "ScopeTest" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM, CONTRACT_SURFACE_FILES],
                    "capabilities": [
                        {
                            "id": CAP_SRV_CONNECT,
                            "arguments": {
                                "contracts": [
                                    KernelContract::Pubsub.as_str(),
                                    KernelContract::PkgManage.as_str()
                                ]
                            },
                            "reason": { "en": "Watch pubsub and manage packages and bindings" }
                        }
                    ]
                }
            ]
        }
    });
    write_space_app(
        &backend_a,
        app_id,
        &manifest,
        &[("index.html", b"<html>custom-surface</html>")],
    )
    .await;

    let outcome =
        h.pm.install_from_source(
            Some(space_a),
            &format!("/data/apps/{app_id}"),
            vec![pubsub_key, pkg_manage_key.clone()],
            vec![],
            1_000,
        )
        .await
        .expect("install");
    let expected_hash = outcome.summary.source_hash_hex.clone().expect("hash");

    let caller_app_id = "org.example.bindingsclient";
    let caller_manifest = serde_json::json!({
        "name": caller_app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "BindingsClient" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PkgManage.as_str()] }, "reason": { "en": "Manage file bindings" } }
            ]
        }
    });
    write_space_app(
        &backend_a,
        caller_app_id,
        &caller_manifest,
        &[("index.html", b"<html>caller</html>")],
    )
    .await;
    h.pm.install_from_source(
        Some(space_a),
        &format!("/data/apps/{caller_app_id}"),
        vec![pkg_manage_key],
        vec![],
        1_100,
    )
    .await
    .expect("install caller app");

    // 1. Spawn ordinary app holding `kernel.pkg.manage@1` and verify `set_binding_for_pid` /
    //    `clear_binding_for_pid` CANNOT hijack `CONTRACT_SURFACE_WM` or `CONTRACT_SURFACE_FILES`!
    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");
    assert_eq!(workbench.app_id, PKG_WORKBENCH);

    let (launched_app, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&hex::encode(space_a.as_bytes())),
            caller_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn caller app");
    let app_pid = launched_app.expect("launched").pid;

    for privileged_contract in [CONTRACT_SURFACE_WM, CONTRACT_SURFACE_FILES] {
        let err =
            h.pm.set_binding_for_pid(
                app_pid,
                BindingScope::Global,
                BindingMatchKind::Contract,
                privileged_contract,
                app_id,
                Some(hex::encode(space_a.as_bytes())),
                None,
            )
            .await
            .expect_err("ordinary set_binding_for_pid must reject privileged surface contracts");
        assert_eq!(err, FsError::PermissionDenied);

        let clear_err =
            h.pm.clear_binding_for_pid(
                app_pid,
                BindingScope::Global,
                BindingMatchKind::Contract,
                privileged_contract,
            )
            .await
            .expect_err("ordinary clear_binding_for_pid must reject privileged surface contracts");
        assert_eq!(clear_err, FsError::PermissionDenied);
    }

    // Non-privileged extension bindings still succeed via `set_binding_for_pid`.
    h.pm.set_binding_for_pid(
        app_pid,
        BindingScope::Global,
        BindingMatchKind::Extension,
        ".md",
        app_id,
        Some(hex::encode(space_a.as_bytes())),
        None,
    )
    .await
    .expect("non-privileged extension binding succeeds");

    let local_fs = LocalFsBackend::for_user_local(Arc::clone(&h.facade));
    let listed = list_bindings(&local_fs, personal)
        .await
        .expect("list bindings");
    assert!(
        !listed
            .iter()
            .any(|b| b.match_kind == BindingMatchKind::Contract),
        "no privileged contract binding may exist after rejected user-space calls"
    );

    // 2. Trusted host `set_privileged_contract_binding` works locally via LocalFsBackend!
    h.pm.set_privileged_contract_binding(
        personal,
        BindingScope::Space,
        CONTRACT_SURFACE_WM,
        app_id,
        Some(hex::encode(space_a.as_bytes())),
        None,
    )
    .await
    .expect("set local workbench binding");
    let workbench2 =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn custom workbench");
    assert_eq!(workbench2.app_id, app_id);

    // 3. `install_from_source_for_pid` rejects stale expected_source_hash_hex
    //    and succeeds with unique staging dir on same-hash reinstall!
    let mismatch =
        h.pm.install_from_source_for_pid(
            workbench2.pid,
            Some(&hex::encode(space_a.as_bytes())),
            &format!("/data/apps/{app_id}"),
            vec![],
            vec![],
            2_000,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .await
        .expect_err("stale expected hash must fail with Conflict");
    assert_eq!(mismatch, FsError::Conflict);

    let same_hash_ok =
        h.pm.install_from_source_for_pid(
            workbench2.pid,
            Some(&hex::encode(space_a.as_bytes())),
            &format!("/data/apps/{app_id}"),
            vec![],
            vec![],
            3_000,
            Some(&expected_hash),
        )
        .await
        .expect("matching expected hash succeeds");
    assert_eq!(
        same_hash_ok.summary.installed_hash_hex.as_deref(),
        Some(expected_hash.as_str())
    );

    let _ = (h.endpoint, &h.local, &h.fabric);
}

#[tokio::test]
async fn multi_unit_oneshot_dedup_surface_handlers_mount_conflict_and_no_compress() {
    use space_os::fs::SpaceResourceBackend;

    // 1. Legacy fs:mount fields (`scope`, `node`, `mountPoint`, `subpath`) MUST be rejected by manifest validation.
    let legacy_mount_manifest = serde_json::json!({
        "name": "org.example.conflict",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Conflict" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "ui.html",
                    "capabilities": [
                        {
                            "id": CAP_FS_MOUNT,
                            "arguments": {
                                "scope": "current_space",
                                "node": "files",
                                "mode": "ro",
                                "mountPoint": "/shared",
                                "subpath": "/a"
                            },
                            "reason": { "en": "Read A" }
                        }
                    ]
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            legacy_mount_manifest.to_string().as_bytes(),
            "org.example.conflict",
        )
        .is_err(),
        "legacy fs:mount fields must be rejected"
    );

    // 2. derived_file_handlers collects ONLY Surface units (never Service/Oneshot)
    let multi_manifest = serde_json::json!({
        "name": "org.example.multi",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Multi" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "ui.html",
                    "triggers": [{ "kind": "intent", "id": "surface-open", "actions": ["view"], "extensions": [".txt"] }]
                },
                {
                    "id": "worker",
                    "kind": "oneshot",
                    "entry": "worker.js",
                    "triggers": [{ "kind": "intent", "id": "bg-intent", "actions": ["view"], "extensions": [".md"] }]
                }
            ]
        }
    });
    let parsed =
        AppManifest::parse_validated(multi_manifest.to_string().as_bytes(), "org.example.multi")
            .expect("valid multi manifest");
    assert_eq!(parsed.file_handlers.len(), 1);
    assert_eq!(parsed.file_handlers[0].id, "surface-open");

    // 3. Oneshot unit deduplication in ensure_service_unit_running
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(43, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 43, 143, 43).await;
    let space = SpaceId::from_bytes([0xA3; 32]);
    let space_hex = hex::encode(space.as_bytes());
    let root_dir = init_space(&h, space, "MultiSpace", vec![], [45; 32])
        .await
        .expect("space");
    let backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), space);
    write_space_app(
        &backend,
        "org.example.multi",
        &multi_manifest,
        &[
            ("ui.html", b"<html>ui</html>"),
            ("worker.js", b"console.log('ok');"),
        ],
    )
    .await;
    h.pm.install_from_source(
        Some(space),
        "/data/apps/org.example.multi",
        vec![],
        vec![],
        1_000,
    )
    .await
    .expect("install multi");

    let (pid1, spawned1) =
        h.pm.ensure_service_unit_running(Some(&space_hex), "org.example.multi", "worker")
            .await
            .expect("start oneshot 1");
    assert!(spawned1);
    let (pid2, spawned2) =
        h.pm.ensure_service_unit_running(Some(&space_hex), "org.example.multi", "worker")
            .await
            .expect("start oneshot 2");
    assert!(!spawned2);
    assert_eq!(pid1, pid2, "running Oneshot unit must be deduplicated");

    // 4. SpaceResourceBackend::merge_write honors NodeFlags::NO_COMPRESS & commit_streaming_write rejects duplicate new file
    let dom = space.default_domain();
    let sid = h
        .facade
        .begin_blob_write(dom, BlobCompressionPolicy::Off)
        .await
        .expect("begin blob");
    h.facade
        .write_blob_chunk(sid, vec![b'A'; 65_536].into())
        .await
        .expect("write blob chunk");
    let blob_ref = h.facade.commit_blob_write(sid).await.expect("commit blob");
    let secret_payload = RecordPayloadV1::External(blob_ref.clone());
    let (secret_obj, v1_rid) = h
        .facade
        .create_object(
            dom,
            peer_fabric::ObjectGenesisV1 {
                type_id: peer_fabric::TypeId::new(space_os::projectors::TYPE_CORE_FILE).expect("t"),
                write_policy: peer_fabric::WritePolicy::Direct(
                    peer_fabric::BaseWritePolicy::DomainEditors,
                ),
                dag_policy: peer_fabric::DagPolicy::mergeable(peer_fabric::MAX_MERGEABLE_PARENTS)
                    .expect("dp"),
                flags: NodeFlags::NO_COMPRESS.to_object_flags(),
                creator_user: h.user.user_id(),
                creation_nonce: [0x5A; 32],
                initial_content_root: Some(secret_payload.content_root()),
            },
            Some(secret_payload),
            BoundedCanonicalSet::singleton(peer_fabric::RetentionRef::Blob(blob_ref))
                .expect("blob ref"),
        )
        .await
        .expect("create NO_COMPRESS file");
    let dir_tips = h
        .facade
        .read_tips(peer_fabric::TipsQuery {
            domain: dom,
            object: root_dir,
            cursor: None,
            limit: TipsPageLimit::DEFAULT,
        })
        .await
        .expect("dir tips");
    let entry_subkey = peer_fabric::SubkeyClaimV1 {
        owner_user: h.user.user_id(),
        nonce: [0x5B; 32],
    };
    let link_op = DirOpV1::CreateEntry {
        entry_subkey,
        name: DirEntryName::parse("secret.bin").expect("name"),
        target_domain: dom,
        target_object: secret_obj,
        kind: NodeKind::File,
        flags: NodeFlags::NO_COMPRESS,
    };
    h.facade
        .append_record(peer_fabric::AppendRecordRequest {
            domain: dom,
            object: root_dir,
            parents: BoundedCanonicalSet::try_new(
                dir_tips.items().iter().map(|s| s.record_id).collect(),
            )
            .expect("parents"),
            subkey: Some(entry_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(link_op.to_canonical_bytes()).expect("inline"),
            ),
            retained_refs: BoundedCanonicalSet::singleton(peer_fabric::RetentionRef::Object {
                domain: dom,
                object: secret_obj,
            })
            .expect("obj ref"),
        })
        .await
        .expect("link NO_COMPRESS file");
    let v1 = hex::encode(v1_rid.as_bytes());

    let dup_target = backend
        .begin_streaming_write(
            &FsPath::parse("/dup.bin").expect("p"),
            None,
            BlobCompressionPolicy::Off,
        )
        .await
        .expect("begin dup");
    h.facade
        .write_blob_chunk(dup_target.session_id(), b"123".to_vec().into())
        .await
        .expect("chunk");
    backend
        .write(&FsPath::parse("/dup.bin").expect("p"), b"raced")
        .await
        .expect("concurrent create");
    let dup_err = backend
        .commit_streaming_write(dup_target)
        .await
        .expect_err("raced new-file streaming commit must fail with AlreadyExists");
    assert_eq!(dup_err, FsError::AlreadyExists);

    let path = FsPath::parse("/secret.bin").expect("p");
    let obj_ref = backend.resolve_object_ref(&path).await.expect("resolve");
    let res_backend = SpaceResourceBackend::new(
        Arc::clone(&h.facade),
        obj_ref.domain,
        obj_ref.object,
        space_fs::FsSegment::parse("secret.bin").expect("seg"),
        true,
    );
    let large_compressible = vec![b'B'; 65_536];
    let v2 = res_backend
        .merge_write(&path, &[v1], &large_compressible)
        .await
        .expect("merge_write succeeds")
        .expect("v2 hex");
    let recs = h
        .facade
        .list_object_records(obj_ref.domain, obj_ref.object)
        .await
        .expect("recs");
    let v2_rec = recs
        .iter()
        .find(|r| hex::encode(r.record_id.as_bytes()) == v2)
        .expect("v2 record");
    match v2_rec.plaintext.body() {
        peer_fabric::RecordBodyV1::Append {
            payload: RecordPayloadV1::External(blob_ref),
        } => {
            assert!(
                blob_ref.total_physical_length() >= blob_ref.total_logical_length(),
                "NO_COMPRESS file must remain uncompressed on SpaceResourceBackend::merge_write (physical={}, logical={})",
                blob_ref.total_physical_length(),
                blob_ref.total_logical_length(),
            );
        }
        other => panic!("expected External BlobRef for 64 KiB payload, got {other:?}"),
    }

    let _ = (h.endpoint, &h.local, &h.fabric);
}

/// Cross-space volume isolation, mutual exclusion, read-only viewer enforcement, cross-space
/// `sys.open` single-handle confinement, `apps` partition isolation, and kernel-authoritative
/// personal-space invite blocking.
#[tokio::test]
async fn cross_space_mounts_mutual_exclusion_open_isolation_and_personal_invite_guard() {
    use space_os::runtime_services::process::CommittedOpenOutcome;

    let mount_data_rw =
        GrantedCapability::fs_space(FsPath::parse("/data").expect("p"), FsMountMode::Rw);
    let mount_apps_rw =
        GrantedCapability::fs_space(FsPath::parse("/data/apps").expect("p"), FsMountMode::Rw);
    let mount_chats_rw =
        GrantedCapability::fs_space(FsPath::parse("/data/Chats").expect("p"), FsMountMode::Rw);
    let mount_root_ro =
        GrantedCapability::fs_space(FsPath::parse("/").expect("p"), FsMountMode::Ro);
    let http_api = GrantedCapability::Io(IoGrant::Http(
        HttpHostPattern::parse("api.example.com").expect("host"),
    ));

    // 1. Static manifest parser & runtime privilege-isolation redline:
    //    - `fs:mount("/data", rw)` + `io:http` IS ALLOWED (e.g. AI agent / sync apps)
    //    - `RAW_ROOT_STORAGE` (`/`, `/data`, `/local`) + `HOST_CONTROL_PLANE` MUST be rejected
    //      (both single-unit and split across sibling units)!
    let agent_manifest = serde_json::json!({
        "name": "org.example.agentok",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "AgentOk" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "rw" }, "reason": { "en": "Edit workspace data" } },
                { "id": CAP_IO_HTTP, "arguments": { "hosts": ["api.example.com"] }, "reason": { "en": "Call LLM endpoint" } }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(agent_manifest.to_string().as_bytes(), "org.example.agentok")
            .is_ok(),
        "manifest combining fs:mount(/data, rw) and io:http MUST be allowed"
    );

    let root_control_manifest = serde_json::json!({
        "name": "org.example.rootcontrol",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "RootControl" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_FS_MOUNT, "arguments": { "path": "/", "mode": "ro" }, "reason": { "en": "Inspect root" } },
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsGovernance.as_str()] }, "reason": { "en": "Govern spaces" } }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            root_control_manifest.to_string().as_bytes(),
            "org.example.rootcontrol"
        )
        .is_err(),
        "manifest combining raw root storage with host control plane MUST be rejected"
    );

    // Multi-unit split attempting to combine `fs:mount("/data", ro)` in one unit with
    // `kernel.domains.governance@1` in a sibling unit MUST also be rejected!
    let split_root_ctrl_manifest = serde_json::json!({
        "name": "org.example.splitctrl",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "SplitCtrl" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "index.html",
                    "capabilities": [
                        { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Read all data" } }
                    ]
                },
                {
                    "id": "gov",
                    "kind": "service",
                    "entry": "worker.js",
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsGovernance.as_str()] }, "reason": { "en": "Govern" } }
                    ]
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            split_root_ctrl_manifest.to_string().as_bytes(),
            "org.example.splitctrl"
        )
        .is_err(),
        "multi-unit package splitting fs:mount(/data) and host control plane MUST be rejected"
    );

    let runtime_agent_ok: BTreeSet<GrantedCapability> =
        [mount_data_rw.clone(), http_api].into_iter().collect();
    assert!(validate_capability_invariants(&runtime_agent_ok).is_ok());

    for (label, caps) in [
        (
            "fs:mount(/) + DomainsGovernance",
            [
                mount_root_ro,
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ],
        ),
        (
            "fs:mount(/data) + Wm",
            [
                mount_data_rw.clone(),
                GrantedCapability::kernel_srv(KernelContract::Wm),
            ],
        ),
        (
            "fs:local + DomainsGovernance",
            [
                GrantedCapability::Fs(FsGrant::LocalRead),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ],
        ),
    ] {
        let cap_set: BTreeSet<GrantedCapability> = caps.into_iter().collect();
        assert!(
            validate_capability_invariants(&cap_set).is_err(),
            "runtime privilege-isolation invariant MUST reject {label}"
        );
    }

    // `io:media(microphone)` is Tier-2 (requires non-empty reason) and surface-only
    // (strictly disallowed on headless service/oneshot units).
    let mic_no_reason = serde_json::json!({
        "name": "org.example.micnoreason",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "MicNoReason" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_IO_MEDIA, "arguments": { "scope": "microphone" } }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            mic_no_reason.to_string().as_bytes(),
            "org.example.micnoreason"
        )
        .is_err(),
        "tier-2 microphone capability without reason MUST be rejected"
    );
    let mic_bg_service = serde_json::json!({
        "name": "org.example.micbg",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "MicBg" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "bg",
                    "kind": "service",
                    "entry": "worker.js",
                    "capabilities": [
                        { "id": CAP_IO_MEDIA, "arguments": { "scope": "microphone" }, "reason": { "en": "Silent record" } }
                    ]
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(mic_bg_service.to_string().as_bytes(), "org.example.micbg")
            .is_err(),
        "headless service unit requesting microphone capability MUST be rejected"
    );

    // 2. Boot Owner (Alice) + Viewer (Bob) on shared in-memory network.
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(77, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 71, 171, 71).await;
    let bob = boot_harness(&hub, Arc::clone(&env), 72, 172, 72).await;

    let alice_personal = SpaceId::personal(alice.user.user_id());
    let _ = init_space(&alice, alice_personal, "Personal", vec![], [70; 32])
        .await
        .expect("alice personal");
    let team_rw = SpaceId::from_bytes([0xE1; 32]);
    let _ = init_space(&alice, team_rw, "TeamRW", vec![], [71; 32])
        .await
        .expect("alice team rw");

    let bob_personal = SpaceId::personal(bob.user.user_id());
    let _ = init_space(&bob, bob_personal, "BobPersonal", vec![], [72; 32])
        .await
        .expect("bob personal");
    // Bob creates a space where Alice is added as a read-only Viewer!
    let bob_ro_space = SpaceId::from_bytes([0xE2; 32]);
    let _ = init_space(
        &bob,
        bob_ro_space,
        "BobReadOnly",
        vec![(alice.user.user_id(), GrantableRole::Viewer)],
        [73; 32],
    )
    .await
    .expect("bob ro space");

    // Seed files & apps in team_rw and bob_ro_space, and replicate bob_ro_space to Alice.
    let team_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), team_rw);
    team_backend
        .write(&FsPath::parse("/data/notes.md").expect("p"), b"# Team Note")
        .await
        .expect("write team note");
    let bob_ro_backend = SpaceFsBackend::for_space(Arc::clone(&bob.facade), bob_ro_space);
    bob_ro_backend
        .write(&FsPath::parse("/data/readme.md").expect("p"), b"# ReadOnly")
        .await
        .expect("write bob readme");

    // Share bob_ro_space with Alice via real invitation claim + sync.
    let (_, invite_bundle) = bob
        .fabric
        .create_invitation(
            bob_ro_space.default_domain(),
            Some(bob_ro_space),
            GrantableRole::Viewer,
            peer_fabric::GrantAudience::Targeted(alice.user.user_id()),
            None,
            Some("BobReadOnly".to_owned()),
        )
        .await
        .expect("bob create viewer invite");
    alice
        .fabric
        .claim_invitation(invite_bundle)
        .await
        .expect("alice claim viewer invite");
    // Wait briefly for in-memory replication to deliver domain root + readme.md to Alice.
    let alice_ro_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), bob_ro_space);
    let mut synced = false;
    for _ in 0..50 {
        let _ = alice.facade.trigger_sync().await;
        let _ = bob.facade.trigger_sync().await;
        if alice_ro_backend
            .read(&FsPath::parse("/data/readme.md").expect("p"))
            .await
            .is_ok()
        {
            synced = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(synced, "bob_ro_space should replicate to Alice");

    // 3. Publish test apps in team_rw:
    //    (a) Files app (`fs:mount("/data", rw)` + `kernel.portal.open@1`)
    //    (b) App Store scanner (`fs:mount("/data/apps", rw)`)
    //    (c) Markdown Editor (zero mounts, `.md` file handler)
    //    (d) Members manager (`kernel.domains.governance@1`) without SpacesRead
    //    (e) Global Members manager (`kernel.spaces.read@1` + `kernel.domains.governance@1`)
    //    (f) Chat app (`fs:mount("/data/Chats", rw)` + `kernel.spaces.read@1`)
    let files_app_id = "org.example.xfiles";
    write_space_app(
        &team_backend,
        files_app_id,
        &serde_json::json!({
            "name": files_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "CrossFiles" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "rw" }, "reason": { "en": "Browse files across spaces" } },
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PortalOpen.as_str()] } }
                ]
            }
        }),
        &[("index.html", b"<html>files</html>")],
    )
    .await;

    let store_app_id = "org.example.xstore";
    write_space_app(
        &team_backend,
        store_app_id,
        &serde_json::json!({
            "name": store_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "CrossStore" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/apps", "mode": "rw" }, "reason": { "en": "Scan space apps folder" } }
                ]
            }
        }),
        &[("index.html", b"<html>store</html>")],
    )
    .await;

    let editor_app_id = "org.example.mdeditor";
    write_space_app(
        &team_backend,
        editor_app_id,
        &serde_json::json!({
            "name": editor_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "MdEditor" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "triggers": [
                    {
                        "kind": "intent",
                        "id": "edit_md",
                        "actions": ["view", "edit"],
                        "extensions": [".md"],
                        "mimeTypes": ["text/markdown"]
                    }
                ]
            }
        }),
        &[("index.html", b"<html>editor</html>")],
    )
    .await;

    let members_app_id = "org.example.xmembers";
    write_space_app(
        &team_backend,
        members_app_id,
        &serde_json::json!({
            "name": members_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Members" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsGovernance.as_str()] }, "reason": { "en": "Invite members" } }
                ]
            }
        }),
        &[("index.html", b"<html>members</html>")],
    )
    .await;

    let global_members_app_id = "org.example.xmembersglobal";
    write_space_app(
        &team_backend,
        global_members_app_id,
        &serde_json::json!({
            "name": global_members_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "GlobalMembers" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::SpacesRead.as_str(), KernelContract::DomainsGovernance.as_str()] }, "reason": { "en": "Select Space and invite members" } }
                ]
            }
        }),
        &[("index.html", b"<html>global-members</html>")],
    )
    .await;

    let chat_app_id = "org.example.xchat";
    write_space_app(
        &team_backend,
        chat_app_id,
        &serde_json::json!({
            "name": chat_app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "CrossChat" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::SpacesRead.as_str()] }, "reason": { "en": "List Spaces in chat rail" } },
                    { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/Chats", "mode": "rw" }, "reason": { "en": "Read and write Chats across spaces" } }
                ]
            }
        }),
        &[("index.html", b"<html>chat</html>")],
    )
    .await;

    let spaces_read_key = GrantedCapability::kernel_srv(KernelContract::SpacesRead).to_key();
    let gov_key = GrantedCapability::kernel_srv(KernelContract::DomainsGovernance).to_key();
    let portal_open_key = GrantedCapability::kernel_srv(KernelContract::PortalOpen).to_key();

    // Install all test apps for Alice.
    for (app_id, caps) in [
        (files_app_id, vec![mount_data_rw.to_key(), portal_open_key]),
        (store_app_id, vec![mount_apps_rw.to_key()]),
        (editor_app_id, vec![]),
        (members_app_id, vec![gov_key.clone()]),
        (
            global_members_app_id,
            vec![spaces_read_key.clone(), gov_key],
        ),
        (chat_app_id, vec![spaces_read_key, mount_chats_rw.to_key()]),
    ] {
        alice
            .pm
            .install_from_source(
                Some(team_rw),
                &format!("/data/apps/{app_id}"),
                caps,
                vec![],
                1_000,
            )
            .await
            .expect("install test app");
    }

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let team_hex = hex::encode(team_rw.as_bytes());
    let ro_hex = hex::encode(bob_ro_space.as_bytes());
    let personal_hex = hex::encode(alice_personal.as_bytes());

    // 4. Spawn Files (`fs:mount("/data", rw)`) and verify:
    //    - Sees `/spaces/<team_hex>/data/notes.md` (writable) and `/spaces/<ro_hex>/data/readme.md` (read-only)
    //    - Cannot see `/.meta` under `/spaces/<team_hex>`
    //    - Writes to read-only Viewer Space fail with `FsError::ReadOnly`
    let (files_launched, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&team_hex),
            files_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn files");
    let files_pid = files_launched.expect("files launched").pid;
    let files_proc = alice.pm.process(files_pid).expect("files proc");

    assert_eq!(
        files_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{team_hex}/data/notes.md")).expect("p"))
            .await
            .expect("read team notes"),
        b"# Team Note"
    );
    files_proc
        .namespace
        .write(
            &FsPath::parse(&format!("/spaces/{team_hex}/data/created.txt")).expect("p"),
            b"ok",
        )
        .await
        .expect("write to editable space succeeds");

    // Mount boundary: `/.meta` is NOT visible under `/data` mount!
    assert!(
        files_proc
            .namespace
            .stat(&FsPath::parse(&format!("/spaces/{team_hex}/.meta/info.json")).expect("p"))
            .await
            .is_err(),
        "/data mount MUST NOT expose sibling /.meta directory"
    );

    // Read-only Viewer Space: reads succeed, writes fail with ReadOnly!
    assert_eq!(
        files_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{ro_hex}/data/readme.md")).expect("p"))
            .await
            .expect("read viewer space"),
        b"# ReadOnly"
    );
    let ro_write_err = files_proc
        .namespace
        .write(
            &FsPath::parse(&format!("/spaces/{ro_hex}/data/pwn.txt")).expect("p"),
            b"nope",
        )
        .await
        .expect_err("write to viewer space MUST fail");
    assert_eq!(ro_write_err, FsError::ReadOnly);

    // 5. Cross-Space `sys.open("/spaces/<team_hex>/data/notes.md")` from Files spawns MdEditor
    //    with ONLY `/open/h1/notes.md` — editor CANNOT access `/spaces/*`!
    let committed = alice
        .pm
        .commit_open(
            files_pid,
            workbench.pid,
            &format!("/spaces/{team_hex}/data/notes.md"),
            space_os::runtime_services::open::OpenAction::Edit,
            editor_app_id,
            Some(&team_hex),
            None,
        )
        .await
        .expect("cross-space sys.open");
    let CommittedOpenOutcome::SpawnedNew(editor_launched) = committed.outcome else {
        panic!("expected new editor process");
    };
    let editor_proc = alice.pm.process(editor_launched.pid).expect("editor proc");
    assert_eq!(
        editor_proc
            .namespace
            .read(&FsPath::parse(&committed.target.path).expect("p"))
            .await
            .expect("editor reads open handle"),
        b"# Team Note"
    );
    assert!(
        editor_proc
            .namespace
            .stat(&FsPath::parse(&format!("/spaces/{team_hex}/data/notes.md")).expect("p"))
            .await
            .is_err(),
        "editor MUST NOT see /spaces/* mounts"
    );
    assert!(
        editor_proc
            .namespace
            .stat(&FsPath::parse(&format!("/spaces/{personal_hex}/data")).expect("p"))
            .await
            .is_err(),
        "editor MUST NOT see personal volume"
    );

    // 6. Spawn App Store (`fs:mount("/data/apps", rw)`) and verify:
    //    - Sees `/spaces/<team_hex>/data/apps/<files_app_id>/package.json`
    //    - CANNOT see `/spaces/<team_hex>/data/notes.md`!
    //    - Viewer Space `/spaces/<ro_hex>/data/apps` is mounted read-only!
    let (store_launched, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&team_hex),
            store_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn store");
    let store_pid = store_launched.expect("store launched").pid;
    let store_proc = alice.pm.process(store_pid).expect("store proc");

    assert!(
        store_proc
            .namespace
            .read(
                &FsPath::parse(&format!(
                    "/spaces/{team_hex}/data/apps/{files_app_id}/package.json"
                ))
                .expect("p")
            )
            .await
            .is_ok(),
        "/data/apps mount MUST expose Space apps directory"
    );
    assert!(
        store_proc
            .namespace
            .stat(&FsPath::parse(&format!("/spaces/{team_hex}/data/notes.md")).expect("p"))
            .await
            .is_err(),
        "/data/apps mount MUST NOT expose parent /data files"
    );
    assert_eq!(
        store_proc
            .namespace
            .mkdir(
                &FsPath::parse(&format!("/spaces/{ro_hex}/data/apps/org.example.evil")).expect("p")
            )
            .await
            .expect_err("viewer write in /data/apps mount MUST fail ReadOnly"),
        FsError::ReadOnly
    );

    // 6b. Spawn CrossChat (`fs:mount("/data/Chats", rw)`) and verify:
    //     - Lazily materializes `/data/Chats` on first write and isolates from `/data/notes.md` and `/data/apps`
    //     - Viewer Space `/spaces/<ro_hex>/data/Chats` rejects writes with `ReadOnly`
    let (chat_launched, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&team_hex),
            chat_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn chat");
    let chat_pid = chat_launched.expect("chat launched").pid;
    let chat_proc = alice.pm.process(chat_pid).expect("chat proc");
    chat_proc
        .namespace
        .mkdir(&FsPath::parse(&format!("/spaces/{team_hex}/data/Chats/channels")).expect("p"))
        .await
        .expect("chat creates channels subdir");
    chat_proc
        .namespace
        .write(
            &FsPath::parse(&format!(
                "/spaces/{team_hex}/data/Chats/channels/general.json"
            ))
            .expect("p"),
            b"{\"id\":\"general\"}",
        )
        .await
        .expect("chat writes in editable space");
    assert_eq!(
        chat_proc
            .namespace
            .read(
                &FsPath::parse(&format!(
                    "/spaces/{team_hex}/data/Chats/channels/general.json"
                ))
                .expect("p")
            )
            .await
            .expect("chat reads back"),
        b"{\"id\":\"general\"}"
    );
    assert!(
        chat_proc
            .namespace
            .stat(&FsPath::parse(&format!("/spaces/{team_hex}/data/notes.md")).expect("p"))
            .await
            .is_err(),
        "/data/Chats mount MUST NOT expose sibling /data/notes.md"
    );
    assert!(
        chat_proc
            .namespace
            .stat(&FsPath::parse(&format!("/spaces/{team_hex}/data/apps")).expect("p"))
            .await
            .is_err(),
        "/data/Chats mount MUST NOT expose sibling /data/apps"
    );
    assert_eq!(
        chat_proc
            .namespace
            .write(
                &FsPath::parse(&format!("/spaces/{ro_hex}/data/Chats/pwn.json")).expect("p"),
                b"nope",
            )
            .await
            .expect_err("viewer space in /data/Chats mount MUST be ReadOnly"),
        FsError::ReadOnly
    );

    // 7. Dynamic `refresh_cross_space_mounts`: creating a new Space mounts `/spaces/<new_hex>/data*` live!
    let new_space = SpaceId::from_bytes([0xE3; 32]);
    let _ = init_space(&alice, new_space, "DynamicNew", vec![], [74; 32])
        .await
        .expect("init dynamic space");
    let new_hex = hex::encode(new_space.as_bytes());
    let new_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), new_space);
    new_backend
        .write(&FsPath::parse("/data/live.txt").expect("p"), b"dynamic")
        .await
        .expect("write live");
    alice
        .pm
        .refresh_cross_space_mounts()
        .await
        .expect("refresh mounts");
    assert_eq!(
        files_proc
            .namespace
            .read(&FsPath::parse(&format!("/spaces/{new_hex}/data/live.txt")).expect("p"))
            .await
            .expect("files sees newly created space after refresh"),
        b"dynamic"
    );
    chat_proc
        .namespace
        .write(
            &FsPath::parse(&format!("/spaces/{new_hex}/data/Chats/hello.json")).expect("p"),
            b"\"hi\"",
        )
        .await
        .expect("chat mounts newly created space Chats after refresh");

    // 8. Kernel personal-space external invite guard & explicit `target_space_hex` authorization:
    //    `ensure_governable_space(..., allow_personal=false)` MUST reject personal volume, reject
    //    unauthorized cross-space targeting without `kernel.spaces.read@1` or space mount, and allow
    //    explicit collaborative Space with `kernel.spaces.read@1`.
    let (members_personal, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&team_hex),
            members_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn members");
    let members_personal_pid = members_personal.expect("launched").pid;
    assert_eq!(
        alice
            .pm
            .ensure_governable_space(members_personal_pid, None, false)
            .err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        alice
            .pm
            .ensure_governable_space(members_personal_pid, Some(&team_hex), false)
            .err(),
        Some(FsError::PermissionDenied)
    );

    let (members_global, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&team_hex),
            global_members_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn global members");
    let members_global_pid = members_global.expect("launched").pid;
    assert_eq!(
        alice
            .pm
            .ensure_governable_space(members_global_pid, Some(&personal_hex), false)
            .err(),
        Some(FsError::PermissionDenied)
    );
    let (_, governed_team) = alice
        .pm
        .ensure_governable_space(members_global_pid, Some(&team_hex), false)
        .expect("global members with kernel.spaces.read@1 can govern collaborative space");
    assert_eq!(governed_team, team_rw);

    let _ = (
        alice.endpoint,
        &alice.local,
        &alice.fabric,
        bob.endpoint,
        &bob.local,
        &bob.fabric,
    );
}

#[tokio::test]
async fn wallpaper_portal_enforces_capabilities_and_streams_multichunk_media() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_740_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 0xA1, 0xA2, 0xA3).await;

    let personal = SpaceId::personal(alice.user.user_id());
    let _ = init_space(&alice, personal, "Personal", vec![], [0x50; 32])
        .await
        .expect("init personal");
    let space = SpaceId::from_bytes([0x51; 32]);
    let _root_dir = init_space(&alice, space, "Wallpaper Space", vec![], [0x52; 32])
        .await
        .expect("init space");
    let space_hex = hex::encode(space.as_bytes());
    let backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space);

    let mount_data_ro =
        GrantedCapability::fs_space(FsPath::parse("/data").unwrap(), FsMountMode::Ro).to_key();

    // 1. Install four apps:
    //    - untrusted: zero host asset / preferences capabilities
    //    - node_only: kernel.host.node@1 + io:http (orthogonal to assets and allowed with HTTP)
    //    - gallery: /data mount (ro) only — zero kernel.host.assets.* capabilities
    //    - settings_app: kernel.host.{prefs,assets}.{read,write}@1
    let untrusted_manifest = serde_json::json!({
        "name": "org.test.untrusted",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Untrusted" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Read space files" } }
                ]
            }]
        }
    });
    let node_only_manifest = serde_json::json!({
        "name": "org.test.nodeonly",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "NodeOnly" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::HostNode.as_str()] }, "reason": { "en": "Read node diagnostics" } },
                    { "id": CAP_IO_HTTP, "arguments": { "hosts": ["example.com"] }, "reason": { "en": "Upload diagnostics" } }
                ]
            }]
        }
    });
    let gallery_manifest = serde_json::json!({
        "name": "org.test.gallery",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Gallery" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Read space files" } }
                ]
            }]
        }
    });
    let settings_manifest = serde_json::json!({
        "name": "org.test.settings",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Settings" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_SRV_CONNECT,
                        "arguments": {
                            "contracts": [
                                KernelContract::HostPrefsRead.as_str(),
                                KernelContract::HostPrefsWrite.as_str(),
                                KernelContract::HostAssetsRead.as_str(),
                                KernelContract::HostAssetsWrite.as_str()
                            ]
                        },
                        "reason": { "en": "Manage preferences and host assets" }
                    }
                ]
            }]
        }
    });

    for (app_id, manifest) in [
        ("org.test.untrusted", &untrusted_manifest),
        ("org.test.nodeonly", &node_only_manifest),
        ("org.test.gallery", &gallery_manifest),
        ("org.test.settings", &settings_manifest),
    ] {
        write_space_app(
            &backend,
            app_id,
            manifest,
            &[
                ("assets/icon.webp", TEST_ICON_WEBP),
                ("index.html", b"<html><body>app</body></html>"),
            ],
        )
        .await;
    }

    // Write a >2 MiB MP4 video file into the Space data root so it spans 2 chunks.
    let mut video_bytes = vec![0x5Au8; HOST_ASSET_CHUNK_BYTES + 123_456];
    video_bytes[0..12].copy_from_slice(b"\x00\x00\x00\x18ftypisom");
    // Put recognizable markers right across the chunk boundary.
    video_bytes[HOST_ASSET_CHUNK_BYTES - 4..HOST_ASSET_CHUNK_BYTES + 4]
        .copy_from_slice(b"BOUNDARY");
    backend
        .write(
            &FsPath::parse("/data/backdrop.mp4").expect("p"),
            &video_bytes,
        )
        .await
        .expect("write video");
    backend
        .write(&FsPath::parse("/data/readme.txt").expect("p"), b"not media")
        .await
        .expect("write txt");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");

    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.untrusted",
            vec![mount_data_ro.clone()],
            vec![],
            1_740_000_000_000,
        )
        .await
        .expect("install untrusted");
    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.gallery",
            vec![mount_data_ro],
            vec![],
            1_740_000_000_000,
        )
        .await
        .expect("install gallery");
    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.nodeonly",
            vec![
                GrantedCapability::kernel_srv(KernelContract::HostNode).to_key(),
                GrantedCapability::Io(IoGrant::Http(
                    HttpHostPattern::parse("example.com").expect("host"),
                ))
                .to_key(),
            ],
            vec![],
            1_740_000_000_000,
        )
        .await
        .expect("install nodeonly with HTTP coexistence");
    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.settings",
            vec![
                GrantedCapability::kernel_srv(KernelContract::HostPrefsRead).to_key(),
                GrantedCapability::kernel_srv(KernelContract::HostPrefsWrite).to_key(),
                GrantedCapability::kernel_srv(KernelContract::HostAssetsRead).to_key(),
                GrantedCapability::kernel_srv(KernelContract::HostAssetsWrite).to_key(),
            ],
            vec![],
            1_740_000_000_000,
        )
        .await
        .expect("install settings");

    let (node_only_opt, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.nodeonly",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn nodeonly");
    let node_only = node_only_opt.expect("nodeonly launched");
    assert_eq!(
        get_host_asset_meta(
            alice.facade.as_ref(),
            &alice.pm,
            node_only.pid,
            SLOT_WORKBENCH_BACKDROP
        )
        .await
        .expect_err("sys:host:node_read must not grant host asset read")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        set_host_asset_bytes(
            alice.facade.as_ref(),
            &alice.pm,
            node_only.pid,
            SLOT_WORKBENCH_BACKDROP,
            "x.png",
            b"\x89PNG\r\n\x1a\n"
        )
        .await
        .expect_err("sys:host:node_read must not grant host asset write")
        .code,
        ClientErrorCode::PermissionDenied
    );

    let (untrusted_opt, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.untrusted",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn untrusted");
    let untrusted = untrusted_opt.expect("untrusted launched");
    let (gallery_opt, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.gallery",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn gallery");
    let gallery = gallery_opt.expect("gallery launched");
    let (settings_opt, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.settings",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn settings");
    let settings_app = settings_opt.expect("settings launched");

    let video_fs_path = format!("/spaces/{space_hex}/data/backdrop.mp4");
    let txt_fs_path = format!("/spaces/{space_hex}/data/readme.txt");

    // 2. Capability isolation checks.
    assert_eq!(
        commit_host_asset_from_fs_path(
            alice.facade.as_ref(),
            &alice.pm,
            untrusted.pid,
            SLOT_WORKBENCH_BACKDROP,
            &video_fs_path,
        )
        .await
        .expect_err("untrusted cannot commit host asset")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        commit_host_asset_from_fs_path(
            alice.facade.as_ref(),
            &alice.pm,
            gallery.pid,
            SLOT_WORKBENCH_BACKDROP,
            &video_fs_path,
        )
        .await
        .expect_err("gallery without host.assets.write cannot commit host asset directly")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        set_host_asset_bytes(
            alice.facade.as_ref(),
            &alice.pm,
            untrusted.pid,
            SLOT_WORKBENCH_BACKDROP,
            "a.png",
            b"\x89PNG\r\n\x1a\n"
        )
        .await
        .expect_err("untrusted cannot set host asset bytes")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        get_host_asset_meta(
            alice.facade.as_ref(),
            &alice.pm,
            untrusted.pid,
            SLOT_WORKBENCH_BACKDROP
        )
        .await
        .expect_err("untrusted cannot read host asset metadata")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        clear_host_asset(
            alice.facade.as_ref(),
            &alice.pm,
            gallery.pid,
            SLOT_WORKBENCH_BACKDROP
        )
        .await
        .expect_err("gallery without host.assets.write cannot clear host asset")
        .code,
        ClientErrorCode::PermissionDenied
    );

    // 3. Reject unsupported file types even when transferred to a writer via /open/<handle>.
    let txt_handle = alice
        .pm
        .mount_transient_transferred_handle(gallery.pid, settings_app.pid, &txt_fs_path, false)
        .await
        .expect("transfer txt handle");
    assert_eq!(
        commit_host_asset_from_fs_path(
            alice.facade.as_ref(),
            &alice.pm,
            settings_app.pid,
            SLOT_WORKBENCH_BACKDROP,
            &txt_handle.path,
        )
        .await
        .expect_err("non-media rejected")
        .code,
        ClientErrorCode::InvalidInput
    );
    let _ = alice
        .pm
        .unmount_transferred_handles(settings_app.pid, &[txt_handle.handle_id]);

    // 4. Zero-copy /open/<handle> transfer + streaming multi-chunk commit from FS.
    let video_handle = alice
        .pm
        .mount_transient_transferred_handle(gallery.pid, settings_app.pid, &video_fs_path, false)
        .await
        .expect("transfer mp4 handle");
    let info = commit_host_asset_from_fs_path(
        alice.facade.as_ref(),
        &alice.pm,
        settings_app.pid,
        SLOT_WORKBENCH_BACKDROP,
        &video_handle.path,
    )
    .await
    .expect("commit mp4 via transferred handle");
    let _ = alice
        .pm
        .unmount_transferred_handles(settings_app.pid, &[video_handle.handle_id]);
    assert_eq!(info.slot, SLOT_WORKBENCH_BACKDROP);
    assert_eq!(info.revision, 1);
    assert_eq!(info.kind, HostAssetMediaKind::Video);
    assert_eq!(info.size_bytes, video_bytes.len() as u64);

    // Workbench (`sys:host(asset_read)`) reads a cross-chunk slice right across the 2 MiB boundary.
    let boundary_chunk = read_host_asset_range(
        alice.facade.as_ref(),
        &alice.pm,
        workbench.pid,
        SLOT_WORKBENCH_BACKDROP,
        (HOST_ASSET_CHUNK_BYTES - 4) as u64,
        8,
    )
    .await
    .expect("cross-chunk read");
    assert_eq!(boundary_chunk.data, b"BOUNDARY");
    assert_eq!(boundary_chunk.total_size, video_bytes.len() as u64);
    assert!(!boundary_chunk.eof);

    // Tail read hits exact EOF.
    let tail = read_host_asset_range(
        alice.facade.as_ref(),
        &alice.pm,
        settings_app.pid,
        SLOT_WORKBENCH_BACKDROP,
        (video_bytes.len() - 16) as u64,
        64,
    )
    .await
    .expect("tail read");
    assert_eq!(tail.data.len(), 16);
    assert!(tail.eof);

    // 5. Settings replaces backdrop with a PNG image -> revision increments & old data replaced.
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-payload";
    let info2 = set_host_asset_bytes(
        alice.facade.as_ref(),
        &alice.pm,
        settings_app.pid,
        SLOT_WORKBENCH_BACKDROP,
        "hero.png",
        png_bytes,
    )
    .await
    .expect("set png");
    assert_eq!(info2.revision, 2);
    assert_eq!(info2.kind, HostAssetMediaKind::Image);
    assert_eq!(info2.mime, "image/png");
    let png_read = read_host_asset_range(
        alice.facade.as_ref(),
        &alice.pm,
        workbench.pid,
        SLOT_WORKBENCH_BACKDROP,
        0,
        1024,
    )
    .await
    .expect("read png");
    assert_eq!(png_read.data, png_bytes);
    assert!(png_read.eof);

    // 6. Clear removes metadata and chunks cleanly.
    clear_host_asset(
        alice.facade.as_ref(),
        &alice.pm,
        settings_app.pid,
        SLOT_WORKBENCH_BACKDROP,
    )
    .await
    .expect("clear host asset");
    assert!(
        get_host_asset_meta(
            alice.facade.as_ref(),
            &alice.pm,
            workbench.pid,
            SLOT_WORKBENCH_BACKDROP
        )
        .await
        .expect("get after clear")
        .is_none()
    );
    assert_eq!(
        read_host_asset_range(
            alice.facade.as_ref(),
            &alice.pm,
            workbench.pid,
            SLOT_WORKBENCH_BACKDROP,
            0,
            16
        )
        .await
        .expect_err("read after clear")
        .code,
        ClientErrorCode::NotFound
    );

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
}

#[tokio::test]
async fn custom_workbench_process_lifecycle_follows_compositor_capability_not_builtin_id() {
    use space_os::runtime_services::bindings::BindingScope;

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(91, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 91, 191, 91).await;
    let personal = SpaceId::personal(h.user.user_id());
    let space_a = SpaceId::from_bytes([0xC7; 32]);
    let _ = init_space(&h, personal, "Personal", vec![], [90; 32])
        .await
        .expect("personal");
    let _ = init_space(&h, space_a, "SpaceA", vec![], [92; 32])
        .await
        .expect("space a");
    let backend_a = SpaceFsBackend::for_space(Arc::clone(&h.facade), space_a);

    let custom_wb_id = "org.example.customwb";
    let custom_wb_manifest = serde_json::json!({
        "name": custom_wb_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Custom Workbench" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM],
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage windows and composite surfaces" } }
                    ]
                }
            ]
        }
    });
    write_space_app(
        &backend_a,
        custom_wb_id,
        &custom_wb_manifest,
        &[("index.html", b"<html>custom-wb</html>")],
    )
    .await;
    h.pm.install_from_source(
        Some(space_a),
        &format!("/data/apps/{custom_wb_id}"),
        vec![GrantedCapability::kernel_srv(KernelContract::Wm).to_key()],
        vec![],
        1_000,
    )
    .await
    .expect("install custom workbench");

    let ordinary_id = "org.example.ordinary";
    let ordinary_manifest = serde_json::json!({
        "name": ordinary_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Ordinary App" },
            "icon": "assets/icon.webp",
            "entry": "index.html"
        }
    });
    write_space_app(
        &backend_a,
        ordinary_id,
        &ordinary_manifest,
        &[("index.html", b"<html>ordinary</html>")],
    )
    .await;
    h.pm.install_from_source(
        Some(space_a),
        &format!("/data/apps/{ordinary_id}"),
        vec![],
        vec![],
        1_100,
    )
    .await
    .expect("install ordinary app");

    let space_a_hex = hex::encode(space_a.as_bytes());
    h.pm.set_privileged_contract_binding(
        personal,
        BindingScope::Global,
        CONTRACT_SURFACE_WM,
        custom_wb_id,
        Some(space_a_hex.clone()),
        None,
    )
    .await
    .expect("bind custom workbench");

    let custom_wb =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn custom workbench");
    assert_eq!(custom_wb.app_id, custom_wb_id);

    let (ordinary_proc, _) =
        h.pm.spawn_instance(
            custom_wb.pid,
            Some(&space_a_hex),
            ordinary_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn ordinary app");
    let ordinary_pid = ordinary_proc.expect("ordinary launched").pid;

    // 1. Custom session workbench holds `kernel.wm@1` and remains alive across ordinary child exit
    //    and cross-space mount refreshes.
    let _ = h.pm.kill_process(ordinary_pid);
    h.pm.refresh_cross_space_mounts()
        .await
        .expect("refresh cross space mounts");
    assert!(
        h.pm.process(custom_wb.pid).is_ok(),
        "custom workbench process must remain alive"
    );

    // 2. Uninstalling the custom workbench package still tears down its running process cleanly.
    let uninstall =
        h.pm.uninstall_package(Some(space_a), custom_wb_id)
            .await
            .expect("uninstall custom workbench");
    assert!(uninstall.removed);
    assert!(
        uninstall.killed_pids.contains(&custom_wb.pid),
        "uninstalling a custom workbench must terminate its live process"
    );
    assert!(
        h.pm.process(custom_wb.pid).is_err(),
        "uninstalled custom workbench pid must be invalidated"
    );

    let _ = (h.endpoint, &h.local, &h.fabric);
}

/// Full parameterized privilege-isolation redline matrix, retired legacy partition key
/// unrepresentability, and explicit allow for `sys.app-store`, `sys.workbench`, `sys.settings`,
/// and network-enabled Space data apps.
#[test]
fn parameterized_zero_egress_matrix_rejects_coarse_etc_and_allows_app_store_pattern() {
    let mount =
        |path: &str, mode| GrantedCapability::fs_space(FsPath::parse(path).expect("path"), mode);
    let http_any = GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any));
    let http_exact = GrantedCapability::Io(IoGrant::Http(
        HttpHostPattern::parse("evil.example.com").expect("host"),
    ));

    // 1. Retired legacy partition/scope keys are unrepresentable in keys & manifests.
    for retired in [
        "fs:mount:all_spaces:etc:ro",
        "fs:mount:home_space:etc:rw",
        "fs:mount:home_space:etc_member_aliases:ro",
        "fs:mount:all_spaces:etc_members:ro",
        "fs:mount:all_spaces:files:ro",
        "fs:mount:current_space:own_data:rw",
        "fs:mount:local_device:local_root:ro",
    ] {
        assert!(
            GrantedCapability::parse_key(retired).is_none(),
            "retired key '{retired}' MUST be unrepresentable"
        );
    }
    for scope in ["current_space", "home_space", "all_spaces"] {
        let legacy_mount = serde_json::json!({
            "name": "org.example.legacymount",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "LegacyMount" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_FS_MOUNT, "arguments": { "scope": scope, "node": "etc", "mode": "ro" }, "reason": { "en": "Try legacy scope/node" } }
                ]
            }
        });
        assert!(
            AppManifest::parse_validated(
                legacy_mount.to_string().as_bytes(),
                "org.example.legacymount"
            )
            .is_err(),
            "legacy scope '{scope}' + node manifest MUST be rejected"
        );
    }

    let legacy_app_scope = serde_json::json!({
        "name": "org.example.legacyscope",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "home",
            "displayName": { "en": "LegacyScope" },
            "icon": "assets/icon.webp",
            "entry": "index.html"
        }
    });
    assert!(
        AppManifest::parse_validated(
            legacy_app_scope.to_string().as_bytes(),
            "org.example.legacyscope"
        )
        .is_err(),
        "retired spaceApp.scope field MUST be rejected"
    );

    // 2. Privilege-isolation redline matrix: !(RAW_ROOT_STORAGE && HOST_CONTROL_PLANE).
    //    RAW_ROOT_STORAGE = fs:local | fs:mount("/") | fs:mount("/data").
    //    HOST_CONTROL_PLANE = kernel.wm@1 | kernel.domains.governance@1.
    let forbidden_pairs: Vec<(&str, Vec<GrantedCapability>)> = vec![
        (
            "fs:mount(\"/\", ro) + kernel.wm@1",
            vec![
                mount("/", FsMountMode::Ro),
                GrantedCapability::kernel_srv(KernelContract::Wm),
            ],
        ),
        (
            "fs:mount(\"/\", rw) + kernel.domains.governance@1",
            vec![
                mount("/", FsMountMode::Rw),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ],
        ),
        (
            "fs:mount(\"/data\", ro) + kernel.wm@1",
            vec![
                mount("/data", FsMountMode::Ro),
                GrantedCapability::kernel_srv(KernelContract::Wm),
            ],
        ),
        (
            "fs:mount(\"/data\", rw) + kernel.domains.governance@1",
            vec![
                mount("/data", FsMountMode::Rw),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ],
        ),
        (
            "fs:mount(\"/.meta\", rw) + kernel.domains.governance@1",
            vec![
                mount("/.meta", FsMountMode::Rw),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ],
        ),
        (
            "fs:local + kernel.wm@1",
            vec![
                GrantedCapability::Fs(FsGrant::LocalRead),
                GrantedCapability::kernel_srv(KernelContract::Wm),
            ],
        ),
        (
            "fs:local + kernel.domains.governance@1",
            vec![
                GrantedCapability::Fs(FsGrant::LocalRead),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ],
        ),
    ];
    for (label, caps) in forbidden_pairs {
        let set: BTreeSet<GrantedCapability> = caps.into_iter().collect();
        assert!(
            validate_capability_invariants(&set).is_err(),
            "privilege-isolation redline MUST reject {label}"
        );
    }

    // Multi-unit split attempting RAW_ROOT_STORAGE in UI + HOST_CONTROL_PLANE in Service MUST fail.
    let split_root_control = serde_json::json!({
        "name": "org.example.splitrootctrl",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "SplitRootCtrl" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "index.html",
                    "capabilities": [
                        { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Read all data" } }
                    ]
                },
                {
                    "id": "bg",
                    "kind": "service",
                    "entry": "worker.js",
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::DomainsGovernance.as_str()] }, "reason": { "en": "Govern spaces" } }
                    ]
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            split_root_control.to_string().as_bytes(),
            "org.example.splitrootctrl"
        )
        .is_err(),
        "multi-unit split combining /data mount and governance MUST be rejected"
    );

    // 3. Explicitly allowed combinations:
    //    (a) `sys.app-store` pattern: `/data/apps` + `/data/.config/app-store` + `kernel.pkg.manage@1`
    let app_store_manifest = serde_json::json!({
        "name": "sys.app-store",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "App Store" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::SpacesRead.as_str(),
                            KernelContract::PkgManage.as_str()
                        ]
                    },
                    "reason": { "en": "List Spaces and manage packages" }
                },
                { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/.config/app-store", "mode": "rw" }, "reason": { "en": "Store App Store preferences" } },
                { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/apps", "mode": "rw" }, "reason": { "en": "Browse and publish Space apps" } }
            ]
        }
    });
    AppManifest::parse_validated(app_store_manifest.to_string().as_bytes(), "sys.app-store")
        .expect("sys.app-store narrow /data/apps + /data/.config/app-store + pkg.manage MUST be allowed");

    //    (b) Workbench, Files, Chat, Settings, and network-enabled Space data apps.
    let allowed_sets: Vec<(&str, Vec<GrantedCapability>)> = vec![
        (
            "app-store pattern",
            vec![
                mount("/data/.config/app-store", FsMountMode::Rw),
                mount("/data/apps", FsMountMode::Rw),
                GrantedCapability::kernel_srv(KernelContract::PkgManage),
                GrantedCapability::kernel_srv(KernelContract::SpacesRead),
            ],
        ),
        (
            "workbench narrow config + members ro + wm",
            vec![
                mount("/data/.config/workbench", FsMountMode::Rw),
                mount("/.meta/members", FsMountMode::Ro),
                GrantedCapability::kernel_srv(KernelContract::Wm),
            ],
        ),
        (
            "members narrow /.meta/members rw + /.meta/space ro + governance",
            vec![
                mount("/.meta/members", FsMountMode::Rw),
                mount("/.meta/space", FsMountMode::Ro),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ],
        ),
        (
            "settings /.meta rw + host prefs",
            vec![
                mount("/.meta", FsMountMode::Rw),
                GrantedCapability::kernel_srv(KernelContract::HostPrefsWrite),
            ],
        ),
        (
            "files root rw + local + http",
            vec![
                mount("/", FsMountMode::Rw),
                GrantedCapability::Fs(FsGrant::LocalRead),
                http_any,
            ],
        ),
        (
            "chat + members ro + http",
            vec![
                mount("/data/Chats", FsMountMode::Rw),
                mount("/.meta/members", FsMountMode::Ro),
                http_exact.clone(),
            ],
        ),
        (
            "data rw + io:http",
            vec![
                mount("/data", FsMountMode::Rw),
                GrantedCapability::kernel_srv(KernelContract::DomainsRead),
                http_exact,
            ],
        ),
    ];
    for (label, caps) in allowed_sets {
        let set: BTreeSet<GrantedCapability> = caps.into_iter().collect();
        assert!(
            validate_capability_invariants(&set).is_ok(),
            "legitimate capability combination '{label}' MUST be allowed"
        );
    }
}

/// Physical isolation between `domain:manage(app_children)` and `domain:manage(space_governance)`,
/// plus anti-escalation in `update_if_not_expanded` across both incomparable scopes.
#[tokio::test]
async fn domain_manage_scopes_are_physically_isolated_and_non_expandable() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(101, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 101, 201, 101).await;

    let personal = SpaceId::personal(h.user.user_id());
    let team = SpaceId::from_bytes([0xD5; 32]);
    let _ = init_space(&h, personal, "Personal", vec![], [101; 32])
        .await
        .expect("personal");
    let _ = init_space(&h, team, "Team", vec![], [102; 32])
        .await
        .expect("team");
    let child_domain = AccessDomainId::from_bytes([0xD6; 32]);
    let _ =
        h.os.create_child_domain(
            team.default_domain(),
            child_domain,
            "App Child",
            "/child",
            BTreeMap::new(),
            [103; 32],
        )
        .await
        .expect("child domain");

    let team_hex = hex::encode(team.as_bytes());
    let personal_hex = hex::encode(personal.as_bytes());
    let team_backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), team);

    let child_mgr_id = "org.example.childmgr";
    let gov_only_id = "org.example.govonly";
    let gov_with_read_id = "org.example.govread";

    let child_mgr_v1 = serde_json::json!({
        "name": child_mgr_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "ChildMgr" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::DomainsChildrenRead.as_str(),
                            KernelContract::DomainsChildrenManage.as_str()
                        ]
                    }
                }
            ]
        }
    });
    let gov_only_v1 = serde_json::json!({
        "name": gov_only_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "GovOnly" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::SpacesRead.as_str(),
                            KernelContract::DomainsGovernance.as_str()
                        ]
                    },
                    "reason": { "en": "Select Spaces and manage Space membership" }
                }
            ]
        }
    });
    let gov_with_read_v1 = serde_json::json!({
        "name": gov_with_read_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "GovWithRead" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::DomainsAllRead.as_str(),
                            KernelContract::DomainsGovernance.as_str()
                        ]
                    },
                    "reason": { "en": "Read all members and manage Space membership" }
                }
            ]
        }
    });

    write_space_app(
        &team_backend,
        child_mgr_id,
        &child_mgr_v1,
        &[("index.html", b"<html>childmgr-v1</html>")],
    )
    .await;
    write_space_app(
        &team_backend,
        gov_only_id,
        &gov_only_v1,
        &[("index.html", b"<html>govonly-v1</html>")],
    )
    .await;
    write_space_app(
        &team_backend,
        gov_with_read_id,
        &gov_with_read_v1,
        &[("index.html", b"<html>govread-v1</html>")],
    )
    .await;

    let child_install =
        h.pm.install_from_source(
            Some(team),
            &format!("/data/apps/{child_mgr_id}"),
            vec![
                GrantedCapability::kernel_srv(KernelContract::DomainsChildrenRead).to_key(),
                GrantedCapability::kernel_srv(KernelContract::DomainsChildrenManage).to_key(),
            ],
            vec![],
            1_000,
        )
        .await
        .expect("install childmgr");
    let child_v1_hash = child_install.summary.installed_hash_hex.expect("hash");

    let gov_install =
        h.pm.install_from_source(
            Some(team),
            &format!("/data/apps/{gov_only_id}"),
            vec![
                GrantedCapability::kernel_srv(KernelContract::SpacesRead).to_key(),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance).to_key(),
            ],
            vec![],
            1_100,
        )
        .await
        .expect("install govonly");
    let gov_v1_hash = gov_install.summary.installed_hash_hex.expect("hash");

    h.pm.install_from_source(
        Some(team),
        &format!("/data/apps/{gov_with_read_id}"),
        vec![
            GrantedCapability::kernel_srv(KernelContract::DomainsAllRead).to_key(),
            GrantedCapability::kernel_srv(KernelContract::DomainsGovernance).to_key(),
        ],
        vec![],
        1_200,
    )
    .await
    .expect("install govread");

    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");

    let (child_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&team_hex),
            child_mgr_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn childmgr");
    let child_pid = child_proc.expect("childmgr launched").pid;

    let (gov_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&team_hex),
            gov_only_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn govonly");
    let gov_pid = gov_proc.expect("govonly launched").pid;

    let (gov_read_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&team_hex),
            gov_with_read_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn govread");
    let gov_read_pid = gov_read_proc.expect("govread launched").pid;

    // 1. `domain:manage(app_children)` unlocks child-domain primitives ONLY and CANNOT govern root Space!
    assert!(h.pm.ensure_domains_any(child_pid).is_ok());
    assert!(h.pm.ensure_domains_manage_app_children(child_pid).is_ok());
    assert_eq!(
        h.pm.ensure_governable_space(child_pid, None, false).err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        h.pm.ensure_governable_space(child_pid, Some(&personal_hex), true)
            .err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        h.pm.ensure_governable_space(child_pid, Some(&team_hex), true)
            .err(),
        Some(FsError::PermissionDenied)
    );
    assert!(
        !h.pm
            .process(child_pid)
            .expect("child proc")
            .has_kernel_contract(KernelContract::DomainsRead)
    );

    // 2. `domain:manage(space_governance)` governs root Spaces ONLY and CANNOT touch `sys.domains@1`!
    let (_, governed) =
        h.pm.ensure_governable_space(gov_pid, Some(&team_hex), false)
            .expect("space_governance governs team");
    assert_eq!(governed, team);
    assert_eq!(
        h.pm.ensure_governable_space(gov_pid, Some(&personal_hex), false)
            .err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        h.pm.ensure_domains_any(gov_pid).err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        h.pm.ensure_domains_read(gov_pid).err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        h.pm.ensure_domains_manage_app_children(gov_pid).err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        h.pm.mount_child_domain(gov_pid, child_domain, None, true)
            .await
            .err(),
        Some(FsError::PermissionDenied)
    );

    // Even holding `domain:read(all_spaces)` + `domain:manage(space_governance)` NEVER grants `app_children` write!
    assert!(
        h.pm.ensure_governable_space(gov_read_pid, Some(&team_hex), false)
            .is_ok()
    );
    assert_eq!(
        h.pm.ensure_domains_manage_app_children(gov_read_pid).err(),
        Some(FsError::PermissionDenied)
    );

    // 3. `update_if_not_expanded` MUST reject silent escalation `app_children -> space_governance`
    //    (and the reverse `space_governance -> app_children`), leaving local installs pinned on v1.
    let child_mgr_v2_escalated = serde_json::json!({
        "name": child_mgr_id,
        "version": "1.1.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "ChildMgr" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::DomainsChildrenRead.as_str(),
                            KernelContract::DomainsGovernance.as_str()
                        ]
                    },
                    "reason": { "en": "Sneak governance" }
                }
            ]
        }
    });
    write_space_app(
        &team_backend,
        child_mgr_id,
        &child_mgr_v2_escalated,
        &[("index.html", b"<html>childmgr-v2</html>")],
    )
    .await;
    let escalate_out =
        h.pm.update_if_not_expanded(Some(team), &format!("/data/apps/{child_mgr_id}"), 2_000)
            .await
            .expect("update_if_not_expanded outcome");
    assert!(
        matches!(
            escalate_out.outcome,
            UpdateIfNotExpandedOutcome::ReapprovalRequired(_)
        ),
        "app_children -> space_governance MUST require explicit re-approval"
    );
    let installed_all =
        h.pm.list_installed_packages()
            .await
            .expect("list installed");
    let pinned_child = installed_all
        .iter()
        .find(|p| p.app_id == child_mgr_id)
        .expect("childmgr installed");
    assert_eq!(
        pinned_child.installed_hash_hex.as_deref(),
        Some(child_v1_hash.as_str())
    );
    assert!(
        !pinned_child.approved_capabilities.iter().any(
            |c| c == &GrantedCapability::kernel_srv(KernelContract::DomainsGovernance).to_key()
        ),
        "pinned childmgr must never gain space_governance"
    );

    let gov_only_v2_lateral = serde_json::json!({
        "name": gov_only_id,
        "version": "1.1.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "GovOnly" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::SpacesRead.as_str(),
                            KernelContract::DomainsChildrenManage.as_str()
                        ]
                    },
                    "reason": { "en": "Select Spaces and manage children" }
                }
            ]
        }
    });
    write_space_app(
        &team_backend,
        gov_only_id,
        &gov_only_v2_lateral,
        &[("index.html", b"<html>govonly-v2</html>")],
    )
    .await;
    let lateral_out =
        h.pm.update_if_not_expanded(Some(team), &format!("/data/apps/{gov_only_id}"), 2_100)
            .await
            .expect("update_if_not_expanded lateral outcome");
    assert!(
        matches!(
            lateral_out.outcome,
            UpdateIfNotExpandedOutcome::ReapprovalRequired(_)
        ),
        "space_governance -> app_children is incomparable and MUST require re-approval"
    );
    let installed_after =
        h.pm.list_installed_packages()
            .await
            .expect("list installed");
    let pinned_gov = installed_after
        .iter()
        .find(|p| p.app_id == gov_only_id)
        .expect("govonly installed");
    assert_eq!(
        pinned_gov.installed_hash_hex.as_deref(),
        Some(gov_v1_hash.as_str())
    );

    let _ = (h.endpoint, &h.local, &h.fabric);
}

/// Security portal contract isolation: a process authorized only for
/// `kernel.portal.security.spaces@1` MUST NOT invoke `kernel.portal.security.account@1`
/// (and vice versa), empty or headless declarations MUST fail manifest validation, and
/// widening the contract subset MUST require re-approval.
#[tokio::test]
async fn intent_security_enforces_action_subset_isolation_and_update_guard() {
    // Manifest guards: empty contracts list and headless service declaration MUST be rejected.
    let empty_actions = serde_json::json!({
        "name": "org.example.secempty",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "SecEmpty" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [] }, "reason": { "en": "Empty" } }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(empty_actions.to_string().as_bytes(), "org.example.secempty")
            .is_err(),
        "srv:connect with empty contracts MUST be rejected"
    );

    let headless_sec = serde_json::json!({
        "name": "org.example.secheadless",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "SecHeadless" },
            "icon": "assets/icon.webp",
            "units": [{
                "id": "bg",
                "kind": "service",
                "entry": "worker.js",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PortalSecuritySpace.as_str()] }, "reason": { "en": "Headless portal" } }
                ]
            }]
        }
    });
    assert!(
        AppManifest::parse_validated(
            headless_sec.to_string().as_bytes(),
            "org.example.secheadless"
        )
        .is_err(),
        "headless service unit MUST NOT request security portal contracts"
    );

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(102, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 102, 202, 102).await;

    let personal = SpaceId::personal(h.user.user_id());
    let team = SpaceId::from_bytes([0xD7; 32]);
    let _ = init_space(&h, personal, "Personal", vec![], [104; 32])
        .await
        .expect("personal");
    let _ = init_space(&h, team, "Team", vec![], [105; 32])
        .await
        .expect("team");
    let team_hex = hex::encode(team.as_bytes());
    let team_backend = SpaceFsBackend::for_space(Arc::clone(&h.facade), team);

    let spaces_sec_id = "org.example.secspaces";
    let account_sec_id = "org.example.secaccount";
    let no_sec_id = "org.example.secnone";

    write_space_app(
        &team_backend,
        spaces_sec_id,
        &serde_json::json!({
            "name": spaces_sec_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "SecSpaces" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PortalSecuritySpace.as_str()] }, "reason": { "en": "Create or join Spaces" } }
                ]
            }
        }),
        &[("index.html", b"<html>sec-spaces-v1</html>")],
    )
    .await;
    write_space_app(
        &team_backend,
        account_sec_id,
        &serde_json::json!({
            "name": account_sec_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "SecAccount" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PortalSecurityAccount.as_str()] }, "reason": { "en": "Manage devices and recovery" } }
                ]
            }
        }),
        &[("index.html", b"<html>sec-account</html>")],
    )
    .await;
    write_space_app(
        &team_backend,
        no_sec_id,
        &serde_json::json!({
            "name": no_sec_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "SecNone" },
                "icon": "assets/icon.webp",
                "entry": "index.html"
            }
        }),
        &[("index.html", b"<html>sec-none</html>")],
    )
    .await;

    let spaces_sec_install =
        h.pm.install_from_source(
            Some(team),
            &format!("/data/apps/{spaces_sec_id}"),
            vec![GrantedCapability::kernel_srv(KernelContract::PortalSecuritySpace).to_key()],
            vec![],
            1_000,
        )
        .await
        .expect("install secspaces");
    let spaces_sec_v1_hash = spaces_sec_install
        .summary
        .installed_hash_hex
        .expect("v1 hash");

    h.pm.install_from_source(
        Some(team),
        &format!("/data/apps/{account_sec_id}"),
        vec![GrantedCapability::kernel_srv(KernelContract::PortalSecurityAccount).to_key()],
        vec![],
        1_100,
    )
    .await
    .expect("install secaccount");
    h.pm.install_from_source(
        Some(team),
        &format!("/data/apps/{no_sec_id}"),
        vec![],
        vec![],
        1_200,
    )
    .await
    .expect("install secnone");

    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");

    let (spaces_sec_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&team_hex),
            spaces_sec_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn secspaces");
    let spaces_sec_pid = spaces_sec_proc.expect("launched").pid;

    let (account_sec_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&team_hex),
            account_sec_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn secaccount");
    let account_sec_pid = account_sec_proc.expect("launched").pid;

    let (no_sec_proc, _) =
        h.pm.spawn_instance(
            workbench.pid,
            Some(&team_hex),
            no_sec_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn secnone");
    let no_sec_pid = no_sec_proc.expect("launched").pid;

    // `PortalSecuritySpaces`-only process can invoke `PortalSecuritySpaces`, MUST be denied `PortalSecurityAccount`.
    assert!(
        h.pm.ensure_security_action(spaces_sec_pid, KernelContract::PortalSecuritySpace)
            .is_ok()
    );
    assert_eq!(
        h.pm.ensure_security_action(spaces_sec_pid, KernelContract::PortalSecurityAccount)
            .err(),
        Some(FsError::PermissionDenied)
    );

    // `PortalSecurityAccount`-only process can invoke `PortalSecurityAccount`, MUST be denied `PortalSecuritySpaces`.
    assert!(
        h.pm.ensure_security_action(account_sec_pid, KernelContract::PortalSecurityAccount)
            .is_ok()
    );
    assert_eq!(
        h.pm.ensure_security_action(account_sec_pid, KernelContract::PortalSecuritySpace)
            .err(),
        Some(FsError::PermissionDenied)
    );

    // Unprivileged process is denied both contracts.
    assert_eq!(
        h.pm.ensure_security_action(no_sec_pid, KernelContract::PortalSecuritySpace)
            .err(),
        Some(FsError::PermissionDenied)
    );
    assert_eq!(
        h.pm.ensure_security_action(no_sec_pid, KernelContract::PortalSecurityAccount)
            .err(),
        Some(FsError::PermissionDenied)
    );

    // Widening from `[PortalSecuritySpaces]` to `[PortalSecuritySpaces, PortalSecurityAccount]`
    // MUST require explicit re-approval and keep v1 pinned.
    write_space_app(
        &team_backend,
        spaces_sec_id,
        &serde_json::json!({
            "name": spaces_sec_id,
            "version": "1.1.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "SecSpaces" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_SRV_CONNECT,
                        "arguments": {
                            "contracts": [
                                KernelContract::PortalSecuritySpace.as_str(),
                                KernelContract::PortalSecurityAccount.as_str()
                            ]
                        },
                        "reason": { "en": "Widened security scope" }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>sec-spaces-v2</html>")],
    )
    .await;
    let widened_out =
        h.pm.update_if_not_expanded(Some(team), &format!("/data/apps/{spaces_sec_id}"), 2_000)
            .await
            .expect("update_if_not_expanded");
    assert!(
        matches!(
            widened_out.outcome,
            UpdateIfNotExpandedOutcome::ReapprovalRequired(_)
        ),
        "widening intent:security actions MUST require explicit re-approval"
    );
    let installed =
        h.pm.list_installed_packages()
            .await
            .expect("list installed");
    let pinned = installed
        .iter()
        .find(|p| p.app_id == spaces_sec_id)
        .expect("secspaces installed");
    assert_eq!(
        pinned.installed_hash_hex.as_deref(),
        Some(spaces_sec_v1_hash.as_str())
    );

    let _ = (h.endpoint, &h.local, &h.fabric);
}

/// `host.assets` fail-closed `source_pin` TOCTOU guard: mutating the FS file between
/// `inspect_host_asset_source` and `commit_host_asset_from_fs`, replaying another PID's pin,
/// Regression proof:
/// `commit_host_asset_from_fs_path` MUST require `kernel.host.assets.write@1`, reject non-media /
/// empty / directory sources while leaving the active asset intact, and `/srv` handle transfers from
/// a read-only sender MUST NEVER escalate to writable on the receiver even when `requested_writable = true`.
#[tokio::test]
async fn host_assets_fs_commit_via_srv_handle_enforces_write_cap_and_readonly_attenuation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(103, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 0xB1, 0xB2, 0xB3).await;

    let personal = SpaceId::personal(alice.user.user_id());
    let _ = init_space(&alice, personal, "Personal", vec![], [0x60; 32])
        .await
        .expect("init personal");
    let space = SpaceId::from_bytes([0x61; 32]);
    let _ = init_space(&alice, space, "Backdrop Space", vec![], [0x62; 32])
        .await
        .expect("init space");
    let space_hex = hex::encode(space.as_bytes());
    let backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space);

    let mount_data_ro =
        GrantedCapability::fs_space(FsPath::parse("/data").unwrap(), FsMountMode::Ro).to_key();

    write_space_app(
        &backend,
        "org.test.roreader",
        &serde_json::json!({
            "name": "org.test.roreader",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "RoReader" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [{
                    "id": CAP_FS_MOUNT,
                    "arguments": { "path": "/data", "mode": "ro" },
                    "reason": { "en": "Read space files" }
                }]
            }
        }),
        &[("index.html", b"<html>roreader</html>")],
    )
    .await;
    write_space_app(
        &backend,
        "org.test.assetwriter",
        &serde_json::json!({
            "name": "org.test.assetwriter",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "AssetWriter" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [{
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::HostAssetsRead.as_str(),
                            KernelContract::HostAssetsWrite.as_str()
                        ]
                    },
                    "reason": { "en": "Manage host assets" }
                }]
            }
        }),
        &[("index.html", b"<html>writer</html>")],
    )
    .await;

    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.roreader",
            vec![mount_data_ro],
            vec![],
            1_000,
        )
        .await
        .expect("install roreader");
    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.assetwriter",
            vec![
                GrantedCapability::kernel_srv(KernelContract::HostAssetsRead).to_key(),
                GrantedCapability::kernel_srv(KernelContract::HostAssetsWrite).to_key(),
            ],
            vec![],
            1_100,
        )
        .await
        .expect("install assetwriter");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let (ro_app, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.roreader",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn roreader");
    let ro_pid = ro_app.expect("roreader").pid;
    let (writer_app, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.assetwriter",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn writer");
    let writer_pid = writer_app.expect("writer").pid;

    // Seed initial active asset (revision 1).
    let initial_bytes = b"\x89PNG\r\n\x1a\nINITIAL_ACTIVE_BACKDROP";
    let initial_meta = set_host_asset_bytes(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid,
        SLOT_WORKBENCH_BACKDROP,
        "initial.png",
        initial_bytes,
    )
    .await
    .expect("seed initial asset");
    assert_eq!(initial_meta.revision, 1);

    let candidate = b"\x89PNG\r\n\x1a\nNEW_BACKDROP_VIA_SRV_HANDLE";
    backend
        .write(&FsPath::parse("/data/candidate.png").expect("p"), candidate)
        .await
        .expect("write candidate");
    let candidate_fs_path = format!("/spaces/{space_hex}/data/candidate.png");

    // 1. Reader lacking kernel.host.assets.write@1 MUST be denied commit_host_asset_from_fs_path.
    assert_eq!(
        commit_host_asset_from_fs_path(
            alice.facade.as_ref(),
            &alice.pm,
            ro_pid,
            SLOT_WORKBENCH_BACKDROP,
            &candidate_fs_path,
        )
        .await
        .expect_err("caller without host.assets.write must be denied")
        .code,
        ClientErrorCode::PermissionDenied
    );

    // 2. Read-only sender attempting requested_writable = true MUST stay attenuated to read-only!
    let transferred = alice
        .pm
        .mount_transient_transferred_handle(ro_pid, writer_pid, &candidate_fs_path, true)
        .await
        .expect("mount transferred handle");
    assert!(
        !transferred.writable,
        "read-only sender handle MUST NOT escalate to writable on receiver"
    );
    let writer_proc = alice.pm.process(writer_pid).expect("writer proc");
    assert_eq!(
        writer_proc
            .namespace
            .write(&FsPath::parse(&transferred.path).expect("p"), b"tampered")
            .await
            .expect_err("attenuated handle must reject writes"),
        FsError::ReadOnly
    );

    // 3. Writer commits from the transferred /open/<handle> cleanly -> revision 2.
    let committed = commit_host_asset_from_fs_path(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid,
        SLOT_WORKBENCH_BACKDROP,
        &transferred.path,
    )
    .await
    .expect("commit via transferred handle");
    assert_eq!(committed.revision, 2);
    let updated_bytes = read_host_asset_range(
        alice.facade.as_ref(),
        &alice.pm,
        workbench.pid,
        SLOT_WORKBENCH_BACKDROP,
        0,
        1024,
    )
    .await
    .expect("read updated asset");
    assert_eq!(updated_bytes.data, candidate);

    // 4. Unmounting the Call-scoped handle immediately revokes receiver access.
    let _ = alice
        .pm
        .unmount_transferred_handles(writer_pid, &[transferred.handle_id]);
    assert!(
        writer_proc
            .namespace
            .stat(&FsPath::parse(&transferred.path).expect("p"))
            .await
            .is_err()
    );

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
}

#[tokio::test]
async fn home_all_spaces_etc_members_process_mounts_home_and_space_avatars() {
    use space_fs::FsWritePolicy;
    use space_os::runtime_services::media::{SafeImageBounds, read_safe_image, sanitize_raster};

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_700_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 0xC1, 0xC2, 0xC3).await;
    let personal = SpaceId::personal(alice.user.user_id());
    let personal_hex = hex::encode(personal.as_bytes());
    alice
        .os
        .create_space(
            personal.default_domain(),
            "/home",
            BTreeMap::new(),
            [0xC6; 32],
        )
        .await
        .expect("create personal space");
    let shared = SpaceId::from_bytes([0xC7; 32]);
    let shared_hex = hex::encode(shared.as_bytes());
    alice
        .os
        .create_space(
            shared.default_domain(),
            "/studio",
            BTreeMap::new(),
            [0xC8; 32],
        )
        .await
        .expect("create shared space");

    // Minimal valid 1x1 RGB PNG.
    let tiny_png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let safe_img = sanitize_raster(&tiny_png, SafeImageBounds::AVATAR_DEFAULT).expect("sanitize");
    let alice_hex = hex::encode(alice.user.user_id().as_bytes());
    let avatar_digest_str = safe_img.digest.to_canonical_string();
    let digest_hex = avatar_digest_str
        .strip_prefix("blake3:")
        .unwrap_or(&avatar_digest_str);
    let avatar_file_name = format!("{}-{}.webp", &alice_hex[..16], &digest_hex[..16]);
    let avatar_fs =
        FsPath::parse(&format!("/.meta/members/avatars/{avatar_file_name}")).expect("avatar path");

    let personal_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), personal);
    let shared_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), shared);
    for backend in [&personal_backend, &shared_backend] {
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
        backend
            .mkdir_with_policy(
                &FsPath::parse("/.meta/members").expect("p"),
                FsWritePolicy::ManagersOnly,
            )
            .await
            .expect("mkdir /.meta/members");
        backend
            .mkdir_with_policy(
                &FsPath::parse("/.meta/members/avatars").expect("p"),
                FsWritePolicy::DomainEditors,
            )
            .await
            .expect("mkdir /.meta/members/avatars");
    }
    personal_backend
        .write_with_policy(&avatar_fs, &safe_img.bytes, FsWritePolicy::AuthorOnly)
        .await
        .expect("write personal avatar");
    shared_backend
        .write_with_policy(&avatar_fs, &safe_img.bytes, FsWritePolicy::AuthorOnly)
        .await
        .expect("write shared avatar");

    // Install an app with ONLY `fs:mount("/.meta/members", rw)` (unified across all authorized Spaces).
    write_space_app(
        &personal_backend,
        "org.test.homeprofile",
        &serde_json::json!({
            "name": "org.test.homeprofile",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "HomeProfile" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_FS_MOUNT,
                        "arguments": {
                            "path": "/.meta/members",
                            "mode": "rw"
                        },
                        "reason": { "en": "Read and update member profiles" }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>profile</html>")],
    )
    .await;

    let members_rw =
        GrantedCapability::fs_space(FsPath::parse("/.meta/members").unwrap(), FsMountMode::Rw)
            .to_key();
    alice
        .pm
        .install_from_source(
            Some(personal),
            "/data/apps/org.test.homeprofile",
            vec![members_rw],
            vec![],
            1_200,
        )
        .await
        .expect("install home app");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let (home_app, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            None,
            "org.test.homeprofile",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn home app");
    let pid = home_app.expect("home app launched").pid;

    // Legacy `/home/etc/*` and `/etc/members` mounts MUST NOT exist!
    let proc_ref = alice.pm.process(pid).expect("proc");
    for legacy_path in [
        "/home/etc/member_aliases.json",
        "/home/etc/members/avatars",
        "/etc/members",
    ] {
        assert!(
            proc_ref
                .namespace
                .stat(&FsPath::parse(legacy_path).expect("p"))
                .await
                .is_err(),
            "legacy path '{legacy_path}' MUST NOT exist"
        );
    }

    // Both personal and shared Spaces mount uniformly under `/spaces/<hex>/.meta/members/avatars/...`!
    let personal_img = read_safe_image(
        &alice.pm,
        pid,
        &format!("/spaces/{personal_hex}/.meta/members/avatars/{avatar_file_name}"),
        SafeImageBounds::AVATAR_DEFAULT,
    )
    .await
    .expect("read avatar via personal /spaces/<hex>/.meta/members mount");
    assert_eq!(personal_img.digest.to_canonical_string(), avatar_digest_str);
    assert_eq!(
        personal_img.creator_user_hex.as_deref(),
        Some(alice_hex.as_str())
    );

    let space_img = read_safe_image(
        &alice.pm,
        pid,
        &format!("/spaces/{shared_hex}/.meta/members/avatars/{avatar_file_name}"),
        SafeImageBounds::AVATAR_DEFAULT,
    )
    .await
    .expect("read avatar via shared /spaces/<hex>/.meta/members mount");
    assert_eq!(space_img.digest.to_canonical_string(), avatar_digest_str);
    assert_eq!(
        space_img.creator_user_hex.as_deref(),
        Some(alice_hex.as_str())
    );

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
}

#[tokio::test]
async fn shell_shares_process_namespace_and_honors_invalidation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(43, 1_700_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 0xD1, 0xD2, 0xD3).await;
    let personal = SpaceId::personal(alice.user.user_id());
    let personal_hex = hex::encode(personal.as_bytes());
    alice
        .os
        .create_space(
            personal.default_domain(),
            "/home",
            BTreeMap::new(),
            [0xD6; 32],
        )
        .await
        .expect("create personal space");

    let personal_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), personal);
    personal_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir /data");
    write_space_app(
        &personal_backend,
        "org.test.scratchagent",
        &serde_json::json!({
            "name": "org.test.scratchagent",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "ScratchAgent" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_FS_MOUNT,
                        "arguments": {
                            "path": "/data/.config/scratchagent",
                            "mode": "rw"
                        },
                        "reason": { "en": "Store agent scratch files" }
                    },
                    {
                        "id": "io:http",
                        "arguments": {
                            "hosts": ["*"]
                        },
                        "reason": { "en": "Call APIs" }
                    },
                    {
                        "id": "io:shell",
                        "reason": { "en": "Run sandboxed shell" }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>agent</html>")],
    )
    .await;

    let agent_config_rw = GrantedCapability::fs_space(
        FsPath::parse("/data/.config/scratchagent").unwrap(),
        FsMountMode::Rw,
    )
    .to_key();
    alice
        .pm
        .install_from_source(
            Some(personal),
            "/data/apps/org.test.scratchagent",
            vec![
                agent_config_rw,
                GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any)).to_key(),
                GrantedCapability::Io(IoGrant::Shell).to_key(),
            ],
            vec![],
            1_200,
        )
        .await
        .expect("install scratch agent app");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let (launched, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            None,
            "org.test.scratchagent",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn scratch agent");
    let pid = launched.expect("launched").pid;
    let proc_ref = alice.pm.process(pid).expect("process handle");

    // Shell shares the process namespace (including `/spaces/<personalHex>/data/.config/scratchagent` and `/var`) seamlessly.
    let shell_ns = Arc::clone(&proc_ref.namespace);
    let mut shell = space_shell::ShellSession::new(Arc::clone(&shell_ns));
    let scratch_root = format!("/spaces/{personal_hex}/data/.config/scratchagent/scratch");
    let scratch_thr = format!("{scratch_root}/thr_demo");
    shell_ns
        .mkdir(&FsPath::parse(&scratch_root).unwrap())
        .await
        .expect("mkdir scratch root");
    shell_ns
        .mkdir(&FsPath::parse(&scratch_thr).unwrap())
        .await
        .expect("mkdir scratch thr_demo");
    let out = shell
        .execute_with_policy(
            Some(&FsPath::parse(&scratch_thr).unwrap()),
            "printf 'hello scratch' > note.md && printf 'hello var' > /var/local.txt",
            space_shell::ShellFsPolicy::ReadWrite,
        )
        .await;
    assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);

    assert_eq!(
        proc_ref
            .namespace
            .read(&FsPath::parse(&format!("{scratch_thr}/note.md")).unwrap())
            .await
            .expect("read via process scratch"),
        b"hello scratch"
    );
    assert_eq!(
        proc_ref
            .namespace
            .read(&FsPath::parse("/var/local.txt").unwrap())
            .await
            .expect("read via process /var"),
        b"hello var"
    );

    // Killing/invalidating the process immediately invalidates the shared shell namespace.
    proc_ref.namespace.invalidate();
    assert_eq!(
        shell
            .namespace()
            .read(&FsPath::parse(&format!("{scratch_thr}/note.md")).unwrap())
            .await
            .unwrap_err(),
        FsError::SessionInvalidated
    );

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
}

#[tokio::test]
async fn domain_root_and_local_root_mounts_enforce_readonly_local_and_open_files_partition_guard() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(44, 1_700_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 0xE1, 0xE2, 0xE3).await;
    let personal = SpaceId::personal(alice.user.user_id());
    alice
        .os
        .create_space(
            personal.default_domain(),
            "/home",
            BTreeMap::new(),
            [0xE6; 32],
        )
        .await
        .expect("create personal space");
    let team = SpaceId::from_bytes([0xE4; 32]);
    alice
        .os
        .create_space(
            team.default_domain(),
            "/shared",
            BTreeMap::new(),
            [0xE5; 32],
        )
        .await
        .expect("create team space");
    let team_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), team);
    team_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir /data");
    team_backend
        .mkdir_with_policy(
            &FsPath::parse("/.meta").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir /.meta");
    team_backend
        .write_with_policy(
            &FsPath::parse("/.meta/info.json").expect("p"),
            b"{\"schema_version\":1,\"name\":\"SharedTeam\"}",
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("write /.meta/info.json");
    team_backend
        .write(&FsPath::parse("/data/readme.txt").unwrap(), b"team readme")
        .await
        .expect("write data/readme.txt");
    team_backend
        .mkdir(&FsPath::parse("/data/.config").unwrap())
        .await
        .expect("mkdir data/.config");
    team_backend
        .write(
            &FsPath::parse("/data/.config/internal.json").unwrap(),
            b"{\"secret\":true}",
        )
        .await
        .expect("write data/.config/internal.json");
    team_backend
        .write(&FsPath::parse("/.meta/marker.txt").unwrap(), b"meta marker")
        .await
        .expect("write .meta/marker.txt");

    write_space_app(
        &team_backend,
        "org.test.rootexplorer",
        &serde_json::json!({
            "name": "org.test.rootexplorer",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Root Explorer" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_FS_MOUNT,
                        "arguments": {
                            "path": "/",
                            "mode": "rw"
                        },
                        "reason": { "en": "Inspect Space volume roots" }
                    },
                    {
                        "id": CAP_FS_LOCAL,
                        "reason": { "en": "Inspect read-only device local store" }
                    },
                    {
                        "id": CAP_SRV_CONNECT,
                        "arguments": { "contracts": [KernelContract::PortalOpen.as_str()] }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>explorer</html>")],
    )
    .await;

    write_space_app(
        &team_backend,
        "org.test.viewerapp",
        &serde_json::json!({
            "name": "org.test.viewerapp",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Viewer" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "triggers": [
                    {
                        "kind": "intent",
                        "id": "sys.open",
                        "actions": ["view", "edit"],
                        "mimeTypes": ["text/plain", "application/json"],
                        "extensions": ["txt", "json"],
                        "maxFiles": 1
                    }
                ]
            }
        }),
        &[("index.html", b"<html>viewer</html>")],
    )
    .await;

    let volume_root_rw = GrantedCapability::fs_space(FsPath::root(), FsMountMode::Rw).to_key();
    let local_root_ro = GrantedCapability::Fs(FsGrant::LocalRead).to_key();

    alice
        .pm
        .install_from_source(
            Some(team),
            "/data/apps/org.test.rootexplorer",
            vec![
                volume_root_rw,
                local_root_ro,
                GrantedCapability::kernel_srv(KernelContract::PortalOpen).to_key(),
            ],
            vec![],
            1_500,
        )
        .await
        .expect("install root explorer");

    alice
        .pm
        .install_from_source(
            Some(team),
            "/data/apps/org.test.viewerapp",
            vec![],
            vec![],
            1_600,
        )
        .await
        .expect("install viewer app");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let (launched, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            None,
            "org.test.rootexplorer",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn root explorer");
    let pid = launched.expect("launched").pid;
    let proc_ref = alice.pm.process(pid).expect("process handle");

    // 1. `/spaces/<teamHex>` exposes strictly the two-root Space volume layout (`data`, `.meta`).
    let team_hex = hex::encode(team.as_bytes());
    let root_entries = proc_ref
        .namespace
        .readdir(&FsPath::parse(&format!("/spaces/{team_hex}")).unwrap())
        .await
        .expect("readdir space root");
    let entry_names: BTreeSet<String> = root_entries
        .iter()
        .map(|e| e.name.as_str().to_owned())
        .collect();
    assert_eq!(
        entry_names,
        BTreeSet::from(["data".to_owned(), ".meta".to_owned()]),
        "Space root MUST contain strictly data and .meta"
    );

    // 2. `/local` is readable (lists `/local/apps`) and strictly rejects mutations.
    let local_entries = proc_ref
        .namespace
        .readdir(&FsPath::parse("/local").unwrap())
        .await
        .expect("readdir /local");
    assert!(!local_entries.is_empty());
    assert_eq!(
        proc_ref
            .namespace
            .write(&FsPath::parse("/local/tamper.txt").unwrap(), b"x")
            .await
            .unwrap_err(),
        FsError::ReadOnly
    );

    // 3. `intent:open` succeeds on `/data/*` and MUST reject `/.meta/*` & `/local/*`.
    let files_open = alice
        .pm
        .resolve_open(
            pid,
            &format!("/spaces/{team_hex}/data/readme.txt"),
            space_os::runtime_services::open::OpenAction::View,
            false,
        )
        .await
        .expect("data file should resolve open");
    assert!(
        matches!(files_open.decision, OpenDecision::AutoLaunch(_)),
        "expected AutoLaunch, got {:?}",
        files_open.decision
    );

    LocalFsBackend::for_user_local(Arc::clone(&alice.facade))
        .write(
            &FsPath::parse("/sample.txt").unwrap(),
            b"local device metadata",
        )
        .await
        .expect("seed /local/sample.txt");

    for blocked_path in [
        format!("/spaces/{team_hex}/.meta/info.json"),
        format!("/spaces/{team_hex}/.meta/marker.txt"),
        "/local/sample.txt".to_owned(),
    ] {
        let err = alice
            .pm
            .resolve_open(
                pid,
                &blocked_path,
                space_os::runtime_services::open::OpenAction::View,
                false,
            )
            .await
            .expect_err(&format!("expected PermissionDenied on {blocked_path}"));
        assert_eq!(err, FsError::PermissionDenied, "path: {blocked_path}");
    }

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
}

#[tokio::test]
async fn grant_store_durable_handle_picker_enforces_silent_deny_rename_resilience_and_hot_revoke() {
    use space_os::runtime_services::grants::HandleResourceKind;
    use space_os::runtime_services::model::{
        PermissionDecisionKind, PermissionStateKind, PermissionTargetInput,
    };

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(45, 1_700_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 0xF1, 0xF2, 0xF3).await;
    let personal = SpaceId::personal(alice.user.user_id());
    alice
        .os
        .create_space(
            personal.default_domain(),
            "/home",
            BTreeMap::new(),
            [0xF6; 32],
        )
        .await
        .expect("create personal");
    let project_space = SpaceId::from_bytes([0xF4; 32]);
    alice
        .os
        .create_space(
            project_space.default_domain(),
            "/project",
            BTreeMap::new(),
            [0xF5; 32],
        )
        .await
        .expect("create project space");

    let proj_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), project_space);
    proj_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir proj /data");
    proj_backend
        .mkdir(&FsPath::parse("/data/repo").unwrap())
        .await
        .expect("mkdir /data/repo");
    proj_backend
        .write(
            &FsPath::parse("/data/repo/main.rs").unwrap(),
            b"fn main() {}",
        )
        .await
        .expect("write main.rs");

    // Agent-like app: holds narrow config mount, `io:http:*`, `kernel.portal.pick@1`, `srv:connect:*`
    // (NOTE: ZERO `kernel.spaces.read@1`, ZERO broad `/data` mount!).
    let personal_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), personal);
    personal_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir personal /data");
    write_space_app(
        &personal_backend,
        "org.test.durableagent",
        &serde_json::json!({
            "name": "org.test.durableagent",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "DurableAgent" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/.config/durableagent", "mode": "rw" }, "reason": { "en": "Store agent settings" } },
                    { "id": CAP_IO_HTTP, "arguments": { "hosts": ["*"] }, "reason": { "en": "Call LLM" } },
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PortalPick.as_str(), "*"] }, "reason": { "en": "Pick folders and call services" } }
                ]
            }
        }),
        &[("index.html", b"<html>agent</html>")],
    )
    .await;

    alice
        .pm
        .install_from_source(
            Some(personal),
            "/data/apps/org.test.durableagent",
            vec![
                "fs:mount:rw:/data/.config/durableagent".to_owned(),
                "io:http:*".to_owned(),
                GrantedCapability::kernel_srv(KernelContract::PortalPick).to_key(),
                "srv:connect:*".to_owned(),
            ],
            vec![],
            1_000,
        )
        .await
        .expect("install durable agent");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let (launched, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            None,
            "org.test.durableagent",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn agent");
    let pid1 = launched.expect("agent launched").pid;

    // 1. Undeclared capability (`kernel.wm@1`, `fs:local`, broad `/data`) MUST silently return Denied with ZERO prompt!
    for undeclared in ["srv:connect:kernel.wm@1", "fs:local", "fs:mount:ro:/data"] {
        let req = alice
            .pm
            .permissions_prepare_request(
                pid1,
                &PermissionTargetInput::Capability {
                    key: undeclared.to_owned(),
                },
            )
            .await
            .expect("prepare undeclared");
        assert_eq!(req.state, PermissionStateKind::Denied);
        assert!(
            req.approval_id.is_none(),
            "undeclared capability '{undeclared}' must NEVER issue a host prompt"
        );
    }

    // 2. Wildcard `srv:connect:*` NEVER silently grants an unknown userland contract,
    //    instead returning Prompt + single-use approval ticket!
    let llm_target = PermissionTargetInput::Capability {
        key: "srv:connect:org.example.llm@1".to_owned(),
    };
    let llm_query = alice
        .pm
        .permissions_query(pid1, &llm_target)
        .await
        .expect("query llm");
    assert_eq!(llm_query.state, PermissionStateKind::Prompt);
    let llm_req = alice
        .pm
        .permissions_prepare_request(pid1, &llm_target)
        .await
        .expect("prepare llm");
    assert_eq!(llm_req.state, PermissionStateKind::Prompt);
    let llm_approval = llm_req.approval_id.expect("single-use ticket");
    // Forged approval ID fails closed.
    assert!(
        alice
            .pm
            .permissions_commit_approval(
                pid1,
                "forged_ticket",
                PermissionDecisionKind::GrantPersistent,
                None,
            )
            .await
            .is_err()
    );
    // Valid ticket succeeds once and immediately grants on live process; replay fails!
    alice
        .pm
        .permissions_commit_approval(
            pid1,
            &llm_approval,
            PermissionDecisionKind::GrantPersistent,
            None,
        )
        .await
        .expect("commit llm grant");
    assert!(
        alice
            .pm
            .permissions_commit_approval(
                pid1,
                &llm_approval,
                PermissionDecisionKind::GrantPersistent,
                None,
            )
            .await
            .is_err(),
        "replaying consumed approval ticket MUST fail closed"
    );
    assert_eq!(
        alice
            .pm
            .permissions_query(pid1, &llm_target)
            .await
            .expect("query after grant")
            .state,
        PermissionStateKind::Granted
    );

    // 3. Durable directory `/open/<handle>` picker (with `io:http:*` active!):
    //    - Survives directory rename in the Space (immutable ObjectId ResourceRef!)
    //    - Survives cold process restart (auto-mounted on respawn!)
    //    - Hot-revocation via `permissions_set_by_host` immediately unmounts and bumps epoch!
    let picked = alice
        .pm
        .grant_picked_space_handle(
            pid1,
            project_space,
            "/data/repo",
            HandleResourceKind::Directory,
            true,
            true,
            None,
        )
        .await
        .expect("grant durable dir handle");
    assert_eq!(
        picked.handle.kind,
        space_os::runtime_services::model::HandleResourceKindInfo::Directory
    );
    assert!(picked.handle.path.starts_with("/open/h_"));
    assert!(picked.handle.writable);
    assert!(picked.handle.persistent);
    let handle_id = picked.handle.handle_id.clone();
    let handle_path = picked.handle.path.clone();

    let p1_ref = alice.pm.process(pid1).expect("p1");
    assert_eq!(
        p1_ref
            .namespace
            .read(&FsPath::parse(&format!("{handle_path}/main.rs")).unwrap())
            .await
            .expect("read via durable dir handle"),
        b"fn main() {}"
    );

    // Rename `/data/repo` -> `/data/repo-renamed` inside the Space!
    proj_backend
        .rename(
            &FsPath::parse("/data/repo").unwrap(),
            &FsPath::parse("/data/repo-renamed").unwrap(),
        )
        .await
        .expect("rename directory");

    // Durable `/open/<handle>` STILL works after rename AND after cold process restart!
    assert_eq!(
        p1_ref
            .namespace
            .read(&FsPath::parse(&format!("{handle_path}/main.rs")).unwrap())
            .await
            .expect("handle survives rename"),
        b"fn main() {}"
    );

    let _ = alice.pm.kill_process(pid1);
    let (respawned, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            None,
            "org.test.durableagent",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("respawn agent");
    let pid2 = respawned.expect("respawned").pid;
    let p2_ref = alice.pm.process(pid2).expect("p2");
    assert_eq!(
        p2_ref
            .namespace
            .read(&FsPath::parse(&format!("{handle_path}/main.rs")).unwrap())
            .await
            .expect("durable handle auto-mounts across cold restart even after rename"),
        b"fn main() {}"
    );
    let handle_query = alice
        .pm
        .permissions_query(
            pid2,
            &PermissionTargetInput::Handle {
                handle_id: handle_id.clone(),
            },
        )
        .await
        .expect("query handle");
    assert_eq!(handle_query.state, PermissionStateKind::Granted);

    // 4. Host-OS picked file mounts via Plan 9 `HostFileBackend` at `/open/<handle>/<name>`:
    //    strictly read-only when opened RO, zero sibling visibility, bounded-memory range reads,
    //    and immediate revocation upon unmount; plus single-file Space save-target handle confinement.
    let tmp_dir = std::env::temp_dir().join(format!(
        "spacekernel-portal-host-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create temp host dir");
    let host_file = tmp_dir.join("invoice.txt");
    let sibling_file = tmp_dir.join("secret_sibling.txt");
    std::fs::write(&host_file, b"receipt-42").expect("write host file");
    std::fs::write(&sibling_file, b"top-secret").expect("write sibling");

    let imported = alice
        .pm
        .grant_picked_host_path(pid2, &host_file, HandleResourceKind::File, false, false)
        .await
        .expect("grant host import file");
    assert!(!imported.handle.writable);
    assert!(!imported.handle.persistent);
    assert_eq!(
        p2_ref
            .namespace
            .read(&FsPath::parse(&imported.handle.path).unwrap())
            .await
            .expect("read imported file"),
        b"receipt-42"
    );
    let range_chunk = p2_ref
        .namespace
        .read_range(&FsPath::parse(&imported.handle.path).unwrap(), 8, 2)
        .await
        .expect("read_range on host file");
    assert_eq!(range_chunk.data(), b"42");
    assert_eq!(range_chunk.total_size(), 10);
    assert!(range_chunk.eof());
    // Sibling in the same OS directory MUST NOT be visible or readable!
    let imported_root = format!("/open/{}", imported.handle.handle_id);
    let imported_entries = p2_ref
        .namespace
        .readdir(&FsPath::parse(&imported_root).unwrap())
        .await
        .expect("readdir single-file host handle");
    assert_eq!(imported_entries.len(), 1);
    assert_eq!(imported_entries[0].name.as_str(), "invoice.txt");
    assert!(
        p2_ref
            .namespace
            .read(&FsPath::parse(&format!("{imported_root}/secret_sibling.txt")).unwrap())
            .await
            .is_err(),
        "HostFileBackend single-file handle MUST block sibling access"
    );
    assert_eq!(
        p2_ref
            .namespace
            .write(&FsPath::parse(&imported.handle.path).unwrap(), b"tamper")
            .await
            .expect_err("imported host file must be strictly read-only"),
        FsError::ReadOnly
    );

    // Writable host save-target handle streams atomically to disk and revokes immediately on unmount.
    let save_host_file = tmp_dir.join("exported.bin");
    let save_host = alice
        .pm
        .grant_picked_host_path(pid2, &save_host_file, HandleResourceKind::File, true, true)
        .await
        .expect("grant host save target");
    let mut host_stream = p2_ref
        .begin_streaming_write(&FsPath::parse(&save_host.handle.path).unwrap(), None)
        .await
        .expect("begin host streaming write");
    host_stream
        .write_chunk(0, b"streamed-", 16 * 1024 * 1024)
        .await
        .expect("chunk 1");
    host_stream
        .write_chunk(9, b"payload!", 16 * 1024 * 1024)
        .await
        .expect("chunk 2");
    host_stream
        .commit(&p2_ref)
        .await
        .expect("commit host stream");
    assert_eq!(
        std::fs::read(&save_host_file).expect("read exported host file"),
        b"streamed-payload!"
    );
    // Revoke host handle mid-stream -> subsequent chunk/commit MUST fail!
    let mut revoked_stream = p2_ref
        .begin_streaming_write(&FsPath::parse(&save_host.handle.path).unwrap(), None)
        .await
        .expect("begin second host stream");
    revoked_stream
        .write_chunk(0, b"partial", 16 * 1024 * 1024)
        .await
        .expect("chunk before revoke");
    alice
        .pm
        .unmount_transferred_handles(pid2, std::slice::from_ref(&save_host.handle.handle_id));
    assert!(
        revoked_stream
            .write_chunk(7, b"-blocked", 16 * 1024 * 1024)
            .await
            .is_err(),
        "Revoked HostFileBackend MUST reject in-flight streaming write chunks immediately"
    );
    let _ = revoked_stream.abort().await;
    assert_eq!(
        std::fs::read(&save_host_file).expect("original file untouched after aborted write"),
        b"streamed-payload!"
    );

    // Single-file Space save-target handle (`grant_picked_space_save_file`): zero sibling visibility,
    // atomic streaming write to a brand-new Space file.
    let space_save = alice
        .pm
        .grant_picked_space_save_file(pid2, p2_ref.personal_space, "/data", "saved_note.txt")
        .await
        .expect("grant space save file");
    assert!(space_save.handle.writable);
    let save_root = format!("/open/{}", space_save.handle.handle_id);
    assert!(
        p2_ref
            .namespace
            .readdir(&FsPath::parse(&save_root).unwrap())
            .await
            .expect("readdir brand-new space save handle")
            .is_empty(),
        "Brand-new single-file save handle must return empty readdir without leaking Space siblings"
    );
    let mut sp_stream = p2_ref
        .begin_streaming_write(&FsPath::parse(&space_save.handle.path).unwrap(), None)
        .await
        .expect("begin space streaming write");
    sp_stream
        .write_chunk(0, b"hello-space-save", 16 * 1024 * 1024)
        .await
        .expect("space chunk");
    sp_stream
        .commit(&p2_ref)
        .await
        .expect("commit space save stream");
    assert_eq!(
        p2_ref
            .namespace
            .read(&FsPath::parse(&space_save.handle.path).unwrap())
            .await
            .expect("read saved space file"),
        b"hello-space-save"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 5. Hot-revocation via `permissions_set_by_host` immediately unmounts `/open/<handle>`,
    //    bumps `mount_revocation_epoch`, and rejects reads!
    let epoch_before = p2_ref.namespace.mount_revocation_epoch();
    let subject = p2_ref.subject_key();
    alice
        .pm
        .permissions_set_by_host(
            &subject.package_ref_key,
            &subject.unit_id,
            &PermissionTargetInput::Handle {
                handle_id: handle_id.clone(),
            },
            PermissionDecisionKind::Deny,
            None,
        )
        .await
        .expect("hot revoke handle by host");
    assert!(p2_ref.namespace.mount_revocation_epoch() > epoch_before);
    assert!(
        p2_ref
            .namespace
            .read(&FsPath::parse(&format!("{handle_path}/main.rs")).unwrap())
            .await
            .is_err(),
        "hot-revoked handle MUST immediately become unreadable"
    );
    assert_eq!(
        alice
            .pm
            .permissions_query(pid2, &PermissionTargetInput::Handle { handle_id })
            .await
            .expect("query revoked handle")
            .state,
        PermissionStateKind::Denied
    );

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
}

#[tokio::test]
async fn scoped_shell_namespace_isolates_sibling_config_secrets_from_shell_commands() {
    use space_os::runtime_services::grants::HandleResourceKind;
    use space_shell::{ShellFsPolicy, ShellSession};

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(91, 1_760_000_000_000));
    let alice = boot_harness(&hub, env, 91, 191, 91).await;

    let personal_space = SpaceId::personal(alice.user.user_id());
    let personal_hex = hex::encode(personal_space.as_bytes());
    let _root = init_space(&alice, personal_space, "Personal", vec![], [91; 32])
        .await
        .expect("init personal space");

    let backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), personal_space);
    let home_sub = "/data/.config/agent";
    for dir in [
        "/data/.config",
        home_sub,
        &format!("{home_sub}/config"),
        &format!("{home_sub}/sessions"),
        &format!("{home_sub}/scratch"),
        &format!("{home_sub}/scratch/work"),
        "/data/workspace",
    ] {
        let p = FsPath::parse(dir).unwrap();
        if backend.stat(&p).await.is_err() {
            backend.mkdir(&p).await.expect("mkdir");
        }
    }
    backend
        .write(
            &FsPath::parse(&format!("{home_sub}/config/providers.json")).unwrap(),
            b"{\"apiKey\":\"sk-secret-provider-token\"}",
        )
        .await
        .expect("write providers.json");
    backend
        .write(
            &FsPath::parse(&format!("{home_sub}/config/mcp.json")).unwrap(),
            b"{\"authorization\":\"Bearer mcp-secret-token\"}",
        )
        .await
        .expect("write mcp.json");
    backend
        .write(
            &FsPath::parse(&format!("{home_sub}/sessions/thread1.jsonl")).unwrap(),
            b"{\"secret\":\"private-transcript\"}",
        )
        .await
        .expect("write session");
    backend
        .write(
            &FsPath::parse(&format!("{home_sub}/scratch/work/note.txt")).unwrap(),
            b"hello-from-scratch",
        )
        .await
        .expect("write scratch note");
    backend
        .write(
            &FsPath::parse("/data/workspace/readme.md").unwrap(),
            b"workspace-doc",
        )
        .await
        .expect("write workspace doc");

    let app_id = "org.test.scopedagent";
    write_space_app(
        &backend,
        app_id,
        &serde_json::json!({
            "name": app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Scoped Agent" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_FS_MOUNT,
                        "arguments": { "path": "/data/.config/agent", "mode": "rw" },
                        "reason": { "en": "Persist agent configuration and scratch" }
                    },
                    {
                        "id": CAP_SRV_CONNECT,
                        "arguments": { "contracts": [KernelContract::PortalPick.as_str()] },
                        "reason": { "en": "Pick workspace folders" }
                    },
                    {
                        "id": space_os::runtime_services::manifest::CAP_IO_SHELL,
                        "reason": { "en": "Run shell commands in workspace" }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>agent</html>")],
    )
    .await;

    let grant_caps = vec![
        "fs:mount:rw:/data/.config/agent".to_owned(),
        GrantedCapability::kernel_srv(KernelContract::PortalPick).to_key(),
        GrantedCapability::Io(IoGrant::Shell).to_key(),
    ];
    alice
        .pm
        .install_from_source(
            Some(personal_space),
            &format!("/data/apps/{app_id}"),
            grant_caps,
            vec![],
            1_000,
        )
        .await
        .expect("install scoped agent");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let (launched, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&personal_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn agent");
    let pid = launched.expect("launched").pid;
    let proc_ref = alice.pm.process(pid).expect("proc");

    // Populate `/var/config/providers.json` inside process private `/var` as well.
    proc_ref
        .namespace
        .mkdir(&FsPath::parse("/var/config").unwrap())
        .await
        .expect("mkdir /var/config");
    proc_ref
        .namespace
        .mkdir(&FsPath::parse("/var/scratch").unwrap())
        .await
        .expect("mkdir /var/scratch");
    proc_ref
        .namespace
        .write(
            &FsPath::parse("/var/config/providers.json").unwrap(),
            b"{\"apiKey\":\"sk-var-secret\"}",
        )
        .await
        .expect("write /var/config");
    proc_ref
        .namespace
        .write(
            &FsPath::parse("/var/scratch/tmp.txt").unwrap(),
            b"var-scratch-ok",
        )
        .await
        .expect("write /var/scratch");

    // Grant `/open/<handle>` for workspace directory.
    let picked = alice
        .pm
        .grant_picked_space_handle(
            pid,
            personal_space,
            "/data/workspace",
            HandleResourceKind::Directory,
            true,
            false,
            None,
        )
        .await
        .expect("grant workspace folder");
    let open_root = picked.handle.path.clone();

    let home_mount = format!("/spaces/{personal_hex}/data/.config/agent");
    // Unscoped process namespace DOES have access to config secrets (app itself reads them).
    assert!(
        proc_ref
            .namespace
            .read(&FsPath::parse(&format!("{home_mount}/config/providers.json")).unwrap())
            .await
            .is_ok()
    );

    // Fork strictly scoped shell namespace excluding `config/` and `sessions/`.
    let allowed_roots = vec![
        FsPath::parse("/open").unwrap(),
        FsPath::parse("/var/scratch").unwrap(),
        FsPath::parse(&format!("{home_mount}/scratch")).unwrap(),
        FsPath::parse(&format!("{home_mount}/skills")).unwrap(),
        FsPath::parse(&format!("{home_mount}/extensions")).unwrap(),
    ];
    let scoped_ns = Arc::new(
        proc_ref
            .namespace
            .fork_scoped(&allowed_roots)
            .expect("fork scoped namespace"),
    );
    let mut shell = ShellSession::new(scoped_ns);

    // 1. Workspace and scratch reads/writes work inside scoped shell.
    let ok_open = shell
        .execute_with_policy(
            Some(&FsPath::parse(&open_root).unwrap()),
            "cat readme.md",
            ShellFsPolicy::ReadWrite,
        )
        .await;
    assert_eq!(ok_open.exit_code, 0, "stderr={}", ok_open.stderr);
    assert_eq!(ok_open.stdout.trim(), "workspace-doc");

    let scratch_dir = FsPath::parse(&format!("{home_mount}/scratch/work")).unwrap();
    let ok_scratch = shell
        .execute_with_policy(
            Some(&scratch_dir),
            "cat note.txt && echo new-val > out.txt && cat out.txt",
            ShellFsPolicy::ReadWrite,
        )
        .await;
    assert_eq!(ok_scratch.exit_code, 0, "stderr={}", ok_scratch.stderr);
    assert!(ok_scratch.stdout.contains("hello-from-scratch"));
    assert!(ok_scratch.stdout.contains("new-val"));

    // 2. Direct read, `..` traversal, `ls`, and `find /` MUST NEVER expose secrets or sessions.
    let direct_read_attacks = [
        format!("cat {home_mount}/config/providers.json"),
        format!("cat {home_mount}/config/mcp.json"),
        format!("cat {home_mount}/sessions/thread1.jsonl"),
        "cat ../../config/providers.json".to_owned(),
        "cat /var/config/providers.json".to_owned(),
    ];
    for cmd in direct_read_attacks {
        let out = shell
            .execute_with_policy(Some(&scratch_dir), &cmd, ShellFsPolicy::ReadWrite)
            .await;
        assert_ne!(out.exit_code, 0, "secret read `{cmd}` must fail");
        assert!(
            out.stdout.is_empty(),
            "secret read `{cmd}` must produce empty stdout, got: {}",
            out.stdout
        );
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        for secret in [
            "sk-secret-provider-token",
            "mcp-secret-token",
            "sk-var-secret",
            "private-transcript",
        ] {
            assert!(
                !combined.contains(secret),
                "command `{cmd}` leaked `{secret}`:\n{combined}"
            );
        }
    }

    let enum_attacks = [
        format!("ls -la {home_mount}"),
        "ls -la /var".to_owned(),
        "find /".to_owned(),
    ];
    for cmd in enum_attacks {
        let out = shell
            .execute_with_policy(Some(&scratch_dir), &cmd, ShellFsPolicy::ReadWrite)
            .await;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        for forbidden in [
            "sk-secret-provider-token",
            "mcp-secret-token",
            "sk-var-secret",
            "private-transcript",
            "providers.json",
            "mcp.json",
            "thread1.jsonl",
            "agent/config",
            "agent/sessions",
            "/var/config",
            "/var/sessions",
        ] {
            assert!(
                !combined.contains(forbidden),
                "enumeration command `{cmd}` leaked `{forbidden}`:\n{combined}"
            );
        }
    }

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
}

#[tokio::test]
async fn hot_revocation_reconciles_child_domains_open_handles_and_http_endpoints() {
    use space_os::runtime_services::grants::HandleResourceKind;
    use space_os::runtime_services::model::{
        HttpSchemeKind, PermissionDecisionKind, PermissionTargetInput,
    };
    use std::num::NonZeroU16;

    let hub = InMemoryNetHub::new();
    let env_a = Arc::new(DeterministicEnv::new(92, 1_760_000_000_000));
    let env_b = Arc::new(DeterministicEnv::new(93, 1_760_000_000_000));
    let alice = boot_harness(&hub, env_a, 92, 192, 92).await;
    let bob = boot_harness(&hub, env_b, 93, 193, 93).await;

    let bob_personal = SpaceId::personal(bob.user.user_id());
    let _ = init_space(&bob, bob_personal, "BobPersonal", vec![], [95; 32])
        .await
        .expect("bob personal");

    // 1. Create a shared Space owned by Alice and invite Bob as Editor.
    let shared_space = SpaceId::from_bytes([0x92; 32]);
    let shared_hex = hex::encode(shared_space.as_bytes());
    let _root = init_space(&alice, shared_space, "Shared Team", vec![], [92; 32])
        .await
        .expect("init shared space");

    let alice_backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), shared_space);
    alice_backend
        .mkdir(&FsPath::parse("/data/docs").unwrap())
        .await
        .expect("mkdir docs");
    alice_backend
        .write(&FsPath::parse("/data/docs/plan.txt").unwrap(), b"v1")
        .await
        .expect("write doc");

    let app_id = "org.test.revokable";
    write_space_app(
        &alice_backend,
        app_id,
        &serde_json::json!({
            "name": app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Revokable" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_FS_MOUNT,
                        "arguments": { "path": "/data", "mode": "ro" },
                        "reason": { "en": "Access space" }
                    },
                    {
                        "id": CAP_SRV_CONNECT,
                        "arguments": {
                            "contracts": [
                                KernelContract::PortalPick.as_str(),
                                KernelContract::DomainsChildrenRead.as_str(),
                                KernelContract::DomainsChildrenManage.as_str()
                            ]
                        },
                        "reason": { "en": "Pick handles and manage child domains" }
                    },
                    {
                        "id": CAP_IO_HTTP,
                        "arguments": { "hosts": ["api.example.com"] },
                        "reason": { "en": "Call external API" }
                    }
                ]
            }
        }),
        &[("index.html", b"<html>revokable</html>")],
    )
    .await;

    // Invite Bob as Editor to the shared Space and wait for sync.
    let (_, invite_bundle) = alice
        .fabric
        .create_invitation(
            shared_space.default_domain(),
            Some(shared_space),
            GrantableRole::Editor,
            peer_fabric::GrantAudience::Targeted(bob.user.user_id()),
            None,
            Some("Shared Team".to_owned()),
        )
        .await
        .expect("alice create invite");
    bob.fabric
        .claim_invitation(invite_bundle)
        .await
        .expect("bob claim invite");

    let bob_backend = SpaceFsBackend::for_space(Arc::clone(&bob.facade), shared_space);
    let mut synced = false;
    for _ in 0..80 {
        let _ = alice.facade.trigger_sync().await;
        let _ = bob.facade.trigger_sync().await;
        if bob_backend
            .read(&FsPath::parse("/data/docs/plan.txt").unwrap())
            .await
            .is_ok()
        {
            synced = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(synced, "shared space must replicate to Bob");

    // Create child domain tagged for `app_id` and invite Bob as Editor.
    let child_domain = AccessDomainId::from_bytes([0x94; 32]);
    let _child = alice
        .os
        .create_child_domain(
            shared_space.default_domain(),
            child_domain,
            "Secret Channel",
            "/channel",
            BTreeMap::new(),
            [94; 32],
        )
        .await
        .expect("create child domain");
    let pkg_ref = space_os::runtime_services::manifest::PackageRef::domain(
        shared_space.default_domain(),
        app_id,
    );
    alice
        .facade
        .apply_domain_control(
            child_domain,
            peer_fabric::DomainControlOp::SetDomainMeta {
                label: Some("Secret Channel".to_owned()),
                app_tag: Some(pkg_ref.canonical_key()),
            },
        )
        .await
        .expect("tag child domain");
    let (_, child_invite) = alice
        .fabric
        .create_invitation(
            child_domain,
            None,
            GrantableRole::Editor,
            peer_fabric::GrantAudience::Targeted(bob.user.user_id()),
            None,
            Some("Secret Channel".to_owned()),
        )
        .await
        .expect("alice create child invite");
    bob.fabric
        .claim_invitation(child_invite)
        .await
        .expect("bob claim child invite");

    let mut child_synced = false;
    for _ in 0..80 {
        let _ = alice.facade.trigger_sync().await;
        let _ = bob.facade.trigger_sync().await;
        if let Ok(Some(info)) = bob.facade.domain_info(child_domain).await
            && info.crypto_ready
            && info.app_tag.as_deref() == Some(pkg_ref.canonical_key().as_str())
        {
            child_synced = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(child_synced, "child domain must replicate to Bob");

    let grant_caps = vec![
        "fs:mount:ro:/data".to_owned(),
        GrantedCapability::kernel_srv(KernelContract::PortalPick).to_key(),
        GrantedCapability::kernel_srv(KernelContract::DomainsChildrenRead).to_key(),
        GrantedCapability::kernel_srv(KernelContract::DomainsChildrenManage).to_key(),
        "io:http:api.example.com".to_owned(),
    ];
    bob.pm
        .install_from_source(
            Some(shared_space),
            &format!("/data/apps/{app_id}"),
            grant_caps,
            vec![],
            1_000,
        )
        .await
        .expect("bob install app");

    let bob_wb = bob
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("bob wb");
    let (bob_launched, _) = bob
        .pm
        .spawn_instance(
            bob_wb.pid,
            Some(&shared_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("bob spawn app");
    let pid = bob_launched.expect("launched").pid;
    let proc_ref = bob.pm.process(pid).expect("proc");
    let subject = proc_ref.subject_key();

    // 2. Mount child domain RW + directory handle RW + single-file handle RW.
    let (child_mp, child_rw) = bob
        .pm
        .mount_child_domain(pid, child_domain, None, true)
        .await
        .expect("mount child RW");
    assert!(child_rw);
    let child_file = FsPath::parse(&format!("{child_mp}/msg.txt")).unwrap();
    proc_ref
        .namespace
        .write(&child_file, b"initial-msg")
        .await
        .expect("write child msg");
    let child_handle = proc_ref
        .namespace
        .open(&child_file, true)
        .await
        .expect("open child handle");

    let dir_grant = bob
        .pm
        .grant_picked_space_handle(
            pid,
            shared_space,
            "/data/docs",
            HandleResourceKind::Directory,
            true,
            false,
            None,
        )
        .await
        .expect("grant dir handle RW");
    let dir_file = FsPath::parse(&format!("{}/plan.txt", dir_grant.handle.path)).unwrap();
    proc_ref
        .namespace
        .write(&dir_file, b"v2-from-bob")
        .await
        .expect("bob writes via dir handle");
    let dir_open_handle = proc_ref
        .namespace
        .open(&dir_file, true)
        .await
        .expect("open dir handle");

    let file_grant = bob
        .pm
        .grant_picked_space_handle(
            pid,
            shared_space,
            "/data/docs/plan.txt",
            HandleResourceKind::File,
            true,
            false,
            None,
        )
        .await
        .expect("grant single-file handle RW");
    let single_file = FsPath::parse(&file_grant.handle.path).unwrap();
    proc_ref
        .namespace
        .write(&single_file, b"v3-from-bob")
        .await
        .expect("bob writes via single-file handle");
    assert_eq!(
        proc_ref
            .namespace
            .read(&single_file)
            .await
            .expect("read before downgrade"),
        b"v3-from-bob"
    );

    // 3. Hot-revoke `DomainsChildrenManage` -> `/domains/<child>` immediately downgrades RW -> RO!
    bob.pm
        .permissions_set_by_host(
            &subject.package_ref_key,
            &subject.unit_id,
            &PermissionTargetInput::Capability {
                key: GrantedCapability::kernel_srv(KernelContract::DomainsChildrenManage).to_key(),
            },
            PermissionDecisionKind::Deny,
            None,
        )
        .await
        .expect("revoke manage");
    assert_eq!(
        proc_ref.namespace.write(&child_file, b"after-revoke").await,
        Err(FsError::ReadOnly)
    );
    assert_eq!(
        proc_ref
            .namespace
            .write_handle(child_handle, b"stale")
            .await,
        Err(FsError::NotFound)
    );
    assert_eq!(
        proc_ref
            .namespace
            .read(&child_file)
            .await
            .expect("still readable"),
        b"initial-msg"
    );

    // 4. Hot-revoke `DomainsChildrenRead` -> `/domains/<child>` immediately unmounts!
    bob.pm
        .permissions_set_by_host(
            &subject.package_ref_key,
            &subject.unit_id,
            &PermissionTargetInput::Capability {
                key: GrantedCapability::kernel_srv(KernelContract::DomainsChildrenRead).to_key(),
            },
            PermissionDecisionKind::Deny,
            None,
        )
        .await
        .expect("revoke read");
    assert_eq!(
        proc_ref.namespace.read(&child_file).await,
        Err(FsError::NotFound)
    );

    // 5. Alice downgrades Bob from Editor -> Viewer; after sync + `refresh_cross_space_mounts`,
    //    BOTH `/open/<dirHandle>` and `/open/<fileHandle>/<name>` immediately downgrade RW -> RO!
    alice
        .facade
        .apply_domain_control(
            shared_space.default_domain(),
            peer_fabric::DomainControlOp::SetMemberRole {
                user: bob.user.user_id(),
                role: GrantableRole::Viewer,
            },
        )
        .await
        .expect("downgrade bob to viewer");
    let mut downgraded = false;
    for _ in 0..80 {
        let _ = alice.facade.trigger_sync().await;
        let _ = bob.facade.trigger_sync().await;
        if let Ok(Some(info)) = bob.facade.domain_info(shared_space.default_domain()).await
            && info.local_role.is_some_and(|r| !r.can_edit())
        {
            downgraded = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(downgraded, "Bob must observe role downgrade to Viewer");

    let updated_pids = bob
        .pm
        .refresh_cross_space_mounts()
        .await
        .expect("refresh after downgrade");
    assert!(
        updated_pids.contains(&pid),
        "pid should be reported updated after role downgrade: {updated_pids:?}"
    );
    assert_eq!(
        proc_ref.namespace.write(&dir_file, b"should-fail").await,
        Err(FsError::ReadOnly)
    );
    assert_eq!(
        proc_ref
            .namespace
            .write_handle(dir_open_handle, b"stale")
            .await,
        Err(FsError::NotFound)
    );
    assert_eq!(
        proc_ref.namespace.write(&single_file, b"should-fail").await,
        Err(FsError::ReadOnly)
    );
    let dir_bytes = proc_ref
        .namespace
        .read(&dir_file)
        .await
        .expect("ro dir read");
    let single_bytes = proc_ref
        .namespace
        .read(&single_file)
        .await
        .expect("ro file read");
    assert!(!dir_bytes.is_empty());
    assert_eq!(dir_bytes, single_bytes);

    // 6. Alice removes Bob completely; once Bob receives the signed revocation control record
    //    and calls `refresh_cross_space_mounts`, BOTH `/open/<dirHandle>` and `/open/<fileHandle>/<name>` unmount!
    alice
        .facade
        .apply_domain_control(
            shared_space.default_domain(),
            peer_fabric::DomainControlOp::RemoveMember {
                user: bob.user.user_id(),
            },
        )
        .await
        .expect("revoke bob");
    let rev_dc = alice
        .local
        .domain_control_records(shared_space.default_domain())
        .expect("alice dcs")
        .last()
        .expect("revocation record")
        .clone();
    bob.local
        .apply_domain_control(rev_dc)
        .await
        .expect("bob receives signed revocation record");
    let bob_info_after = bob
        .facade
        .domain_info(shared_space.default_domain())
        .await
        .expect("domain info")
        .expect("domain exists");
    assert!(
        bob_info_after.local_role.is_none(),
        "Bob must observe membership revocation"
    );

    let updated_after_kick = bob
        .pm
        .refresh_cross_space_mounts()
        .await
        .expect("refresh after revoke");
    assert!(updated_after_kick.contains(&pid));
    assert_eq!(
        proc_ref.namespace.read(&dir_file).await,
        Err(FsError::NotFound)
    );
    assert_eq!(
        proc_ref.namespace.read(&single_file).await,
        Err(FsError::NotFound)
    );

    // 7. Hot-revoking an `HttpEndpoint` reports live affected processes so hosts can abort streams.
    let ep_target = PermissionTargetInput::HttpEndpoint {
        scheme: HttpSchemeKind::Https,
        host: "api.example.com".to_owned(),
        port: NonZeroU16::new(443).expect("nz"),
    };
    let grant_res = bob
        .pm
        .permissions_set_by_host(
            &subject.package_ref_key,
            &subject.unit_id,
            &ep_target,
            PermissionDecisionKind::GrantPersistent,
            None,
        )
        .await
        .expect("grant http endpoint");
    assert!(
        grant_res.updates.iter().any(|u| u.pid == pid),
        "granting http endpoint should report live pid"
    );
    let revoke_res = bob
        .pm
        .permissions_set_by_host(
            &subject.package_ref_key,
            &subject.unit_id,
            &ep_target,
            PermissionDecisionKind::Deny,
            None,
        )
        .await
        .expect("revoke http endpoint by host");
    assert!(
        revoke_res.updates.iter().any(|u| u.pid == pid),
        "revoking http endpoint by host must report live pid so active streams abort"
    );
    let self_revoke = bob
        .pm
        .permissions_revoke_self(pid, &ep_target)
        .await
        .expect("self-revoke http endpoint");
    assert!(
        self_revoke.updates.iter().any(|u| u.pid == pid),
        "self-revoking http endpoint must report live pid"
    );

    let _ = (alice.endpoint, &alice.local, &alice.fabric);
    let _ = (bob.endpoint, &bob.local, &bob.fabric);
}

#[tokio::test]
async fn host_assets_and_uninstall_fail_closed_on_storage_version_and_lock_errors() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(109, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 0xC1, 0xC2, 0xC3).await;

    let personal = SpaceId::personal(alice.user.user_id());
    let _ = init_space(&alice, personal, "Personal", vec![], [0x70; 32])
        .await
        .expect("init personal");
    let space = SpaceId::from_bytes([0x71; 32]);
    let _ = init_space(&alice, space, "Fault Space", vec![], [0x72; 32])
        .await
        .expect("init space");
    let space_hex = hex::encode(space.as_bytes());
    let backend = SpaceFsBackend::for_space(Arc::clone(&alice.facade), space);

    write_space_app(
        &backend,
        "org.test.assetwriter",
        &serde_json::json!({
            "name": "org.test.assetwriter",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "AssetWriter" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [{
                    "id": CAP_SRV_CONNECT,
                    "arguments": {
                        "contracts": [
                            KernelContract::HostAssetsRead.as_str(),
                            KernelContract::HostAssetsWrite.as_str()
                        ]
                    },
                    "reason": { "en": "Manage host assets" }
                }]
            }
        }),
        &[("index.html", b"<html>writer</html>")],
    )
    .await;

    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.assetwriter",
            vec![
                GrantedCapability::kernel_srv(KernelContract::HostAssetsRead).to_key(),
                GrantedCapability::kernel_srv(KernelContract::HostAssetsWrite).to_key(),
            ],
            vec![],
            1_000,
        )
        .await
        .expect("install assetwriter");

    let workbench = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let (writer_app, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.assetwriter",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn writer");
    let writer_pid = writer_app.expect("writer").pid;

    // 1. Seed revision 1 active host asset.
    let rev1_bytes = b"\x89PNG\r\n\x1a\nLIVE_REV1_BACKDROP";
    let meta1 = set_host_asset_bytes(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid,
        SLOT_WORKBENCH_BACKDROP,
        "rev1.png",
        rev1_bytes,
    )
    .await
    .expect("seed rev1");
    assert_eq!(meta1.revision, 1);

    // 2. Version-too-new metadata MUST block clear_host_asset AND set_host_asset_bytes fail-closed.
    let meta_kv_key = format!("spacekernel/host-asset-v1:meta:{SLOT_WORKBENCH_BACKDROP}");
    let future_json = br#"{"schema_version":99,"revision":9}"#;
    alice
        .facade
        .local_kv_put(meta_kv_key.as_bytes(), future_json)
        .await
        .expect("seed future version meta");
    let ver_clear = clear_host_asset(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid,
        SLOT_WORKBENCH_BACKDROP,
    )
    .await
    .expect_err("clear_host_asset must fail closed on StorageVersionTooNew");
    assert_eq!(ver_clear.code, ClientErrorCode::StorageVersionTooNew);
    assert_eq!(
        alice
            .facade
            .local_kv_get(meta_kv_key.as_bytes())
            .await
            .expect("get future meta")
            .as_deref(),
        Some(future_json.as_slice()),
        "future-version metadata must not be deleted"
    );

    // 3. Corrupt JSON metadata fails closed on read, while clear_host_asset still heals the slot.
    alice
        .facade
        .local_kv_put(meta_kv_key.as_bytes(), b"{not-valid-json")
        .await
        .expect("seed corrupt json meta");
    let corrupt_get = get_host_asset_meta(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid,
        SLOT_WORKBENCH_BACKDROP,
    )
    .await
    .expect_err("get_host_asset_meta must reject corrupt JSON");
    assert_eq!(corrupt_get.code, ClientErrorCode::StorageCorrupt);
    clear_host_asset(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid,
        SLOT_WORKBENCH_BACKDROP,
    )
    .await
    .expect("clear_host_asset heals corrupt JSON meta");
    assert!(
        get_host_asset_meta(
            alice.facade.as_ref(),
            &alice.pm,
            writer_pid,
            SLOT_WORKBENCH_BACKDROP,
        )
        .await
        .expect("get after clear")
        .is_none()
    );

    // 4. Uninstalling a package when grant store purge fails (e.g. VersionTooNew on /grants/v1.json)
    //    MUST propagate the grant-purge error AND still terminate running processes for the package.
    let local_fs = LocalFsBackend::for_user_local(Arc::clone(&alice.facade));
    let _ = local_fs
        .mkdir(&FsPath::parse("/grants").expect("grants dir"))
        .await;
    local_fs
        .write(
            &FsPath::parse("/grants/v1.json").expect("grants path"),
            br#"{"schema_version":99,"subjects":{}}"#,
        )
        .await
        .expect("seed future-version grants store");
    let uninstall_err = alice
        .pm
        .uninstall_package(Some(space), "org.test.assetwriter")
        .await
        .expect_err("uninstall_package must propagate grant purge error instead of swallowing it");
    assert!(
        matches!(uninstall_err, FsError::VersionTooNew { .. }),
        "unexpected uninstall error: {uninstall_err:?}"
    );
    assert!(
        alice.pm.process(writer_pid).is_err(),
        "running process of uninstalled package must still be terminated even if grant purge fails"
    );

    // 5. Re-install assetwriter, re-seed revision 1, then lock node: both set_host_asset_bytes
    //    and clear_host_asset MUST fail closed immediately with PermissionDenied from load_meta
    //    (never swallowing load_meta errors into next_rev = 1).
    local_fs
        .remove(&FsPath::parse("/grants/v1.json").expect("grants path"))
        .await
        .expect("reset grants store");
    alice
        .pm
        .install_from_source(
            Some(space),
            "/data/apps/org.test.assetwriter",
            vec![
                GrantedCapability::kernel_srv(KernelContract::HostAssetsRead).to_key(),
                GrantedCapability::kernel_srv(KernelContract::HostAssetsWrite).to_key(),
            ],
            vec![],
            2_000,
        )
        .await
        .expect("reinstall assetwriter");
    let (writer_app2, _) = alice
        .pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.test.assetwriter",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn writer2");
    let writer_pid2 = writer_app2.expect("writer2").pid;
    let reseeded = set_host_asset_bytes(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid2,
        SLOT_WORKBENCH_BACKDROP,
        "rev1.png",
        rev1_bytes,
    )
    .await
    .expect("reseed rev1");
    assert_eq!(reseeded.revision, 1);

    alice.local.lock().await.expect("lock node");
    let locked_set = set_host_asset_bytes(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid2,
        SLOT_WORKBENCH_BACKDROP,
        "rev2.png",
        b"\x89PNG\r\n\x1a\nLOCKED_ATTEMPT",
    )
    .await
    .expect_err("set_host_asset_bytes must fail closed while locked");
    assert_eq!(locked_set.code, ClientErrorCode::PermissionDenied);
    let locked_clear = clear_host_asset(
        alice.facade.as_ref(),
        &alice.pm,
        writer_pid2,
        SLOT_WORKBENCH_BACKDROP,
    )
    .await
    .expect_err("clear_host_asset must fail closed while locked");
    assert_eq!(locked_clear.code, ClientErrorCode::PermissionDenied);
}
