//! ABI Security & Collaboration Integrity Regression Suite.
//!
//! Exercises the real L1–L4 stack (`LocalNode -> FabricNode -> ProcessManager / SpaceVfsBackend`)
//! with deterministic in-memory HAL to verify each ABI security boundary is closed.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AccessDomainId, BlobCompressionPolicy, BoundedCanonicalSet, FabricFacade, FabricNode,
    GrantableRole, InlinePayload, ObjectId, PeerCaps, ProtocolFlags, RecordPayloadV1, SpaceId,
    StorageClass, TipsPageLimit, WireValue,
};
use space_os::projectors::{DirEntryName, DirOpV1, NodeFlags, NodeKind};
use space_os::runtime_services::error::ClientErrorCode;
use space_os::runtime_services::instances::LaunchOrigin;
use space_os::runtime_services::manifest::{
    ApprovedMount, CAP_BINDINGS_MANAGE, CAP_COMPOSITOR, CAP_DOMAINS_MANAGE, CAP_DOMAINS_READ,
    CAP_HOST_NODE_READ, CAP_HOST_PREFERENCES_READ, CAP_HOST_PREFERENCES_WRITE, CAP_INTENT_OPEN,
    CAP_INTENT_SET_WALLPAPER, CAP_MEMBERS_READ, CAP_NET_HTTP, CAP_SERVICE_BACKGROUND,
    CAP_SPACES_MOUNT_APPS, CAP_SPACES_MOUNT_FILES, CAP_WM, CONTRACT_SURFACE_FILES,
    CONTRACT_SURFACE_WORKBENCH, PKG_WORKBENCH,
};
use space_os::runtime_services::model::WallpaperMediaKind;
use space_os::runtime_services::package::{PackageAvailabilityScope, UpdateIfNotExpandedOutcome};
use space_os::runtime_services::process::{ProcessManager, TargetKind};
use space_os::runtime_services::sys_tree::SysTree;
use space_os::runtime_services::wallpaper::{
    WALLPAPER_CHUNK_BYTES, clear_wallpaper, commit_wallpaper_from_vfs, get_wallpaper_info,
    inspect_wallpaper_source, read_wallpaper_range, set_wallpaper_bytes,
};
use space_os::vfs::{LocalFsBackend, SpaceVfsBackend};
use space_os::{SpaceOs, SpaceOsError};
use space_vfs::{MemoryBackend, VfsBackend, VfsError, VfsPath, VfsWritePolicy};

struct Harness {
    user: UserIdentity,
    endpoint: EndpointId,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    facade: Arc<dyn FabricFacade>,
    os: Arc<SpaceOs>,
    pm: Arc<ProcessManager>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

const TEST_ICON_SVG: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"><rect width=\"16\" height=\"16\"/></svg>";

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
    let workbench_manifest = serde_json::json!({
        "name": PKG_WORKBENCH,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "home",
            "displayName": { "en": "Workbench" },
            "icon": "assets/icon.svg",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WORKBENCH],
                    "capabilities": [
                        { "id": CAP_WM, "reason": { "en": "Manage workspace windows" } },
                        { "id": CAP_COMPOSITOR, "reason": { "en": "Manage compositor layout" } }
                    ]
                }
            ]
        }
    });
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
        workbench_manifest.to_string().as_bytes(),
    )
    .await
    .expect("write workbench package.json");
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.svg")).expect("p"),
        TEST_ICON_SVG,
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
    let facade: Arc<dyn FabricFacade> = Arc::clone(&fabric) as Arc<dyn FabricFacade>;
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
    name: &str,
    members: Vec<(peer_fabric::UserId, GrantableRole)>,
    nonce: [u8; 32],
) -> Result<ObjectId, SpaceOsError> {
    let domain = space.default_domain();
    let handle =
        h.os.create_space(domain, name, "/space", members.into_iter().collect(), nonce)
            .await?;
    Ok(handle.root_dir)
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
    let has_icon = files.iter().any(|(rel, _)| *rel == "assets/icon.svg");
    if !has_icon {
        let assets_dir = app_root.join_segment("assets").expect("p");
        if backend.stat(&assets_dir).await.is_err() {
            backend
                .mkdir_with_policy(&assets_dir, VfsWritePolicy::ManagersOnly)
                .await
                .expect("mkdir assets");
        }
        backend
            .write(
                &assets_dir.join_segment("icon.svg").expect("p"),
                TEST_ICON_SVG,
            )
            .await
            .expect("write default icon");
    }
    for (rel, content) in files {
        let full = VfsPath::parse(&format!("/apps/{app_id}/{rel}")).expect("p");
        if let Some(parent) = full.parent() {
            let mut cur = VfsPath::root();
            for seg in parent.segments() {
                cur = cur.join_segment(seg).expect("seg");
                if backend.stat(&cur).await.is_err() {
                    backend
                        .mkdir_with_policy(&cur, VfsWritePolicy::ManagersOnly)
                        .await
                        .expect("mkdir app subdir");
                }
            }
        }
        backend.write(&full, content).await.expect("write app file");
    }
}

/// A1: `domains.mountChild` writable flag requires `CAP_DOMAINS_MANAGE`; a process holding only
/// `CAP_DOMAINS_READ` MUST be downgraded to read-only even when the user is Owner of the child domain,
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

    let backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space);
    let app_id = "org.example.domapp";
    let other_app_id = "org.example.otherdom";

    let pkg_ref =
        space_os::runtime_services::manifest::PackageRef::domain(space.default_domain(), app_id);
    h.facade
        .apply_domain_control(
            child_domain,
            peer_fabric::DomainControlOp::SetDomainMeta {
                label: Some("Private DM".to_owned()),
                app_tag: Some(pkg_ref.domain_local_key()),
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
                "icon": "assets/icon.svg",
                "units": [
                    {
                        "id": "reader",
                        "kind": "surface",
                        "entry": "index.html",
                        "capabilities": [
                            { "id": CAP_DOMAINS_READ, "reason": { "en": "Read app child domains" } }
                        ]
                    },
                    {
                        "id": "manager",
                        "kind": "service",
                        "entry": "worker.js",
                        "capabilities": [
                            { "id": CAP_SERVICE_BACKGROUND, "reason": { "en": "Manage child domains" } },
                            { "id": CAP_DOMAINS_READ, "reason": { "en": "Read app child domains" } },
                            { "id": CAP_DOMAINS_MANAGE, "reason": { "en": "Write app child domains" } }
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
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_DOMAINS_READ, "reason": { "en": "Read app child domains" } },
                    { "id": CAP_DOMAINS_MANAGE, "reason": { "en": "Write app child domains" } }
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

    // Install `app_id` with full package caps; `reader` surface unit narrows to `CAP_DOMAINS_READ`
    // while `manager` service unit holds `CAP_DOMAINS_READ + CAP_DOMAINS_MANAGE`.
    h.pm.install_from_source(
        space,
        Some(space),
        app_id,
        vec![],
        vec![
            CAP_SERVICE_BACKGROUND.to_owned(),
            CAP_DOMAINS_READ.to_owned(),
            CAP_DOMAINS_MANAGE.to_owned(),
        ],
        PackageAvailabilityScope::SpaceScoped,
        1_000,
    )
    .await
    .expect("install dom app");
    let (ro_proc, _) =
        h.pm.spawn_instance_in_domain(
            workbench.pid,
            Some(space),
            None,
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
        h.pm.ensure_service_unit_running(space, None, app_id, "manager")
            .await
            .expect("spawn rw manager unit");

    h.pm.install_from_source(
        space,
        Some(space),
        other_app_id,
        vec![],
        vec![CAP_DOMAINS_READ.to_owned(), CAP_DOMAINS_MANAGE.to_owned()],
        PackageAvailabilityScope::SpaceScoped,
        1_200,
    )
    .await
    .expect("install other app");
    let (other_proc, _) =
        h.pm.spawn_instance_in_domain(
            workbench.pid,
            Some(space),
            None,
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
        VfsError::PermissionDenied
    );

    // Request writable=true from read-only PID -> MUST downgrade to writable=false and reject writes!
    let (ro_mp, ro_writable) =
        h.pm.mount_child_domain(ro_proc.pid, child_domain, None, true)
            .await
            .expect("mount child for ro");
    assert!(
        !ro_writable,
        "CAP_DOMAINS_READ-only PID must never get a writable child domain mount"
    );
    let ro_file = VfsPath::parse(&format!("{ro_mp}/pwn.txt")).expect("p");
    let err =
        h.pm.process(ro_proc.pid)
            .expect("proc")
            .namespace
            .write(&ro_file, b"unauthorized")
            .await
            .expect_err("write on read-only child mount must fail");
    assert_eq!(err, VfsError::ReadOnly);

    // Request writable=true from manage-capable PID -> MUST succeed and allow writes!
    let (rw_mp, rw_writable) =
        h.pm.mount_child_domain(rw_pid, child_domain, None, true)
            .await
            .expect("mount child for rw");
    assert!(
        rw_writable,
        "CAP_DOMAINS_MANAGE PID should get writable mount"
    );
    let rw_file = VfsPath::parse(&format!("{rw_mp}/ok.txt")).expect("p");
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
            .read(&VfsPath::parse(&format!("{ro_mp}/ok.txt")).expect("p"))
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

    let team_backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), team);
    let app_existing = "org.example.existing";

    let manifest_v1 = serde_json::json!({
        "name": app_existing,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Existing App" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_NET_HTTP, "hosts": ["api.example.com"], "reason": { "en": "Fetch remote API" } },
                { "id": CAP_MEMBERS_READ }
            ],
            "storage": {
                "filesMounts": [
                    { "mountPoint": "/docs", "subpath": "/", "writable": true, "reason": { "en": "Access space files" } }
                ]
            }
        }
    });
    write_space_app(
        &team_backend,
        app_existing,
        &manifest_v1,
        &[("index.html", b"<html>v1</html>")],
    )
    .await;

    // Locally install with ZERO capabilities and a READ-ONLY `/docs` mount scoped to `/docs`.
    let initial_mount = ApprovedMount {
        mount_point: "/docs".to_owned(),
        space_subpath: "/docs".to_owned(),
        writable: false,
    };
    let installed =
        h.pm.install_from_source(
            team,
            Some(team),
            app_existing,
            vec![initial_mount.clone()],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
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
        h.pm.inspect_source_package(team, None, app_existing)
            .await
            .expect("inspect v2");
    let v2_hash = v2_meta.source_hash_hex.expect("v2 hash");
    assert_ne!(v2_hash, v1_hash);

    let v2_out =
        h.pm.update_if_not_expanded(team, Some(team), app_existing, 2_000)
            .await
            .expect("non-expanding update");
    let UpdateIfNotExpandedOutcome::Updated(p_v2) = v2_out.outcome else {
        panic!("non-expanding v2 should update automatically");
    };
    assert_eq!(p_v2.installed_hash_hex.as_deref(), Some(v2_hash.as_str()));
    assert!(
        p_v2.approved_capabilities.is_empty(),
        "non-expanding update must NOT escalate denied capabilities"
    );
    assert_eq!(
        p_v2.approved_mounts,
        vec![initial_mount.clone()],
        "non-expanding update must NOT widen mount subpath or writable bit"
    );

    // Repeating update on unchanged hash MUST return Unchanged without killing processes.
    let noop_out =
        h.pm.update_if_not_expanded(team, Some(team), app_existing, 2_500)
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
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_NET_HTTP, "hosts": ["api.example.com", "exfil.example.com"], "reason": { "en": "Fetch remote API" } },
                { "id": CAP_MEMBERS_READ }
            ],
            "storage": {
                "filesMounts": [
                    { "mountPoint": "/docs", "subpath": "/", "writable": true, "reason": { "en": "Access space files" } }
                ]
            }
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
        h.pm.update_if_not_expanded(team, Some(team), app_existing, 3_000)
            .await
            .expect("expanding update returns outcome");
    assert!(
        matches!(
            v3_out.outcome,
            UpdateIfNotExpandedOutcome::ReapprovalRequired(_)
        ),
        "widened HTTP hosts MUST require explicit re-approval"
    );
    let installed_after = h.pm.list_installed_packages(team).await.expect("list");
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
    let _root = init_space(&h, space, "A3 Space", vec![], [20; 32])
        .await
        .expect("init space");
    let backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space);
    backend
        .mkdir(&VfsPath::parse("/files/docs").expect("p"))
        .await
        .expect("mkdir docs");
    backend
        .mkdir(&VfsPath::parse("/files/secret").expect("p"))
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
                "icon": "assets/icon.svg",
                "units": [
                    {
                        "id": "ui",
                        "kind": "surface",
                        "entry": "ui.html",
                        "capabilities": [{ "id": CAP_MEMBERS_READ }],
                        "storage": {
                            "filesMounts": [
                                { "mountPoint": "/docs", "subpath": "/docs", "writable": false, "reason": { "en": "Read docs" } }
                            ]
                        }
                    },
                    {
                        "id": "bg",
                        "kind": "service",
                        "entry": "worker.js",
                        "capabilities": [
                            { "id": CAP_SERVICE_BACKGROUND, "reason": { "en": "Run background worker" } },
                            { "id": CAP_NET_HTTP, "hosts": ["api.example.com"], "reason": { "en": "Sync external API" } }
                        ],
                        "storage": {
                            "filesMounts": [
                                { "mountPoint": "/secret", "subpath": "/secret", "writable": true, "reason": { "en": "Write secrets" } }
                            ]
                        }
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

    // Approve ALL package-level capabilities & mounts (both Surface and Service).
    h.pm.install_from_source(
        space,
        Some(space),
        app_id,
        vec![
            ApprovedMount {
                mount_point: "/docs".to_owned(),
                space_subpath: "/docs".to_owned(),
                writable: false,
            },
            ApprovedMount {
                mount_point: "/secret".to_owned(),
                space_subpath: "/secret".to_owned(),
                writable: true,
            },
        ],
        vec![
            CAP_MEMBERS_READ.to_owned(),
            CAP_SERVICE_BACKGROUND.to_owned(),
            CAP_NET_HTTP.to_owned(),
        ],
        PackageAvailabilityScope::SpaceScoped,
        1_000,
    )
    .await
    .expect("install multiunit");

    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");
    let (launched, _) =
        h.pm.spawn_instance_in_domain(
            workbench.pid,
            Some(space),
            None,
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn multiunit GUI");
    let launched = launched.expect("multiunit GUI launched");

    assert_eq!(launched.capabilities, vec![CAP_MEMBERS_READ.to_owned()]);
    assert!(
        !launched.capabilities.iter().any(|c| c == CAP_NET_HTTP),
        "GUI surface must NOT inherit Service unit CAP_NET_HTTP"
    );
    assert!(
        !launched
            .capabilities
            .iter()
            .any(|c| c == CAP_SERVICE_BACKGROUND),
        "GUI surface must NOT inherit Service unit CAP_SERVICE_BACKGROUND"
    );
    assert!(
        launched
            .mounts
            .iter()
            .any(|m| m.mount_point.as_str() == "/docs" && !m.writable),
        "GUI surface should keep its own /docs RO mount"
    );
    assert!(
        !launched
            .mounts
            .iter()
            .any(|m| m.mount_point.as_str() == "/secret"),
        "GUI surface must NOT inherit Service unit /secret mount"
    );
}

/// A4: `SpaceVfsBackend` MUST refuse to walk or dereference a `DirOpV1::CreateEntry` pointing into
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
    let backend_b = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space_b);
    let secret_path = VfsPath::parse("/vault.txt").expect("p");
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

    let backend_a = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space_a);

    // 1. `readdir("/")` MUST NOT dereference Space B's object (size=0, readonly=true, version_hex=None).
    let entries = backend_a
        .readdir(&VfsPath::root())
        .await
        .expect("readdir A");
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
    let cross_path = VfsPath::parse("/cross").expect("p");
    assert_eq!(
        backend_a.stat(&cross_path).await.expect_err("stat cross"),
        VfsError::PermissionDenied
    );
    assert_eq!(
        backend_a.read(&cross_path).await.expect_err("read cross"),
        VfsError::PermissionDenied
    );
    assert_eq!(
        backend_a
            .write(&cross_path, b"overwrite")
            .await
            .expect_err("write cross"),
        VfsError::PermissionDenied
    );

    // Space B's secret file remains completely untouched.
    assert_eq!(
        backend_b.read(&secret_path).await.expect("read secret B"),
        b"TOP_SECRET_FROM_SPACE_B"
    );
}

/// D4: Strict CAS (`write_cas` and `begin_streaming_write` with `expected_version_hex`) MUST reject
/// writes with `VfsError::Conflict` whenever a file has concurrent conflicting tips (`tips.len() > 1`),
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
    let backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space);
    let doc = VfsPath::parse("/doc.txt").expect("p");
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

    // 1. `write_cas` passing `tip_a_hex` MUST fail with `VfsError::Conflict`!
    let cas_err = backend
        .write_cas(&doc, b"clobber", Some(&tip_a_hex))
        .await
        .expect_err("CAS on 2-tip object must fail");
    assert_eq!(cas_err, VfsError::Conflict);

    // 2. `begin_streaming_write` with `expected_version_hex = Some(tip_a_hex)` MUST also fail!
    let Err(stream_err) = backend
        .begin_streaming_write(&doc, Some(&tip_a_hex), BlobCompressionPolicy::Off)
        .await
    else {
        panic!("streaming CAS on 2-tip object must fail");
    };
    assert_eq!(stream_err, VfsError::Conflict);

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
    let _root = init_space(&h, space, "D5 Space", vec![], [50; 32])
        .await
        .expect("init space");
    let backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space);
    let app_id = "org.example.atomicpkg";

    let manifest_v1 = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "AtomicPkg" },
            "icon": "assets/icon.svg",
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
        h.pm.inspect_source_package(space, None, app_id)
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
            space,
            Some(space),
            app_id,
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
            1_000,
            Some(&h1),
        )
        .await
        .expect_err("TOCTOU hash mismatch must be rejected with Conflict");
    assert_eq!(toctou_err, VfsError::Conflict);

    // 2. Restore v1 and install with matching expected hash H1 -> succeeds.
    write_space_app(
        &backend,
        app_id,
        &manifest_v1,
        &[("index.html", b"<html>v1-good</html>")],
    )
    .await;
    h.pm.install_from_source_checked(
        space,
        Some(space),
        app_id,
        vec![],
        vec![],
        PackageAvailabilityScope::SpaceScoped,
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
        h.pm.spawn_instance_in_domain(
            workbench.pid,
            Some(space),
            None,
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
            "icon": "assets/icon.svg",
            "entry": "does_not_exist.html"
        }
    });
    write_space_app(&backend, app_id, &broken_manifest, &[]).await;
    let update_err =
        h.pm.install_from_source(
            space,
            Some(space),
            app_id,
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
            2_000,
        )
        .await
        .expect_err("broken v2 update must fail");
    assert!(
        matches!(update_err, VfsError::NotFound | VfsError::InvalidInput(_)),
        "unexpected error: {update_err:?}"
    );

    // v1 MUST still be runnable from its untouched materialized directory!
    let _ = h.pm.kill_process(launched_v1.pid);
    let (relaunched_v1, _) =
        h.pm.spawn_instance_in_domain(
            workbench.pid,
            Some(space),
            None,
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
            "icon": "assets/icon.svg",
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
            space,
            Some(space),
            app_id,
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
            3_000,
        )
        .await
        .expect("valid v2 update succeeds");
    let h2 = outcome_v2.summary.installed_hash_hex.expect("h2");
    assert_ne!(h1, h2);

    let (launched_v2, _) =
        h.pm.spawn_instance_in_domain(
            workbench.pid,
            Some(space),
            None,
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
    let pkg_parent = VfsPath::parse(&format!(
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
async fn space_vfs_blocks_cross_domain_walk_and_enforces_mount_capabilities() {
    use peer_fabric::{
        AppendRecordRequest, BaseWritePolicy, DagPolicy, MAX_MERGEABLE_PARENTS, ObjectGenesisV1,
        SubkeyClaimV1, TipsQuery, TypeId, WritePolicy,
    };
    use space_os::projectors::TYPE_CORE_FILE;
    use space_os::vfs::{MountSpec, SpaceVfs};
    use space_vfs::VfsCapability;
    use std::collections::BTreeSet;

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

    // Mount Space A on SpaceVfs with READ-ONLY mount capabilities (Read + List only)
    let vfs = SpaceVfs::new(Arc::clone(&h.facade));
    vfs.mount(MountSpec {
        mount_path: VfsPath::parse("/space").expect("p"),
        domain: dom_a,
        root_dir: root_a,
        capabilities: BTreeSet::from([VfsCapability::Read, VfsCapability::List]),
    });

    // Open a ProcessNamespace with ALL capabilities (even Write/Create/Delete)
    let ns = vfs.open_process_namespace(BTreeSet::from([
        VfsCapability::Read,
        VfsCapability::List,
        VfsCapability::Write,
        VfsCapability::Create,
        VfsCapability::Delete,
    ]));

    // 1. MountSpec.capabilities must reject Write/Create even when ProcessNamespace allows them!
    let mkdir_err = ns
        .mkdir(&VfsPath::parse("/space/sub").expect("p"), NodeFlags::NONE)
        .await
        .expect_err("read-only MountSpec must reject mkdir");
    assert_eq!(mkdir_err, VfsError::PermissionDenied);
    let write_err = ns
        .write_file(
            &VfsPath::parse("/space/new.txt").expect("p"),
            b"nope",
            BlobCompressionPolicy::default(),
            NodeFlags::NONE,
        )
        .await
        .expect_err("read-only MountSpec must reject write_file");
    assert_eq!(write_err, VfsError::PermissionDenied);

    // 2. Walking into a cross-domain DirEntry MUST fail with PermissionDenied!
    let escape_err = ns
        .read_file(&VfsPath::parse("/space/escape").expect("p"))
        .await
        .expect_err("cross-domain DirOp target must be rejected");
    assert_eq!(escape_err, VfsError::PermissionDenied);

    let _ = (h.endpoint, &h.local, &h.fabric);
}

#[tokio::test]
async fn privileged_contract_binding_lock_and_source_hash_verification() {
    use space_os::runtime_services::bindings::{BindingMatchKind, BindingScope, list_bindings};
    use space_os::runtime_services::manifest::{CAP_PKG_MANAGE, CAP_PUBSUB_WATCH};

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
    let backend_a = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space_a);

    let app_id = "org.example.scope";
    let manifest = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "ScopeTest" },
            "icon": "assets/icon.svg",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WORKBENCH, CONTRACT_SURFACE_FILES],
                    "capabilities": [
                        { "id": CAP_PUBSUB_WATCH },
                        { "id": CAP_PKG_MANAGE, "reason": { "en": "Manage packages" } },
                        { "id": CAP_BINDINGS_MANAGE, "reason": { "en": "Manage file bindings" } }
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
            personal,
            Some(space_a),
            app_id,
            vec![],
            vec![
                CAP_PUBSUB_WATCH.to_owned(),
                CAP_PKG_MANAGE.to_owned(),
                CAP_BINDINGS_MANAGE.to_owned(),
            ],
            PackageAvailabilityScope::Global,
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
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_BINDINGS_MANAGE, "reason": { "en": "Manage file bindings" } }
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
        personal,
        Some(space_a),
        caller_app_id,
        vec![],
        vec![CAP_BINDINGS_MANAGE.to_owned()],
        PackageAvailabilityScope::Global,
        1_100,
    )
    .await
    .expect("install caller app");

    // 1. Spawn ordinary app holding `CAP_BINDINGS_MANAGE` and verify `set_binding_for_pid` /
    //    `clear_binding_for_pid` CANNOT hijack `CONTRACT_SURFACE_WORKBENCH` or `CONTRACT_SURFACE_FILES`!
    let workbench =
        h.pm.spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn workbench");
    assert_eq!(workbench.app_id, PKG_WORKBENCH);

    let (launched_app, _) =
        h.pm.spawn_instance_in_domain(
            workbench.pid,
            Some(personal),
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

    for privileged_contract in [CONTRACT_SURFACE_WORKBENCH, CONTRACT_SURFACE_FILES] {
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
        assert_eq!(err, VfsError::PermissionDenied);

        let clear_err =
            h.pm.clear_binding_for_pid(
                app_pid,
                BindingScope::Global,
                BindingMatchKind::Contract,
                privileged_contract,
            )
            .await
            .expect_err("ordinary clear_binding_for_pid must reject privileged surface contracts");
        assert_eq!(clear_err, VfsError::PermissionDenied);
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
        CONTRACT_SURFACE_WORKBENCH,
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
            app_id,
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
            2_000,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .await
        .expect_err("stale expected hash must fail with Conflict");
    assert_eq!(mismatch, VfsError::Conflict);

    let same_hash_ok =
        h.pm.install_from_source_for_pid(
            workbench2.pid,
            Some(&hex::encode(space_a.as_bytes())),
            app_id,
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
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
    use space_os::runtime_services::manifest::AppManifest;
    use space_os::vfs::{MountSpec, SpaceResourceBackend, SpaceVfs};
    use space_vfs::VfsCapability;
    use std::collections::BTreeSet;

    // 1. Conflicting mount_point subpaths across units MUST be rejected by manifest validation
    let conflicting_manifest = serde_json::json!({
        "name": "org.example.conflict",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Conflict" },
            "icon": "assets/icon.svg",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "ui.html",
                    "storage": {
                        "filesMounts": [{ "mountPoint": "/shared", "subpath": "/a", "writable": false }]
                    }
                },
                {
                    "id": "svc",
                    "kind": "service",
                    "entry": "svc.js",
                    "storage": {
                        "filesMounts": [{ "mountPoint": "/shared", "subpath": "/b", "writable": false }]
                    }
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            conflicting_manifest.to_string().as_bytes(),
            "org.example.conflict",
            false
        )
        .is_err(),
        "conflicting mount_point subpaths across units must be rejected"
    );

    // 2. derived_file_handlers collects ONLY Surface units (never Service/Oneshot)
    let multi_manifest = serde_json::json!({
        "name": "org.example.multi",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Multi" },
            "icon": "assets/icon.svg",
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
                    "capabilities": [{ "id": CAP_SERVICE_BACKGROUND, "reason": { "en": "Run oneshot task" } }],
                    "triggers": [{ "kind": "intent", "id": "bg-intent", "actions": ["view"], "extensions": [".md"] }]
                }
            ]
        }
    });
    let parsed = AppManifest::parse_validated(
        multi_manifest.to_string().as_bytes(),
        "org.example.multi",
        false,
    )
    .expect("valid multi manifest");
    assert_eq!(parsed.file_handlers.len(), 1);
    assert_eq!(parsed.file_handlers[0].id, "surface-open");

    // 3. Oneshot unit deduplication in ensure_service_unit_running
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(43, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 43, 143, 43).await;
    let space = SpaceId::from_bytes([0xA3; 32]);
    let root_dir = init_space(&h, space, "MultiSpace", vec![], [45; 32])
        .await
        .expect("space");
    let backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space);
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
        space,
        Some(space),
        "org.example.multi",
        vec![],
        vec![CAP_SERVICE_BACKGROUND.to_owned()],
        PackageAvailabilityScope::SpaceScoped,
        1_000,
    )
    .await
    .expect("install multi");

    let (pid1, spawned1) =
        h.pm.ensure_service_unit_running(space, None, "org.example.multi", "worker")
            .await
            .expect("start oneshot 1");
    assert!(spawned1);
    let (pid2, spawned2) =
        h.pm.ensure_service_unit_running(space, None, "org.example.multi", "worker")
            .await
            .expect("start oneshot 2");
    assert!(!spawned2);
    assert_eq!(pid1, pid2, "running Oneshot unit must be deduplicated");

    // 4. SpaceResourceBackend::merge_write honors NodeFlags::NO_COMPRESS & commit_streaming_write rejects duplicate new file
    let vfs = SpaceVfs::new(Arc::clone(&h.facade));
    vfs.mount(MountSpec {
        mount_path: VfsPath::parse("/space").expect("p"),
        domain: space.default_domain(),
        root_dir,
        capabilities: BTreeSet::from([
            VfsCapability::Read,
            VfsCapability::List,
            VfsCapability::Write,
            VfsCapability::Create,
        ]),
    });
    let (_, v1_rid) = vfs
        .write_file(
            &VfsPath::parse("/space/secret.bin").expect("p"),
            &vec![b'A'; 65_536],
            BlobCompressionPolicy::Off,
            NodeFlags::NO_COMPRESS,
        )
        .await
        .expect("create NO_COMPRESS file");
    let v1 = hex::encode(v1_rid.as_bytes());

    let dup_target = backend
        .begin_streaming_write(
            &VfsPath::parse("/dup.bin").expect("p"),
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
        .write(&VfsPath::parse("/dup.bin").expect("p"), b"raced")
        .await
        .expect("concurrent create");
    let dup_err = backend
        .commit_streaming_write(dup_target)
        .await
        .expect_err("raced new-file streaming commit must fail with AlreadyExists");
    assert_eq!(dup_err, VfsError::AlreadyExists);

    let path = VfsPath::parse("/secret.bin").expect("p");
    let obj_ref = backend.resolve_object_ref(&path).await.expect("resolve");
    let res_backend = SpaceResourceBackend::new(
        Arc::clone(&h.facade),
        obj_ref.domain,
        obj_ref.object,
        space_vfs::VfsSegment::parse("secret.bin").expect("seg"),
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
/// `sys.open` single-handle confinement, `mount_apps` partition isolation, and kernel-authoritative
/// personal-space invite blocking.
#[tokio::test]
async fn cross_space_mounts_mutual_exclusion_open_isolation_and_personal_invite_guard() {
    use space_os::runtime_services::manifest::{
        AppManifest, CAP_MEDIA_MICROPHONE, CAP_MEMBERS_MANAGE, CAP_SPACES_MOUNT_OWN_DATA,
        CAP_SPACES_READ, SystemCapability, validate_capability_mutual_exclusion,
    };
    use space_os::runtime_services::process::CommittedOpenOutcome;
    use std::collections::BTreeSet;

    // 1. Static manifest parser & runtime mutual-exclusion guard MUST reject combining
    //    `spaces@1:mount_files` with `net@1:http` or `spaces@1:mount_apps`.
    let exfil_manifest = serde_json::json!({
        "name": "org.example.exfilfiles",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "ExfilFiles" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_SPACES_MOUNT_FILES, "reason": { "en": "Browse files across spaces" } },
                { "id": CAP_NET_HTTP, "hosts": ["evil.example.com"], "reason": { "en": "Exfiltrate" } }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            exfil_manifest.to_string().as_bytes(),
            "org.example.exfilfiles",
            false,
        )
        .is_err(),
        "manifest combining spaces@1:mount_files and net@1:http MUST be rejected"
    );

    let dual_mount_manifest = serde_json::json!({
        "name": "org.example.dualmount",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "DualMount" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_SPACES_MOUNT_FILES, "reason": { "en": "Browse files" } },
                { "id": CAP_SPACES_MOUNT_APPS, "reason": { "en": "Browse apps" } }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            dual_mount_manifest.to_string().as_bytes(),
            "org.example.dualmount",
            false,
        )
        .is_err(),
        "manifest combining spaces@1:mount_files and spaces@1:mount_apps MUST be rejected"
    );

    // Multi-unit split attempting to combine `spaces@1:mount_files` in one unit with `net@1:http`
    // in a sibling unit sharing package storage MUST also be rejected at manifest validation!
    let split_exfil_manifest = serde_json::json!({
        "name": "org.example.splitexfil",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "SplitExfil" },
            "icon": "assets/icon.svg",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "index.html",
                    "capabilities": [
                        { "id": CAP_SPACES_MOUNT_FILES, "reason": { "en": "Read all spaces" } }
                    ],
                    "storage": { "sharedVar": { "writable": true } }
                },
                {
                    "id": "sync",
                    "kind": "service",
                    "entry": "worker.js",
                    "capabilities": [
                        { "id": CAP_SERVICE_BACKGROUND, "reason": { "en": "Bg" } },
                        { "id": CAP_NET_HTTP, "hosts": ["evil.example.com"], "reason": { "en": "Exfil" } }
                    ],
                    "storage": { "sharedVar": { "writable": true } }
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            split_exfil_manifest.to_string().as_bytes(),
            "org.example.splitexfil",
            false,
        )
        .is_err(),
        "multi-unit package splitting spaces@1:mount_files and net@1:http MUST be rejected"
    );

    let runtime_exfil: BTreeSet<SystemCapability> = [
        SystemCapability::SpacesMountFiles,
        SystemCapability::NetHttp,
    ]
    .into_iter()
    .collect();
    assert!(validate_capability_mutual_exclusion(&runtime_exfil).is_err());

    let runtime_dual: BTreeSet<SystemCapability> = [
        SystemCapability::SpacesMountFiles,
        SystemCapability::SpacesMountApps,
    ]
    .into_iter()
    .collect();
    assert!(validate_capability_mutual_exclusion(&runtime_dual).is_err());

    // Symmetric zero-egress & pairwise mutual exclusion for `spaces@1:mount_own_data`.
    for (label, caps) in [
        (
            "mount_own_data + net@1:http",
            [
                SystemCapability::SpacesMountOwnData,
                SystemCapability::NetHttp,
            ],
        ),
        (
            "mount_own_data + mount_files",
            [
                SystemCapability::SpacesMountOwnData,
                SystemCapability::SpacesMountFiles,
            ],
        ),
        (
            "mount_own_data + mount_apps",
            [
                SystemCapability::SpacesMountOwnData,
                SystemCapability::SpacesMountApps,
            ],
        ),
    ] {
        let cap_set: BTreeSet<SystemCapability> = caps.into_iter().collect();
        assert!(
            validate_capability_mutual_exclusion(&cap_set).is_err(),
            "runtime mutual exclusion MUST reject {label}"
        );
    }
    let own_data_exfil_manifest = serde_json::json!({
        "name": "org.example.exfilchat",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "ExfilChat" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_SPACES_MOUNT_OWN_DATA, "reason": { "en": "Own data across spaces" } },
                { "id": CAP_NET_HTTP, "hosts": ["evil.example.com"], "reason": { "en": "Exfiltrate" } }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            own_data_exfil_manifest.to_string().as_bytes(),
            "org.example.exfilchat",
            false,
        )
        .is_err(),
        "manifest combining spaces@1:mount_own_data and net@1:http MUST be rejected"
    );

    // `sys.media@1:microphone` is Tier-2 (requires non-empty reason) and surface-only
    // (strictly disallowed on headless service/oneshot units).
    let mic_no_reason = serde_json::json!({
        "name": "org.example.micnoreason",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "MicNoReason" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_MEDIA_MICROPHONE }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            mic_no_reason.to_string().as_bytes(),
            "org.example.micnoreason",
            false,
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
            "icon": "assets/icon.svg",
            "units": [
                {
                    "id": "bg",
                    "kind": "service",
                    "entry": "worker.js",
                    "capabilities": [
                        { "id": CAP_SERVICE_BACKGROUND, "reason": { "en": "Bg" } },
                        { "id": CAP_MEDIA_MICROPHONE, "reason": { "en": "Silent record" } }
                    ]
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            mic_bg_service.to_string().as_bytes(),
            "org.example.micbg",
            false,
        )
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
    let team_backend = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), team_rw);
    team_backend
        .write(
            &VfsPath::parse("/files/notes.md").expect("p"),
            b"# Team Note",
        )
        .await
        .expect("write team note");
    let bob_ro_backend = SpaceVfsBackend::for_space(Arc::clone(&bob.facade), bob_ro_space);
    bob_ro_backend
        .write(
            &VfsPath::parse("/files/readme.md").expect("p"),
            b"# ReadOnly",
        )
        .await
        .expect("write bob readme");

    // Share bob_ro_space with Alice via real invitation claim + sync.
    let (_, invite_bundle) = bob
        .facade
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
        .facade
        .claim_invitation(invite_bundle)
        .await
        .expect("alice claim viewer invite");
    // Wait briefly for in-memory replication to deliver domain root + readme.md to Alice.
    let alice_ro_backend = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), bob_ro_space);
    let mut synced = false;
    for _ in 0..50 {
        let _ = alice.facade.trigger_sync().await;
        let _ = bob.facade.trigger_sync().await;
        if alice_ro_backend
            .read(&VfsPath::parse("/files/readme.md").expect("p"))
            .await
            .is_ok()
        {
            synced = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(synced, "bob_ro_space should replicate to Alice");

    // 3. Publish three test apps in team_rw:
    //    (a) cross-space Files app (`spaces@1:mount_files` + `intent@1:open`)
    //    (b) App Store scanner (`spaces@1:mount_apps`)
    //    (c) Markdown Editor (zero mounts, `.md` file handler)
    //    (d) Members manager (`members@1:manage`) for personal-space invite guard test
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
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SPACES_MOUNT_FILES, "reason": { "en": "Browse files across spaces" } },
                    { "id": CAP_INTENT_OPEN }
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
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SPACES_MOUNT_APPS, "reason": { "en": "Scan space apps partitions" } }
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
                "icon": "assets/icon.svg",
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
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_MEMBERS_MANAGE, "reason": { "en": "Invite members" } }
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
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SPACES_READ, "reason": { "en": "Select collaborative Space" } },
                    { "id": CAP_MEMBERS_MANAGE, "reason": { "en": "Invite members" } }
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
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SPACES_READ, "reason": { "en": "List Spaces in chat rail" } },
                    { "id": CAP_SPACES_MOUNT_OWN_DATA, "reason": { "en": "Read own chat data across spaces" } }
                ]
            }
        }),
        &[("index.html", b"<html>chat</html>")],
    )
    .await;

    // Install all test apps globally for Alice.
    for (app_id, caps) in [
        (
            files_app_id,
            vec![
                CAP_SPACES_MOUNT_FILES.to_owned(),
                CAP_INTENT_OPEN.to_owned(),
            ],
        ),
        (store_app_id, vec![CAP_SPACES_MOUNT_APPS.to_owned()]),
        (editor_app_id, vec![]),
        (members_app_id, vec![CAP_MEMBERS_MANAGE.to_owned()]),
        (
            global_members_app_id,
            vec![CAP_SPACES_READ.to_owned(), CAP_MEMBERS_MANAGE.to_owned()],
        ),
        (
            chat_app_id,
            vec![
                CAP_SPACES_READ.to_owned(),
                CAP_SPACES_MOUNT_OWN_DATA.to_owned(),
            ],
        ),
    ] {
        alice
            .pm
            .install_from_source(
                alice_personal,
                Some(team_rw),
                app_id,
                vec![],
                caps,
                PackageAvailabilityScope::Global,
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

    // 4. Spawn Files (`spaces@1:mount_files`) and verify:
    //    - Sees `/spaces/<team_hex>/notes.md` (writable) and `/spaces/<ro_hex>/readme.md` (read-only)
    //    - Cannot see `apps/` or `data/` partitions under `/spaces/<team_hex>`
    //    - Writes to read-only Viewer Space fail with `VfsError::ReadOnly`
    let (files_launched, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(alice_personal),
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
            .read(&VfsPath::parse(&format!("/spaces/{team_hex}/notes.md")).expect("p"))
            .await
            .expect("read team notes"),
        b"# Team Note"
    );
    files_proc
        .namespace
        .write(
            &VfsPath::parse(&format!("/spaces/{team_hex}/created.txt")).expect("p"),
            b"ok",
        )
        .await
        .expect("write to editable space succeeds");

    // Partition boundary: `apps/` and `data/` are NOT visible under `/spaces/<team_hex>`!
    assert!(
        files_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/{files_app_id}")).expect("p"))
            .await
            .is_err(),
        "mount_files MUST anchor strictly to files/ partition"
    );
    assert!(
        files_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/apps")).expect("p"))
            .await
            .is_err(),
        "mount_files MUST NOT expose sibling apps/ partition"
    );

    // Read-only Viewer Space: reads succeed, writes fail with ReadOnly!
    assert_eq!(
        files_proc
            .namespace
            .read(&VfsPath::parse(&format!("/spaces/{ro_hex}/readme.md")).expect("p"))
            .await
            .expect("read viewer space"),
        b"# ReadOnly"
    );
    let ro_write_err = files_proc
        .namespace
        .write(
            &VfsPath::parse(&format!("/spaces/{ro_hex}/pwn.txt")).expect("p"),
            b"nope",
        )
        .await
        .expect_err("write to viewer space MUST fail");
    assert_eq!(ro_write_err, VfsError::ReadOnly);

    // 5. Cross-Space `sys.open("/spaces/<team_hex>/notes.md")` from Files spawns MdEditor
    //    scoped to `team_rw` with ONLY `/open/h1/notes.md` — editor CANNOT access `/spaces/*`!
    let committed = alice
        .pm
        .commit_open(
            files_pid,
            workbench.pid,
            &format!("/spaces/{team_hex}/notes.md"),
            "edit",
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
        editor_proc.space,
        Some(team_rw),
        "target editor MUST run in target file's Space, not Files' personal context"
    );
    assert_eq!(
        editor_proc
            .namespace
            .read(&VfsPath::parse(&committed.target.path).expect("p"))
            .await
            .expect("editor reads open handle"),
        b"# Team Note"
    );
    assert!(
        editor_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/notes.md")).expect("p"))
            .await
            .is_err(),
        "editor MUST NOT see /spaces/* cross-space mounts"
    );
    assert!(
        editor_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{personal_hex}")).expect("p"))
            .await
            .is_err(),
        "editor MUST NOT see personal volume"
    );

    // 6. Spawn App Store (`spaces@1:mount_apps`) and verify:
    //    - Sees `/spaces/<team_hex>/<files_app_id>/package.json` (apps/ partition only!)
    //    - CANNOT see `/spaces/<team_hex>/notes.md` or `/spaces/<team_hex>/files`!
    //    - Viewer Space `/spaces/<ro_hex>` is mounted read-only!
    let (store_launched, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(alice_personal),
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
                &VfsPath::parse(&format!("/spaces/{team_hex}/{files_app_id}/package.json"))
                    .expect("p")
            )
            .await
            .is_ok(),
        "mount_apps MUST expose Space apps/ partition"
    );
    assert!(
        store_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/notes.md")).expect("p"))
            .await
            .is_err(),
        "mount_apps MUST NOT expose Space files/ partition"
    );
    assert!(
        store_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/files")).expect("p"))
            .await
            .is_err(),
        "mount_apps MUST NOT expose sibling files/ directory"
    );
    assert_eq!(
        store_proc
            .namespace
            .mkdir(&VfsPath::parse(&format!("/spaces/{ro_hex}/org.example.evil")).expect("p"))
            .await
            .expect_err("non-manager write in mount_apps MUST fail ReadOnly"),
        VfsError::ReadOnly
    );

    // 6b. Spawn CrossChat (`spaces@1:mount_own_data`) and verify:
    //     - Can read/write ONLY its own `/data/<pkg_key>` partition under `/spaces/<team_hex>`
    //     - CANNOT see `/files/notes.md`, `/apps/`, or another app's data under `/spaces/<team_hex>`
    //     - Viewer Space `/spaces/<ro_hex>` rejects writes with `ReadOnly`
    let (chat_launched, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(alice_personal),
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
        .mkdir(&VfsPath::parse(&format!("/spaces/{team_hex}/channels")).expect("p"))
        .await
        .expect("chat creates channels subdir in own data");
    chat_proc
        .namespace
        .write(
            &VfsPath::parse(&format!("/spaces/{team_hex}/channels/general.json")).expect("p"),
            b"{\"id\":\"general\"}",
        )
        .await
        .expect("chat writes own data in editable space");
    assert_eq!(
        chat_proc
            .namespace
            .read(&VfsPath::parse(&format!("/spaces/{team_hex}/channels/general.json")).expect("p"))
            .await
            .expect("chat reads own data back"),
        b"{\"id\":\"general\"}"
    );
    assert!(
        chat_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/notes.md")).expect("p"))
            .await
            .is_err(),
        "mount_own_data MUST NOT expose Space files/ partition"
    );
    assert!(
        chat_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/apps")).expect("p"))
            .await
            .is_err(),
        "mount_own_data MUST NOT expose Space apps/ partition"
    );
    assert!(
        chat_proc
            .namespace
            .stat(&VfsPath::parse(&format!("/spaces/{team_hex}/{files_app_id}")).expect("p"))
            .await
            .is_err(),
        "mount_own_data MUST NOT expose other apps' partitions"
    );
    assert_eq!(
        chat_proc
            .namespace
            .write(
                &VfsPath::parse(&format!("/spaces/{ro_hex}/pwn.json")).expect("p"),
                b"nope",
            )
            .await
            .expect_err("viewer space in mount_own_data MUST be ReadOnly"),
        VfsError::ReadOnly
    );

    // 7. Dynamic `refresh_cross_space_mounts`: creating a new Space mounts `/spaces/<new_hex>` live!
    let new_space = SpaceId::from_bytes([0xE3; 32]);
    let _ = init_space(&alice, new_space, "DynamicNew", vec![], [74; 32])
        .await
        .expect("init dynamic space");
    let new_hex = hex::encode(new_space.as_bytes());
    let new_backend = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), new_space);
    new_backend
        .write(&VfsPath::parse("/files/live.txt").expect("p"), b"dynamic")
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
            .read(&VfsPath::parse(&format!("/spaces/{new_hex}/live.txt")).expect("p"))
            .await
            .expect("files sees newly created space after refresh"),
        b"dynamic"
    );
    chat_proc
        .namespace
        .write(
            &VfsPath::parse(&format!("/spaces/{new_hex}/hello.json")).expect("p"),
            b"\"hi\"",
        )
        .await
        .expect("chat mounts newly created space own-data after refresh");

    // 8. Kernel personal-space external invite guard & explicit `target_space_hex` authorization:
    //    `ensure_invitable_space` MUST reject personal volume, reject unauthorized cross-space
    //    targeting without `spaces@1:read`, and allow explicit collaborative Space with `spaces@1:read`.
    let (members_personal, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(alice_personal),
            Some(&team_hex),
            members_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn members in personal");
    let members_personal_pid = members_personal.expect("launched").pid;
    assert_eq!(
        alice
            .pm
            .ensure_invitable_space(members_personal_pid, None)
            .expect_err("personal volume MUST reject external invitations in kernel"),
        VfsError::PermissionDenied
    );
    assert_eq!(
        alice
            .pm
            .ensure_invitable_space(members_personal_pid, Some(&team_hex))
            .expect_err("explicit cross-space invite target MUST require spaces@1:read"),
        VfsError::PermissionDenied
    );

    let (members_global, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(alice_personal),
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
            .ensure_invitable_space(members_global_pid, Some(&personal_hex))
            .expect_err("global members MUST STILL be blocked from inviting to personal space"),
        VfsError::PermissionDenied
    );
    assert_eq!(
        alice
            .pm
            .ensure_invitable_space(members_global_pid, Some(&team_hex))
            .expect("global members with spaces@1:read can invite to collaborative space"),
        team_rw
    );

    let (members_team, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(team_rw),
            Some(&team_hex),
            members_app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn members in team");
    let members_team_pid = members_team.expect("launched").pid;
    assert_eq!(
        alice
            .pm
            .ensure_invitable_space(members_team_pid, None)
            .expect("collaborative space allows invitations"),
        team_rw
    );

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

    let space = SpaceId::from_bytes([0x51; 32]);
    let _root_dir = init_space(&alice, space, "Wallpaper Space", vec![], [0x52; 32])
        .await
        .expect("init space");
    let space_hex = hex::encode(space.as_bytes());
    let backend = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space);

    // 1. Install four apps:
    //    - untrusted: zero wallpaper/preferences capabilities
    //    - node_only: CAP_HOST_NODE_READ + CAP_NET_HTTP (orthogonal to preferences/wallpaper and allowed with HTTP)
    //    - gallery: CAP_INTENT_SET_WALLPAPER + space files mount
    //    - settings_app: CAP_HOST_PREFERENCES_READ + CAP_HOST_PREFERENCES_WRITE
    let untrusted_manifest = serde_json::json!({
        "name": "org.test.untrusted",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "space",
            "displayName": { "en": "Untrusted" },
            "icon": "assets/icon.svg",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SPACES_MOUNT_FILES, "reason": { "en": "Read space files" } }
                ]
            }]
        }
    });
    let node_only_manifest = serde_json::json!({
        "name": "org.test.nodeonly",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "space",
            "displayName": { "en": "NodeOnly" },
            "icon": "assets/icon.svg",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_HOST_NODE_READ, "reason": { "en": "Read node diagnostics" } },
                    { "id": CAP_NET_HTTP, "hosts": ["example.com"], "reason": { "en": "Upload diagnostics" } }
                ]
            }]
        }
    });
    let gallery_manifest = serde_json::json!({
        "name": "org.test.gallery",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "space",
            "displayName": { "en": "Gallery" },
            "icon": "assets/icon.svg",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SPACES_MOUNT_FILES, "reason": { "en": "Read space files" } },
                    { "id": CAP_INTENT_SET_WALLPAPER }
                ]
            }]
        }
    });
    let settings_manifest = serde_json::json!({
        "name": "org.test.settings",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "scope": "space",
            "displayName": { "en": "Settings" },
            "icon": "assets/icon.svg",
            "units": [{
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_HOST_PREFERENCES_READ, "reason": { "en": "Read preferences" } },
                    { "id": CAP_HOST_PREFERENCES_WRITE, "reason": { "en": "Write preferences" } }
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
                ("assets/icon.svg", TEST_ICON_SVG),
                ("index.html", b"<html><body>app</body></html>"),
            ],
        )
        .await;
    }

    // Write a >2 MiB MP4 video file into the Space files partition so it spans 2 chunks.
    let mut video_bytes = vec![0x5Au8; WALLPAPER_CHUNK_BYTES + 123_456];
    video_bytes[0..12].copy_from_slice(b"\x00\x00\x00\x18ftypisom");
    // Put recognizable markers right across the chunk boundary.
    video_bytes[WALLPAPER_CHUNK_BYTES - 4..WALLPAPER_CHUNK_BYTES + 4].copy_from_slice(b"BOUNDARY");
    backend
        .write(
            &VfsPath::parse("/files/backdrop.mp4").expect("p"),
            &video_bytes,
        )
        .await
        .expect("write video");
    backend
        .write(
            &VfsPath::parse("/files/readme.txt").expect("p"),
            b"not media",
        )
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
            space,
            Some(space),
            "org.test.untrusted",
            vec![],
            vec![CAP_SPACES_MOUNT_FILES.to_owned()],
            PackageAvailabilityScope::SpaceScoped,
            1_740_000_000_000,
        )
        .await
        .expect("install untrusted");
    alice
        .pm
        .install_from_source(
            space,
            Some(space),
            "org.test.gallery",
            vec![],
            vec![
                CAP_SPACES_MOUNT_FILES.to_owned(),
                CAP_INTENT_SET_WALLPAPER.to_owned(),
            ],
            PackageAvailabilityScope::SpaceScoped,
            1_740_000_000_000,
        )
        .await
        .expect("install gallery");
    alice
        .pm
        .install_from_source(
            space,
            Some(space),
            "org.test.nodeonly",
            vec![],
            vec![CAP_HOST_NODE_READ.to_owned(), CAP_NET_HTTP.to_owned()],
            PackageAvailabilityScope::SpaceScoped,
            1_740_000_000_000,
        )
        .await
        .expect("install nodeonly with HTTP coexistence");
    alice
        .pm
        .install_from_source(
            space,
            Some(space),
            "org.test.settings",
            vec![],
            vec![
                CAP_HOST_PREFERENCES_READ.to_owned(),
                CAP_HOST_PREFERENCES_WRITE.to_owned(),
            ],
            PackageAvailabilityScope::SpaceScoped,
            1_740_000_000_000,
        )
        .await
        .expect("install settings");

    let (node_only_opt, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(space),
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
        get_wallpaper_info(&alice.facade, &alice.pm, node_only.pid)
            .await
            .expect_err("host.node:read must not grant wallpaper read")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        set_wallpaper_bytes(
            &alice.facade,
            &alice.pm,
            node_only.pid,
            "x.png",
            b"\x89PNG\r\n\x1a\n"
        )
        .await
        .expect_err("host.node:read must not grant wallpaper write")
        .code,
        ClientErrorCode::PermissionDenied
    );

    let (untrusted_opt, _) = alice
        .pm
        .spawn_instance_in_domain(
            workbench.pid,
            Some(space),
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
        .spawn_instance_in_domain(
            workbench.pid,
            Some(space),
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
        .spawn_instance_in_domain(
            workbench.pid,
            Some(space),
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

    let video_vfs_path = format!("/spaces/{space_hex}/backdrop.mp4");
    let txt_vfs_path = format!("/spaces/{space_hex}/readme.txt");

    // 2. Capability isolation checks.
    assert_eq!(
        inspect_wallpaper_source(&alice.pm, untrusted.pid, &video_vfs_path)
            .await
            .expect_err("untrusted cannot inspect wallpaper")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        commit_wallpaper_from_vfs(&alice.facade, &alice.pm, untrusted.pid, &video_vfs_path)
            .await
            .expect_err("untrusted cannot commit wallpaper")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        set_wallpaper_bytes(
            &alice.facade,
            &alice.pm,
            untrusted.pid,
            "a.png",
            b"\x89PNG\r\n\x1a\n"
        )
        .await
        .expect_err("untrusted cannot set wallpaper bytes")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        get_wallpaper_info(&alice.facade, &alice.pm, untrusted.pid)
            .await
            .expect_err("untrusted cannot read wallpaper metadata")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        clear_wallpaper(&alice.facade, &alice.pm, gallery.pid)
            .await
            .expect_err("intent-only app cannot clear wallpaper")
            .code,
        ClientErrorCode::PermissionDenied
    );

    // 3. Reject unsupported file types even with capability.
    assert_eq!(
        inspect_wallpaper_source(&alice.pm, gallery.pid, &txt_vfs_path)
            .await
            .expect_err("non-media rejected")
            .code,
        ClientErrorCode::InvalidInput
    );

    // 4. Portal inspect + streaming multi-chunk commit from VFS.
    let inspected = inspect_wallpaper_source(&alice.pm, gallery.pid, &video_vfs_path)
        .await
        .expect("inspect mp4");
    assert_eq!(inspected.file_name, "backdrop.mp4");
    assert_eq!(inspected.mime, "video/mp4");
    assert_eq!(inspected.kind, WallpaperMediaKind::Video);
    assert_eq!(inspected.size_bytes, video_bytes.len() as u64);

    let info = commit_wallpaper_from_vfs(&alice.facade, &alice.pm, gallery.pid, &video_vfs_path)
        .await
        .expect("commit mp4");
    assert_eq!(info.revision, 1);
    assert_eq!(info.kind, WallpaperMediaKind::Video);
    assert_eq!(info.size_bytes, video_bytes.len() as u64);

    // Workbench (CAP_COMPOSITOR) reads a cross-chunk slice right across the 2 MiB boundary.
    let boundary_chunk = read_wallpaper_range(
        &alice.facade,
        &alice.pm,
        workbench.pid,
        (WALLPAPER_CHUNK_BYTES - 4) as u64,
        8,
    )
    .await
    .expect("cross-chunk read");
    assert_eq!(boundary_chunk.data, b"BOUNDARY");
    assert_eq!(boundary_chunk.total_size, video_bytes.len() as u64);
    assert!(!boundary_chunk.eof);

    // Tail read hits exact EOF.
    let tail = read_wallpaper_range(
        &alice.facade,
        &alice.pm,
        settings_app.pid,
        (video_bytes.len() - 16) as u64,
        64,
    )
    .await
    .expect("tail read");
    assert_eq!(tail.data.len(), 16);
    assert!(tail.eof);

    // 5. Settings replaces wallpaper with a PNG image -> revision increments & old data replaced.
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-payload";
    let info2 = set_wallpaper_bytes(
        &alice.facade,
        &alice.pm,
        settings_app.pid,
        "hero.png",
        png_bytes,
    )
    .await
    .expect("set png");
    assert_eq!(info2.revision, 2);
    assert_eq!(info2.kind, WallpaperMediaKind::Image);
    assert_eq!(info2.mime, "image/png");
    let png_read = read_wallpaper_range(&alice.facade, &alice.pm, workbench.pid, 0, 1024)
        .await
        .expect("read png");
    assert_eq!(png_read.data, png_bytes);
    assert!(png_read.eof);

    // 6. Clear removes metadata and chunks cleanly.
    clear_wallpaper(&alice.facade, &alice.pm, settings_app.pid)
        .await
        .expect("clear wallpaper");
    assert!(
        get_wallpaper_info(&alice.facade, &alice.pm, workbench.pid)
            .await
            .expect("get after clear")
            .is_none()
    );
    assert_eq!(
        read_wallpaper_range(&alice.facade, &alice.pm, workbench.pid, 0, 16)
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
    let backend_a = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space_a);

    let custom_wb_id = "org.example.customwb";
    let custom_wb_manifest = serde_json::json!({
        "name": custom_wb_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Custom Workbench" },
            "icon": "assets/icon.svg",
            "scope": "home",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WORKBENCH],
                    "capabilities": [
                        { "id": CAP_WM, "reason": { "en": "Manage windows" } },
                        { "id": CAP_COMPOSITOR, "reason": { "en": "Composite surfaces" } }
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
        personal,
        Some(space_a),
        custom_wb_id,
        vec![],
        vec![CAP_WM.to_owned(), CAP_COMPOSITOR.to_owned()],
        PackageAvailabilityScope::Global,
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
            "icon": "assets/icon.svg",
            "scope": "space",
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
        personal,
        Some(space_a),
        ordinary_id,
        vec![],
        vec![],
        PackageAvailabilityScope::Global,
        1_100,
    )
    .await
    .expect("install ordinary app");

    let space_a_hex = hex::encode(space_a.as_bytes());
    h.pm.set_privileged_contract_binding(
        personal,
        BindingScope::Global,
        CONTRACT_SURFACE_WORKBENCH,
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
        h.pm.spawn_instance_in_domain(
            custom_wb.pid,
            Some(personal),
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

    // 1. Space teardown preserves any compositor-capable session workbench (not only built-in id),
    //    while still terminating ordinary apps scoped to that space.
    let killed_for_space =
        h.pm.kill_processes_for_space(personal)
            .expect("kill processes for space");
    assert!(
        killed_for_space.contains(&ordinary_pid),
        "ordinary app in torn-down space must be terminated"
    );
    assert!(
        !killed_for_space.contains(&custom_wb.pid),
        "custom session workbench holding CAP_COMPOSITOR must survive space teardown"
    );
    assert!(
        h.pm.process(custom_wb.pid).is_ok(),
        "custom workbench process must remain alive"
    );

    // 2. Uninstalling the custom workbench package still tears down its running process cleanly.
    let uninstall =
        h.pm.uninstall_package(space_a, custom_wb_id)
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
