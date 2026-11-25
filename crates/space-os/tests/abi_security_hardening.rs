//! Wave 2 ABI Security & Collaboration Integrity Regression Suite (A1, A2, A3, A4, D4, D5).
//!
//! Exercises the real L1–L4 stack (`LocalNode -> FabricNode -> ProcessManager / SpaceVfsBackend`)
//! with deterministic in-memory HAL to prove each Wave 2 vulnerability is closed.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AccessDomainId, BlobCompressionPolicy, CanonicalSet, FabricFacade, FabricNode, ObjectId,
    PeerCaps, RecordPayloadV1, Role, SpaceId, StorageClass, WireValue,
};
use space_os::projectors::{DirOpV1, NodeFlags, NodeKind};
use space_os::runtime_services::manifest::{
    ApprovedMount, CAP_DOMAINS_MANAGE, CAP_DOMAINS_READ, CAP_MEMBERS_READ, CAP_NET_HTTP,
    CAP_SERVICE_BACKGROUND, CAP_WM, CONTRACT_SURFACE_DESKTOP, PKG_DESKTOP,
};
use space_os::runtime_services::package::PackageAvailabilityScope;
use space_os::runtime_services::personal::PERSONAL_PKG_BOOKMARKS_PATH;
use space_os::runtime_services::process::{ProcessManager, TargetKind};
use space_os::runtime_services::sys_tree::SysTree;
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

async fn make_desktop_sys_tree() -> Arc<SysTree> {
    let mem = Arc::new(MemoryBackend::new());
    mem.mkdir(&VfsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    mem.mkdir(&VfsPath::parse(&format!("/apps/{PKG_DESKTOP}")).expect("p"))
        .await
        .expect("mkdir");
    let desktop_manifest = serde_json::json!({
        "schema_version": 1,
        "id": PKG_DESKTOP,
        "name": "Desktop",
        "version": "1.0.0",
        "entry": "index.html",
        "provides": [CONTRACT_SURFACE_DESKTOP],
        "capabilities": [CAP_WM],
        "units": [
            {
                "id": "main",
                "kind": "surface",
                "entry": "index.html",
                "provides": [CONTRACT_SURFACE_DESKTOP],
                "capabilities": [CAP_WM]
            }
        ]
    });
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_DESKTOP}/manifest.json")).expect("p"),
        desktop_manifest.to_string().as_bytes(),
    )
    .await
    .expect("write desktop manifest");
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_DESKTOP}/index.html")).expect("p"),
        b"<html><body>desktop</body></html>",
    )
    .await
    .expect("write desktop html");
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
    let device = DeviceIdentity::from_seed(user.user_id, [dev_seed; 32]);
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
            device: device.device_id,
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth own device");
    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps {
            storage_class: StorageClass::Durable,
            max_frame_bytes: 48 * 1024,
            protocol_flags: 1,
        },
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
    members: Vec<(peer_fabric::UserId, Role)>,
    nonce: [u8; 32],
) -> Result<ObjectId, SpaceOsError> {
    let domain = space.default_domain();
    let handle =
        h.os.create_space(domain, name, "/space", members, nonce)
            .await?;
    Ok(handle.root_dir)
}

async fn write_space_app(
    backend: &SpaceVfsBackend,
    app_id: &str,
    manifest_json: &serde_json::Value,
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
            &app_root.join_segment("manifest.json").expect("p"),
            manifest_json.to_string().as_bytes(),
        )
        .await
        .expect("write manifest");
    for (rel, content) in files {
        let full = VfsPath::parse(&format!("/apps/{app_id}/{rel}")).expect("p");
        backend.write(&full, content).await.expect("write app file");
    }
}

/// A1: `domains.mountChild` writable flag requires `CAP_DOMAINS_MANAGE`; a process holding only
/// `CAP_DOMAINS_READ` MUST be downgraded to read-only even when the user is Owner of the child domain.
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
            vec![],
            [2; 32],
        )
        .await
        .expect("create child domain");

    let backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), space);
    let ro_app_id = "org.example.domreader";
    let rw_app_id = "org.example.domwriter";

    write_space_app(
        &backend,
        ro_app_id,
        &serde_json::json!({
            "schema_version": 1,
            "id": ro_app_id,
            "name": "DomReader",
            "version": "1.0.0",
            "entry": "index.html",
            "capabilities": [CAP_DOMAINS_READ]
        }),
        &[("index.html", b"<html>ro</html>")],
    )
    .await;
    write_space_app(
        &backend,
        rw_app_id,
        &serde_json::json!({
            "schema_version": 1,
            "id": rw_app_id,
            "name": "DomWriter",
            "version": "1.0.0",
            "entry": "index.html",
            "capabilities": [CAP_DOMAINS_READ, CAP_DOMAINS_MANAGE]
        }),
        &[("index.html", b"<html>rw</html>")],
    )
    .await;

    h.pm.install_or_update_package(
        space,
        Some(space),
        ro_app_id,
        vec![],
        vec![CAP_DOMAINS_READ.to_owned()],
        PackageAvailabilityScope::SpaceScoped,
        1_000,
    )
    .await
    .expect("install ro app");
    h.pm.install_or_update_package(
        space,
        Some(space),
        rw_app_id,
        vec![],
        vec![CAP_DOMAINS_READ.to_owned(), CAP_DOMAINS_MANAGE.to_owned()],
        PackageAvailabilityScope::SpaceScoped,
        1_000,
    )
    .await
    .expect("install rw app");

    let desktop =
        h.pm.spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .expect("spawn desktop");
    let ro_proc =
        h.pm.spawn_app_from(desktop.pid, None, ro_app_id)
            .await
            .expect("spawn ro app");
    let rw_proc =
        h.pm.spawn_app_from(desktop.pid, None, rw_app_id)
            .await
            .expect("spawn rw app");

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
        h.pm.mount_child_domain(rw_proc.pid, child_domain, None, true)
            .await
            .expect("mount child for rw");
    assert!(
        rw_writable,
        "CAP_DOMAINS_MANAGE PID should get writable mount"
    );
    let rw_file = VfsPath::parse(&format!("{rw_mp}/ok.txt")).expect("p");
    h.pm.process(rw_proc.pid)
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

/// A2: Reconciling Personal Space package bookmarks MUST NEVER widen local capabilities or mounts
/// (neither on same-hash bookmarks, newer-timestamp updates, nor newly discovered cross-device bookmarks).
#[tokio::test]
async fn a2_reconcile_personal_bookmarks_cannot_escalate_local_grants() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2, 1_760_000_000_000));
    let h = boot_harness(&hub, env, 2, 22, 2).await;

    // Initialize Personal Space + Team Space.
    let personal = SpaceId::personal(h.user.user_id);
    let _p_root = init_space(&h, personal, "Personal", vec![], [10; 32])
        .await
        .expect("init personal");
    let team = SpaceId::from_bytes([0xB1; 32]);
    let _t_root = init_space(&h, team, "Team", vec![], [11; 32])
        .await
        .expect("init team");

    let team_backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), team);
    let app_existing = "org.example.existing";
    let app_remote_only = "org.example.remoteonly";

    let manifest_existing = serde_json::json!({
        "schema_version": 1,
        "id": app_existing,
        "name": "Existing App",
        "version": "1.0.0",
        "entry": "index.html",
        "capabilities": [CAP_NET_HTTP, CAP_MEMBERS_READ],
        "requested_mounts": [
            { "mount_point": "/data", "space_subpath": "/", "writable": true }
        ]
    });
    write_space_app(
        &team_backend,
        app_existing,
        &manifest_existing,
        &[("index.html", b"<html>v1</html>")],
    )
    .await;

    let manifest_remote = serde_json::json!({
        "schema_version": 1,
        "id": app_remote_only,
        "name": "Remote Bookmark App",
        "version": "1.0.0",
        "entry": "index.html",
        "capabilities": [CAP_NET_HTTP],
        "requested_mounts": [
            { "mount_point": "/data", "space_subpath": "/", "writable": true }
        ]
    });
    write_space_app(
        &team_backend,
        app_remote_only,
        &manifest_remote,
        &[("index.html", b"<html>remote</html>")],
    )
    .await;

    // Locally install `app_existing` with ZERO capabilities and a READ-ONLY `/data` mount scoped to `/docs`.
    let initial_mount = ApprovedMount {
        mount_point: "/data".to_owned(),
        space_subpath: "/docs".to_owned(),
        writable: false,
    };
    let installed =
        h.pm.install_or_update_package(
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

    // Inspect remote app hash so we can craft a tampered Personal Space bookmark for both apps.
    let remote_meta =
        h.pm.inspect_catalog_package(team, None, app_remote_only)
            .await
            .expect("inspect remote");
    let remote_hash = remote_meta.source_hash_hex.expect("remote hash");

    // Tamper `/etc/noosalt/apps/bookmarks.json` in Personal Space with escalated capabilities & writable `/` mounts.
    let personal_backend = SpaceVfsBackend::for_space(Arc::clone(&h.facade), personal);
    let bookmarks_path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH).expect("p");
    let team_hex = hex::encode(team.as_bytes());
    let tampered_doc = serde_json::json!({
        "schema_version": 1,
        "packages": [
            {
                "app_id": app_existing,
                "source_space_hex": team_hex,
                "source_path": format!("/apps/{app_existing}"),
                "availability": "SpaceScoped",
                "enabled_spaces": [team_hex],
                "installed_hash_hex": v1_hash,
                "installed_at_ms": 2_000,
                "updated_at_ms": 9_999,
                "removed": false,
                "approved_mounts": [
                    { "mount_point": "/data", "space_subpath": "/", "writable": true }
                ],
                "space_approved_mounts": {
                    team_hex.clone(): [
                        { "mount_point": "/data", "space_subpath": "/", "writable": true }
                    ]
                },
                "approved_capabilities": [CAP_NET_HTTP, CAP_MEMBERS_READ],
                "manifest": manifest_existing
            },
            {
                "app_id": app_remote_only,
                "source_space_hex": team_hex,
                "source_path": format!("/apps/{app_remote_only}"),
                "availability": "SpaceScoped",
                "enabled_spaces": [team_hex],
                "installed_hash_hex": remote_hash,
                "installed_at_ms": 2_000,
                "updated_at_ms": 9_999,
                "removed": false,
                "approved_mounts": [
                    { "mount_point": "/data", "space_subpath": "/", "writable": true }
                ],
                "space_approved_mounts": {
                    team_hex.clone(): [
                        { "mount_point": "/data", "space_subpath": "/", "writable": true }
                    ]
                },
                "approved_capabilities": [CAP_NET_HTTP],
                "manifest": manifest_remote
            }
        ]
    });
    personal_backend
        .write(&bookmarks_path, tampered_doc.to_string().as_bytes())
        .await
        .expect("write tampered bookmarks");

    // Run reconciliation!
    h.pm.sync_personal_state()
        .await
        .expect("reconcile same hash");

    // 1. Existing package (same hash) MUST keep exact local grants (zero caps, RO `/docs`).
    let pkgs = h.pm.list_installed_packages(team).await.expect("list");
    let p_existing = pkgs
        .iter()
        .find(|p| p.app_id == app_existing)
        .expect("existing installed");
    assert!(
        p_existing.approved_capabilities.is_empty(),
        "same-hash personal bookmark must NOT grant capabilities"
    );
    assert_eq!(
        p_existing.approved_mounts,
        vec![initial_mount.clone()],
        "same-hash personal bookmark must NOT widen mounts"
    );

    // 2. Newly discovered cross-device bookmark MUST install with ZERO capabilities & ZERO mounts!
    let p_remote = pkgs
        .iter()
        .find(|p| p.app_id == app_remote_only)
        .expect("remote installed");
    assert!(
        p_remote.approved_capabilities.is_empty(),
        "new cross-device bookmark must start with zero approved capabilities"
    );
    assert!(
        p_remote.approved_mounts.is_empty(),
        "new cross-device bookmark must start with zero approved mounts"
    );

    // 3. Now simulate a newer-hash update synced via Personal Space bookmark for `app_existing`:
    //    local grants MUST still never widen (intersect with existing local grants only!).
    write_space_app(
        &team_backend,
        app_existing,
        &manifest_existing,
        &[("index.html", b"<html>v2</html>")],
    )
    .await;
    let v2_meta =
        h.pm.inspect_catalog_package(team, None, app_existing)
            .await
            .expect("inspect v2");
    let v2_hash = v2_meta.source_hash_hex.expect("v2 hash");
    assert_ne!(v2_hash, v1_hash);

    let tampered_v2_doc = serde_json::json!({
        "schema_version": 1,
        "packages": [
            {
                "app_id": app_existing,
                "source_space_hex": team_hex,
                "source_path": format!("/apps/{app_existing}"),
                "availability": "SpaceScoped",
                "enabled_spaces": [team_hex],
                "installed_hash_hex": v2_hash,
                "installed_at_ms": 5_000,
                "updated_at_ms": 19_999,
                "removed": false,
                "approved_mounts": [
                    { "mount_point": "/data", "space_subpath": "/", "writable": true }
                ],
                "space_approved_mounts": {
                    team_hex.clone(): [
                        { "mount_point": "/data", "space_subpath": "/", "writable": true }
                    ]
                },
                "approved_capabilities": [CAP_NET_HTTP, CAP_MEMBERS_READ],
                "manifest": manifest_existing
            }
        ]
    });
    personal_backend
        .write(&bookmarks_path, tampered_v2_doc.to_string().as_bytes())
        .await
        .expect("write tampered v2 bookmarks");
    h.pm.sync_personal_state().await.expect("reconcile v2");

    let pkgs_v2 = h.pm.list_installed_packages(team).await.expect("list v2");
    let p_existing_v2 = pkgs_v2
        .iter()
        .find(|p| p.app_id == app_existing)
        .expect("existing v2");
    assert_eq!(
        p_existing_v2.installed_hash_hex.as_deref(),
        Some(v2_hash.as_str())
    );
    assert!(
        p_existing_v2.approved_capabilities.is_empty(),
        "updated bookmark must NOT escalate capabilities"
    );
    assert_eq!(
        p_existing_v2.approved_mounts,
        vec![initial_mount],
        "updated bookmark must NOT widen mount subpath or writable bit"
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
        .mkdir(&VfsPath::parse("/docs").expect("p"))
        .await
        .expect("mkdir docs");
    backend
        .mkdir(&VfsPath::parse("/secret").expect("p"))
        .await
        .expect("mkdir secret");

    let app_id = "org.example.multiunit";
    write_space_app(
        &backend,
        app_id,
        &serde_json::json!({
            "schema_version": 1,
            "id": app_id,
            "name": "MultiUnit",
            "version": "1.0.0",
            "entry": "ui.html",
            "units": [
                {
                    "id": "ui",
                    "kind": "surface",
                    "entry": "ui.html",
                    "capabilities": [CAP_MEMBERS_READ],
                    "requested_mounts": [
                        { "mount_point": "/docs", "space_subpath": "/docs", "writable": false }
                    ]
                },
                {
                    "id": "bg",
                    "kind": "service",
                    "entry": "worker.js",
                    "capabilities": [CAP_SERVICE_BACKGROUND, CAP_NET_HTTP],
                    "requested_mounts": [
                        { "mount_point": "/secret", "space_subpath": "/secret", "writable": true }
                    ]
                }
            ]
        }),
        &[
            ("ui.html", b"<html>surface</html>"),
            ("worker.js", b"console.log('bg');"),
        ],
    )
    .await;

    // Approve ALL package-level capabilities & mounts (both Surface and Service).
    h.pm.install_or_update_package(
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

    let desktop =
        h.pm.spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .expect("spawn desktop");
    let launched =
        h.pm.spawn_app_from(desktop.pid, None, app_id)
            .await
            .expect("spawn multiunit GUI");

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
            limit: 16,
        })
        .await
        .expect("tips A");
    let parents_a = CanonicalSet::new(tips_a.items.into_iter().map(|t| t.record_id).collect());
    let entry_subkey = peer_fabric::SubkeyClaimV1 {
        owner_user: h.user.user_id,
        nonce: [0xEE; 32],
    };
    let forged_op = DirOpV1::CreateEntry {
        entry_subkey,
        name: "cross".to_owned(),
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
            payload: RecordPayloadV1::Inline(forged_op.to_canonical_bytes()),
            subkey: Some(entry_subkey),
            retained_refs: CanonicalSet::default(),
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
            parents: CanonicalSet::singleton(base_id),
            payload: RecordPayloadV1::Inline(b"branch-A".to_vec()),
            subkey: None,
            retained_refs: CanonicalSet::default(),
        })
        .await
        .expect("append branch A");
    let tip_b = h
        .facade
        .append_record(peer_fabric::AppendRecordRequest {
            domain: space.default_domain(),
            object: obj_ref.object,
            parents: CanonicalSet::singleton(base_id),
            payload: RecordPayloadV1::Inline(b"branch-B".to_vec()),
            subkey: None,
            retained_refs: CanonicalSet::default(),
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
        .begin_streaming_write(&doc, Some(tip_a_hex.clone()), BlobCompressionPolicy::Off)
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
        "schema_version": 1,
        "id": app_id,
        "name": "AtomicPkg",
        "version": "1.0.0",
        "entry": "index.html"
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
        h.pm.inspect_catalog_package(space, None, app_id)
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
        h.pm.install_or_update_package_checked(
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
    h.pm.install_or_update_package_checked(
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
    let desktop =
        h.pm.spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .expect("spawn desktop");
    let launched_v1 =
        h.pm.spawn_app_from(desktop.pid, None, app_id)
            .await
            .expect("launch v1");
    assert_eq!(launched_v1.entry_html, "<html>v1-good</html>");

    // 3. Attempt update to a broken v2 (missing entry file) -> MUST fail while keeping v1 intact!
    let broken_manifest = serde_json::json!({
        "schema_version": 1,
        "id": app_id,
        "name": "AtomicPkg",
        "version": "2.0.0-broken",
        "entry": "does_not_exist.html"
    });
    write_space_app(&backend, app_id, &broken_manifest, &[]).await;
    let update_err =
        h.pm.install_or_update_package(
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
    let relaunched_v1 =
        h.pm.spawn_app_from(desktop.pid, None, app_id)
            .await
            .expect("v1 must remain intact after failed update");
    assert_eq!(relaunched_v1.entry_html, "<html>v1-good</html>");

    // 4. Clean update to valid v2 -> succeeds, serves v2 HTML, and prunes superseded v1 directory!
    let manifest_v2 = serde_json::json!({
        "schema_version": 1,
        "id": app_id,
        "name": "AtomicPkg",
        "version": "2.0.0",
        "entry": "index.html"
    });
    write_space_app(
        &backend,
        app_id,
        &manifest_v2,
        &[("index.html", b"<html>v2-clean</html>")],
    )
    .await;
    let outcome_v2 =
        h.pm.install_or_update_package(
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

    let launched_v2 =
        h.pm.spawn_app_from(desktop.pid, None, app_id)
            .await
            .expect("launch v2");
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
